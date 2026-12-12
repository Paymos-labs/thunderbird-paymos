/**
 * 100% offline Paymos `X-Webhook-Signature` HMAC-SHA256 signing and verification
 * using native Web Crypto `crypto.subtle.verify` with dual-`v1=` and secret rotation.
 */

import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_SAFE_UNIX_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  isPaymosWebhookEvent,
} from "./constants.js";
import { redactSecrets, scrubControlChars, toAsciiLowerCase } from "./errors.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "./json.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  hmacSha256Bytes,
  importHmacKey,
  isStringOrBytes,
  toBytes,
  verifyHmacSha256WithKey,
} from "./signing.js";
import { isWellFormedUtf8String, utf8ByteLength } from "./utf8.js";

const MAX_ROTATION_SECRETS = 8;
const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;
const DUMMY_TIMING_HMAC_KEY = "paymos_dummy_constant_time_hmac_key_00";
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`).
 * Fails closed on empty/oversized headers, whitespace around commas or `=`, extra `=`, unknown keys
 * outside `t`/`v1`, duplicate/leading-zero/non-integer `t=`, non-64-lowercase-hex `v1=`, or missing `v1=`.
 */
export function parsePaymosWebhookSignatureHeader(header) {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp;
  let timestampCount = 0;
  const signatures = [];

  for (const rawPart of header.split(",")) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const separator = rawPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    const key = rawPart.slice(0, separator);
    const value = rawPart.slice(separator + 1);
    if (key === "" || value === "" || value.includes("=") || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (
        !Number.isSafeInteger(parsedTimestamp) ||
        parsedTimestamp < 0 ||
        parsedTimestamp > MAX_SAFE_UNIX_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

function normalizeSecrets(secret) {
  if (typeof secret === "string") {
    return secret.trim() === "" ? null : [secret];
  }
  if (!Array.isArray(secret) || secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
    return null;
  }
  const unique = [];
  const seen = new Set();
  for (const item of secret) {
    if (typeof item !== "string" || item.trim() === "") {
      return null;
    }
    if (!seen.has(item)) {
      seen.add(item);
      unique.push(item);
    }
  }
  return unique.length > 0 ? unique : null;
}

function getRawBodyByteLength(rawBody) {
  return typeof rawBody === "string" ? utf8ByteLength(rawBody) : rawBody.byteLength;
}

function resolveSignatureHeader(input) {
  const headerName = input.headerName ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (typeof headerName !== "string" || !RFC7230_TOKEN_RE.test(headerName)) {
    return { ok: false, reason: "malformed_header" };
  }

  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: input.signatureHeader };
  }

  const { headers } = input;
  if (headers === undefined || headers === null) {
    return { ok: false, reason: "missing_signature" };
  }

  if (headers instanceof Headers) {
    const val = headers.get(headerName);
    if (val === null || val.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: val };
  }

  if (typeof headers !== "object" || Array.isArray(headers)) {
    return { ok: false, reason: "malformed_header" };
  }

  const targetLower = toAsciiLowerCase(headerName);
  let foundValue;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return { ok: false, reason: "malformed_header" };
      }
      foundValue = headers[key];
    }
  }

  if (foundValue === undefined) {
    return { ok: false, reason: "missing_signature" };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) {
      return { ok: false, reason: "missing_signature" };
    }
    if (foundValue.length > 1) {
      return { ok: false, reason: "malformed_header" };
    }
    const single = foundValue[0];
    if (typeof single !== "string" || single.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: single };
  }
  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }
  return { ok: true, value: foundValue };
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}` using Web Crypto.
 */
export async function signPaymosWebhookPayload(secret, timestamp, rawBody) {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0 || timestamp > MAX_SAFE_UNIX_SECONDS) {
    throw new TypeError("Webhook timestamp must be a valid non-negative Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new TypeError("Webhook rawBody contains invalid UTF-8 (unpaired surrogate code units).");
  }

  const payload = concatBytes(toBytes(`${timestamp}.`), toBytes(rawBody));
  const digest = await hmacSha256Bytes(secret, payload);
  return bytesToHex(digest);
}

/**
 * Signs a Paymos webhook payload and builds the `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 */
export async function signPaymosWebhook(input) {
  const signature = await signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let secondarySignature;

  if (typeof input.secondarySecret === "string" && input.secondarySecret.trim() !== "") {
    secondarySignature = await signPaymosWebhookPayload(
      input.secondarySecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondarySignature}`);
  }

  return secondarySignature !== undefined
    ? {
        timestamp: input.timestamp,
        signature,
        secondarySignature,
        header: parts.join(","),
      }
    : {
        timestamp: input.timestamp,
        signature,
        header: parts.join(","),
      };
}

export async function buildPaymosWebhookSignatureHeader(input) {
  const signed = await signPaymosWebhook(input);
  return signed.header;
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`)
 * completely offline using native Web Crypto constant-time HMAC verification (`crypto.subtle.verify`)
 * across every `(secret, candidateSignature)` pair without short-circuiting.
 */
export async function verifyPaymosWebhookSignature(input) {
  if (!input || !isStringOrBytes(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }
  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 (unpaired surrogate code units).",
    };
  }

  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "maxBodyBytes must be a positive safe integer.",
    };
  }

  if (getRawBodyByteLength(input.rawBody) > maxBodyBytes) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook rawBody exceeds the maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 0 ||
    nowSeconds > MAX_SAFE_UNIX_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a valid non-negative integer.",
    };
  }

  const headerResolution = resolveSignatureHeader(input);
  if (!headerResolution.ok) {
    return {
      valid: false,
      reason: headerResolution.reason,
      message:
        headerResolution.reason === "missing_signature"
          ? `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`
          : `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(headerResolution.value);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const candidateBuffers = parsed.signatures.map((hex) =>
    hex.length === 64 ? hexToBytes(hex) : null,
  );

  const secrets = normalizeSecrets(input.secret);
  if (!secrets) {
    const dummyKey = await importHmacKey(DUMMY_TIMING_HMAC_KEY, ["verify"]);
    for (const candidateBytes of candidateBuffers) {
      if (candidateBytes && candidateBytes.byteLength === 32) {
        await verifyHmacSha256WithKey(dummyKey, candidateBytes, payload);
      }
    }
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  let matchedIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSignature = "";

  for (let secretIndex = 0; secretIndex < secrets.length; secretIndex += 1) {
    const key = await importHmacKey(secrets[secretIndex], ["verify"]);
    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBytes = candidateBuffers[sigIndex];
      if (!candidateBytes || candidateBytes.byteLength !== 32) {
        continue;
      }
      const isMatch = await verifyHmacSha256WithKey(key, candidateBytes, payload);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
        matchedSignature = parsed.signatures[sigIndex];
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Verifies a Paymos webhook signature offline and strictly parses the JSON envelope
 * with UTF-8 validation, O(N) nesting-depth cap, and prototype-pollution rejection.
 */
export async function verifyAndInspectPaymosWebhook(input) {
  const secretList =
    typeof input?.secret === "string"
      ? [input.secret]
      : Array.isArray(input?.secret)
        ? input.secret
        : [];

  const verification = await verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return {
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: scrubControlChars(redactSecrets(verification.message, secretList)),
    };
  }

  let jsonText;
  if (typeof input.rawBody === "string") {
    if (!isWellFormedUtf8String(input.rawBody)) {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_utf8",
        message: "Webhook body contains invalid UTF-8 (unpaired surrogate code units).",
      };
    }
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(input.rawBody);
    } catch {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_utf8",
        message: "Webhook body contains invalid UTF-8 byte sequences.",
      };
    }
  }

  let parsed;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      return {
        ok: false,
        stage: "payload",
        reason: "unsafe_json_payload",
        message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
      };
    }
    if (err instanceof JsonNestingDepthError) {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_json",
        message: "Webhook JSON payload exceeds maximum allowed nesting depth.",
      };
    }
    return {
      ok: false,
      stage: "payload",
      reason: "invalid_json",
      message: "Webhook body is not valid JSON.",
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      stage: "payload",
      reason: "validation_error",
      message: "Webhook JSON payload must be a JSON object.",
    };
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return {
      ok: false,
      stage: "payload",
      reason: "unsafe_json_payload",
      message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
    };
  }

  const eventId = typeof parsed.event_id === "string" ? parsed.event_id : "";
  const eventType = typeof parsed.event_type === "string" ? parsed.event_type : "";
  const version =
    typeof parsed.version === "number" && Number.isSafeInteger(parsed.version)
      ? parsed.version
      : -1;
  const occurredAt =
    typeof parsed.occurred_at === "number" &&
    Number.isSafeInteger(parsed.occurred_at) &&
    parsed.occurred_at >= 0 &&
    parsed.occurred_at <= MAX_SAFE_UNIX_SECONDS
      ? parsed.occurred_at
      : -1;
  const data = parsed.data;

  if (
    eventId === "" ||
    eventType === "" ||
    version < 1 ||
    occurredAt < 0 ||
    data === null ||
    typeof data !== "object" ||
    Array.isArray(data)
  ) {
    return {
      ok: false,
      stage: "payload",
      reason: "validation_error",
      message:
        "Webhook payload must include string event_id, string event_type, integer version, integer occurred_at, and object data.",
    };
  }

  return {
    ok: true,
    verification,
    eventId: scrubControlChars(redactSecrets(eventId, secretList)),
    eventType: scrubControlChars(redactSecrets(eventType, secretList)),
    knownEventType: isPaymosWebhookEvent(eventType),
    version,
    occurredAt,
    data,
  };
}
