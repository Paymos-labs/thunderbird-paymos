/**
 * Canonical Paymos HMAC-SHA256 Web Crypto request signing, RFC 3986 query builder,
 * and path segment validation.
 */

import { PAYMOS_TIMESTAMP_HEADER } from "./constants.js";
import { isWellFormedUtf8String } from "./utf8.js";

const textEncoder = new TextEncoder();
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_OR_NON_ASCII_RE = /[^\x21-\x7e]/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;

export function getSubtleCrypto() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (globalThis.crypto.subtle) is required.");
  }
  return subtle;
}

export function isStringOrBytes(input) {
  return typeof input === "string" || input instanceof Uint8Array;
}

export function toBytes(input) {
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    const out = new Uint8Array(encoded.byteLength);
    out.set(encoded);
    return out;
  }
  if (input instanceof Uint8Array) {
    const out = new Uint8Array(input.byteLength);
    out.set(input);
    return out;
  }
  throw new TypeError("Input must be a string or Uint8Array.");
}

export function concatBytes(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes) {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const chunk = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63] +
      BASE64_ALPHABET[(chunk >>> 12) & 63] +
      BASE64_ALPHABET[(chunk >>> 6) & 63] +
      BASE64_ALPHABET[chunk & 63];
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const chunk = bytes[i] << 16;
    out += BASE64_ALPHABET[(chunk >>> 18) & 63] + BASE64_ALPHABET[(chunk >>> 12) & 63] + "==";
  } else if (remaining === 2) {
    const chunk = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63] +
      BASE64_ALPHABET[(chunk >>> 12) & 63] +
      BASE64_ALPHABET[(chunk >>> 6) & 63] +
      "=";
  }
  return out;
}

/**
 * Constant-time comparison for equal-length byte arrays via full XOR accumulation.
 */
export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * RFC 3986 percent-encoding (encodes `!`, `'`, `(`, `)`, `*` in addition to `encodeURIComponent`).
 */
export function rfc3986Encode(value) {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new TypeError("Input contains invalid UTF-8 (unpaired surrogate code units).");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Validates and encodes a single Paymos URL path segment, rejecting path traversal and controls.
 */
export function encodePathSegment(value, label = "identifier") {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    CONTROL_CHARS_RE.test(value) ||
    /[/?#\\]/.test(value) ||
    ENCODED_TRAVERSAL_RE.test(value)
  ) {
    throw new TypeError(
      `${label} must be a non-empty path segment without '/', '\\', '?', '#', traversal, or control characters.`,
    );
  }
  return rfc3986Encode(value);
}

function normalizeQueryScalar(key, value) {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query filter value for '${key}' must be a finite number.`);
    }
    return String(value);
  }
  if (typeof value !== "string") {
    throw new TypeError(`Paymos query filter value for '${key}' must be a string or finite number.`);
  }
  if (value === "") {
    throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
  }
  return value;
}

/**
 * Builds a canonical Paymos query string with RFC 3986 encoding, sorted keys,
 * sorted repeated values, and a leading `?` when non-empty.
 */
export function buildCanonicalQuery(params) {
  const parts = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map();
    for (const [key, value] of params.entries()) {
      if (key === "") {
        throw new TypeError("Paymos query parameter key cannot be empty.");
      }
      const list = grouped.get(key);
      if (list) {
        list.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }
    for (const key of [...grouped.keys()].sort()) {
      const values = [...grouped.get(key)].sort();
      for (const value of values) {
        if (value === "") {
          throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }
    return parts.length === 0 ? "" : `?${parts.join("&")}`;
  }

  for (const key of Object.keys(params).sort()) {
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    if (key === "") {
      throw new TypeError("Paymos query parameter key cannot be empty.");
    }
    const values = Array.isArray(raw)
      ? raw.map((item) => normalizeQueryScalar(key, item)).sort()
      : [normalizeQueryScalar(key, raw)];
    if (values.length === 0) {
      throw new TypeError(`Paymos query filter cannot be empty: ${key}`);
    }
    for (const value of values) {
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? "" : `?${parts.join("&")}`;
}

export function normalizeRawQueryString(query) {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query !== "string") {
    throw new TypeError("Request query must be a string.");
  }
  if (
    NON_PRINTABLE_OR_NON_ASCII_RE.test(query) ||
    query.includes("#") ||
    query.startsWith("??")
  ) {
    throw new TypeError(
      "Request query must contain only printable ASCII characters without whitespace, '#', or leading '??'.",
    );
  }
  const body = query.startsWith("?") ? query.slice(1) : query;
  if (body.length === 0 || body.includes("?")) {
    throw new TypeError("Request query must not contain extra '?' characters.");
  }
  return `?${body}`;
}

export async function importHmacKey(secret, usages) {
  const keyBytes = toBytes(secret);
  if (keyBytes.byteLength === 0) {
    throw new TypeError("HMAC secret must be non-empty.");
  }
  return getSubtleCrypto().importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages,
  );
}

export async function hmacSha256Bytes(secret, data) {
  const key = await importHmacKey(secret, ["sign"]);
  const signatureBuffer = await getSubtleCrypto().sign("HMAC", key, data);
  return new Uint8Array(signatureBuffer);
}

export async function verifyHmacSha256WithKey(key, signatureBytes, data) {
  return getSubtleCrypto().verify("HMAC", key, signatureBytes, data);
}

export async function sha256Hex(input) {
  const digest = await getSubtleCrypto().digest("SHA-256", toBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes the Paymos canonical request body hash.
 * Returns `""` for an empty body (never `sha256("") = e3b0c442...`).
 */
export async function computeBodyHash(body) {
  if (body === undefined) return "";
  if (typeof body === "string") {
    if (!isWellFormedUtf8String(body)) {
      throw new TypeError("Request body contains invalid UTF-8 (unpaired surrogate code units).");
    }
    return body.length === 0 ? "" : sha256Hex(body);
  }
  if (body instanceof Uint8Array) {
    return body.byteLength === 0 ? "" : sha256Hex(body);
  }
  throw new TypeError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeTimestamp(timestamp) {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError("Request timestamp must be a non-negative integer Unix timestamp.");
    }
    return String(timestamp);
  }
  if (
    typeof timestamp !== "string" ||
    !/^\d+$/.test(timestamp) ||
    LEADING_ZERO_DIGITS_RE.test(timestamp)
  ) {
    throw new TypeError(
      "Request timestamp must be a canonical non-negative integer Unix timestamp string without leading zeros.",
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) {
    throw new TypeError("Request timestamp must be a safe integer Unix timestamp.");
  }
  return timestamp;
}

function normalizeQueryForSigning(query) {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query === "string") {
    return normalizeRawQueryString(query);
  }
  return buildCanonicalQuery(query);
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * `Authorization: HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, "{ts}\n{METHOD}\n{path}\n{query}\n{body_hash}"))}`
 */
export async function signPaymosRequest(input) {
  if (
    !input ||
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(input.apiKey) ||
    input.apiKey.includes(":")
  ) {
    throw new TypeError(
      "apiKey must be a non-empty printable ASCII string without whitespace, control characters, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== "string" ||
    input.apiSecret.trim() === "" ||
    CONTROL_CHARS_RE.test(input.apiSecret)
  ) {
    throw new TypeError("apiSecret must be a non-empty string without control characters.");
  }
  if (
    typeof input.method !== "string" ||
    input.method.length === 0 ||
    CONTROL_CHARS_RE.test(input.method) ||
    !/^[A-Za-z]+$/.test(input.method)
  ) {
    throw new TypeError(
      "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
    );
  }
  if (
    typeof input.path !== "string" ||
    !input.path.startsWith("/") ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(input.path) ||
    /[?#\\]/.test(input.path) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(input.path) ||
    ENCODED_TRAVERSAL_RE.test(input.path)
  ) {
    throw new TypeError(
      "Request path must start with '/' and contain only printable ASCII characters without traversal segments, backslashes, '?', '#', whitespace, or control characters.",
    );
  }

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = await computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`;
  const digest = await hmacSha256Bytes(input.apiSecret, toBytes(stringToSign));
  const signature = bytesToBase64(digest);
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}
