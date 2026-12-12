/**
 * Paymos Merchant API client for Thunderbird MailExtension (`thunderbird-paymos`).
 * Uses Web Crypto HMAC-SHA256 signing, strict public HTTPS anti-SSRF origin validation,
 * Payment-key-only enforcement (`pk_*`), fail-closed redirect refusal, streaming response
 * size caps, safe retry policy, and O(N) secret redaction.
 */

import {
  DEFAULT_BASE_DELAY_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  MAX_RETRY_DELAY_MS,
  MAX_SAFE_UNIX_SECONDS,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosSupportedCurrency,
} from "./constants.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  redactSecrets,
  toAsciiLowerCase,
} from "./errors.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "./json.js";
import { encodePathSegment, signPaymosRequest } from "./signing.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

const PAYMENT_API_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PAYOUT_API_KEY_RE = /^rk_(test|live)_/i;
const API_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec)_/i;
const WEBHOOK_SECRET_RE = /^whsec_[\x21-\x7e]+$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,64}$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9_-]{1,96}$/;
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const RAW_HTTPS_ORIGIN_RE = /^https:\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i;
const CANONICAL_PORT_RE = /^[1-9]\d{0,4}$/;
const IPV4_STRICT_DECIMAL_RE =
  /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PUBLIC_DNS_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
const HEX_IPV4_LABEL_RE = /^0x[0-9a-f]+$/;
const DECIMAL_OR_OCTAL_LABEL_RE = /^[0-9]+$/;

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
]);

const BLOCKED_HOSTNAME_SUFFIXES = Object.freeze([
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".localdomain",
  ".lan",
  ".arpa",
]);

const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class ResponseSizeLimitError extends PaymosError {}
class RedirectRefusedError extends PaymosError {}

function isPrivateOrReservedIpv4Octets(a, b, c, d) {
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(rawInner) {
  if (rawInner.length === 0 || rawInner.includes("%")) {
    return null;
  }

  let normalized = rawInner;
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(normalized.slice(lastColon + 1));
    if (!ipv4Match) return null;
    const octets = [
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    ];
    if (octets.some((o) => o > 255)) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = normalized.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentList = (part) => {
    if (part === "") return [];
    const tokens = part.split(":");
    const result = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
        return null;
      }
      result.push(Number.parseInt(token, 16));
    }
    return result;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(doubleColonParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSegmentList(doubleColonParts[0]);
  const right = parseSegmentList(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function isPrivateOrReservedHostname(hostname) {
  const rawHost = toAsciiLowerCase(hostname);
  if (rawHost.length === 0 || rawHost.length > 253) return true;
  if (rawHost.startsWith(".") || rawHost.endsWith(".") || rawHost.includes("..")) {
    return true;
  }

  if (BLOCKED_HOSTNAMES.has(rawHost)) {
    return true;
  }
  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (rawHost.endsWith(suffix)) return true;
  }

  if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
    const groups = parseIpv6Groups(rawHost.slice(1, -1));
    if (!groups) return true;

    const g0 = groups[0];
    const g1 = groups[1];

    if ((g0 & 0xe000) !== 0x2000) return true;
    if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return true;
    if (g0 === 0x2001 && g1 === 0x0db8) return true;
    if (g0 === 0x2002) return true;
    if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true;

    return false;
  }

  const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(rawHost);
  if (ipv4Match) {
    return isPrivateOrReservedIpv4Octets(
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    );
  }

  const labels = rawHost.split(".");
  if (labels.length < 2) {
    return true;
  }
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      return true;
    }
  }
  const tld = labels[labels.length - 1];
  if (
    DECIMAL_OR_OCTAL_LABEL_RE.test(tld) ||
    HEX_IPV4_LABEL_RE.test(tld) ||
    labels.every(
      (label) => DECIMAL_OR_OCTAL_LABEL_RE.test(label) || HEX_IPV4_LABEL_RE.test(label),
    )
  ) {
    return true;
  }
  return !PUBLIC_DNS_TLD_RE.test(tld);
}

/**
 * Strict HTTPS-only anti-SSRF validator for Paymos API `baseUrl`.
 * Accepts only public `https://` root origins (default `https://api.paymos.io`).
 */
export function isValidApiBaseUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2_048) {
    return false;
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_ASCII_RE.test(rawUrl)) {
    return false;
  }
  const match = RAW_HTTPS_ORIGIN_RE.exec(rawUrl);
  if (!match) {
    return false;
  }

  const rawHost = toAsciiLowerCase(match[1]);
  const rawPort = match[2];

  if (rawHost.includes("%")) {
    return false;
  }
  if (rawPort !== undefined) {
    if (!CANONICAL_PORT_RE.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (!Number.isSafeInteger(portNum) || portNum < 1 || portNum > 65_535) return false;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "" && parsed.pathname !== "/") return false;

  const parsedHost = toAsciiLowerCase(parsed.hostname);
  if (parsedHost.length === 0 || parsedHost.includes("%")) return false;
  if (rawHost.startsWith("[")) {
    const normalizedParsed = parsedHost.startsWith("[") ? parsedHost : `[${parsedHost}]`;
    if (isPrivateOrReservedHostname(normalizedParsed)) return false;
  } else {
    if (rawHost !== parsedHost) return false;
    if (isPrivateOrReservedHostname(parsedHost)) return false;
  }

  return true;
}

export function normalizeApiBaseUrl(rawUrl) {
  const candidate =
    rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === ""
      ? PAYMOS_API_BASE_URL
      : String(rawUrl).trim();

  if (!isValidApiBaseUrl(candidate)) {
    throw new PaymosConfigurationError(
      `apiBaseUrl must be a valid public https:// root origin (default ${PAYMOS_API_BASE_URL}); ` +
        "cleartext http://, private/loopback/metadata hosts, userinfo, paths, queries, and fragments are rejected.",
    );
  }

  const parsed = new URL(candidate);
  const host = toAsciiLowerCase(parsed.hostname);
  const hostRepr = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const portPart = parsed.port && parsed.port !== "443" ? `:${parsed.port}` : "";
  return `https://${hostRepr}${portPart}`;
}

export function validatePaymentApiKey(apiKey) {
  if (typeof apiKey !== "string" || apiKey.trim() === "") {
    throw new PaymosConfigurationError(
      "apiKey must be a Paymos Payment key starting with 'pk_live_' or 'pk_test_'.",
    );
  }
  const trimmed = apiKey.trim();
  if (PAYOUT_API_KEY_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      "Payout API keys (rk_*) are not accepted by thunderbird-paymos; configure a Payment API key (pk_live_* or pk_test_*).",
      { secrets: [trimmed] },
    );
  }
  const match = PAYMENT_API_KEY_RE.exec(trimmed);
  if (!match) {
    throw new PaymosConfigurationError(
      "apiKey must be a valid Paymos Payment key (pk_live_* or pk_test_*) using printable ASCII without whitespace or ':'.",
      { secrets: [trimmed] },
    );
  }
  return {
    apiKey: trimmed,
    env: match[1],
  };
}

export function validatePaymentApiSecret(apiSecret, expectedEnv) {
  if (typeof apiSecret !== "string" || apiSecret.trim() === "") {
    throw new PaymosConfigurationError(
      `apiSecret must be a Paymos signing secret starting with 'sk_${expectedEnv}_'.`,
    );
  }
  const trimmed = apiSecret.trim();
  if (FORBIDDEN_SECRET_PREFIX_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      `apiSecret must start with 'sk_${expectedEnv}_' (do not use rs_*, pk_*, rk_*, or whsec_* values).`,
      { secrets: [trimmed] },
    );
  }
  const match = API_SECRET_RE.exec(trimmed);
  if (!match) {
    throw new PaymosConfigurationError(
      `apiSecret must be a valid Paymos signing secret ('sk_${expectedEnv}_*') using printable ASCII characters.`,
      { secrets: [trimmed] },
    );
  }
  if (match[1] !== expectedEnv) {
    throw new PaymosConfigurationError(
      `Credential environment mismatch: pk_${expectedEnv}_* apiKey cannot be paired with sk_${match[1]}_* apiSecret.`,
      { secrets: [trimmed] },
    );
  }
  return trimmed;
}

export function validateWebhookSecret(webhookSecret) {
  if (typeof webhookSecret !== "string" || webhookSecret.trim() === "") {
    return "";
  }
  const trimmed = webhookSecret.trim();
  if (!WEBHOOK_SECRET_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      "webhookSecret must start with 'whsec_' using printable ASCII characters without whitespace.",
      { secrets: [trimmed] },
    );
  }
  return trimmed;
}

export function validateProjectId(projectId) {
  if (typeof projectId !== "string" || !PROJECT_ID_RE.test(projectId.trim())) {
    throw new PaymosConfigurationError(
      "projectId must start with 'prj_' followed by 1 to 64 URL-safe identifier characters.",
    );
  }
  return projectId.trim();
}

export function validateInvoiceId(invoiceId) {
  if (typeof invoiceId !== "string" || !INVOICE_ID_RE.test(invoiceId.trim())) {
    throw new PaymosConfigurationError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return invoiceId.trim();
}

export function validatePositiveDecimalAmount(amount) {
  if (typeof amount !== "string") {
    throw new PaymosConfigurationError("amount must be a positive decimal string (e.g. '47.00').");
  }
  const trimmed = amount.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 40 ||
    !DECIMAL_AMOUNT_RE.test(trimmed) ||
    !NON_ZERO_DIGIT_RE.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      "amount must be a positive decimal string (e.g. '47.00') with up to 20 integer digits and 18 fractional digits.",
    );
  }
  return trimmed;
}

export function normalizeCurrency(currency) {
  if (typeof currency !== "string") {
    throw new PaymosConfigurationError(
      "currency must be one of the 45 supported ISO-4217 fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
    );
  }
  const upper = currency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upper)) {
    throw new PaymosConfigurationError(
      `Unsupported Paymos currency '${redactSecrets(upper)}'. Must be one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    );
  }
  return upper;
}

export function normalizeOptionalDepositNetwork(network) {
  if (network === undefined || network === null) return undefined;
  if (typeof network !== "string") {
    throw new PaymosConfigurationError("network must be a string when provided.");
  }
  const upper = network.trim().toUpperCase();
  if (upper === "") return undefined;
  if (!isPaymosDepositNetwork(upper)) {
    const hint = upper === "TRON" ? " Use canonical code 'TRC20' for Tron." : "";
    throw new PaymosConfigurationError(
      `Unsupported Paymos deposit network '${redactSecrets(upper)}'.${hint} Expected one of: ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`,
    );
  }
  return upper;
}

function resolveFetchImpl(explicitFetch) {
  if (typeof explicitFetch === "function") {
    if (explicitFetch === globalThis.fetch) {
      return (input, init) => globalThis.fetch(input, init);
    }
    return (input, init) => explicitFetch(input, init);
  }
  if (typeof globalThis.fetch === "function") {
    return (input, init) => globalThis.fetch(input, init);
  }
  throw new PaymosConfigurationError("A Fetch API implementation is required.");
}

async function readBoundedResponseBytes(response, maxBytes, secrets) {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new ResponseSizeLimitError(
        `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new ResponseSizeLimitError(
              `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
              { secrets },
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
      { secrets },
    );
  }
  return buffer;
}

function isIdempotentMethod(method) {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
}

function shouldRetryStatus(method, status) {
  const upper = method.toUpperCase();
  if (status === 429) {
    return upper === "GET" || upper === "HEAD" || upper === "OPTIONS" || upper === "POST";
  }
  return status >= 500 && isIdempotentMethod(upper);
}

function parseRetryAfterMs(headerValue, nowMs) {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, MAX_RETRY_DELAY_MS);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isNaN(dateMs)) return null;
  return Math.min(Math.max(0, dateMs - nowMs), MAX_RETRY_DELAY_MS);
}

function computeBackoffMs(baseDelayMs, attempt) {
  return Math.min(baseDelayMs * 2 ** Math.max(0, attempt - 1), MAX_RETRY_DELAY_MS);
}

function defaultSleep(ms) {
  return ms <= 0 ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, ms));
}

function extractServerTimeSeconds(payload) {
  const candidates = [payload.server_time, payload.unix_time, payload.timestamp];
  for (const candidate of candidates) {
    if (
      typeof candidate === "number" &&
      Number.isSafeInteger(candidate) &&
      candidate >= 0 &&
      candidate <= MAX_SAFE_UNIX_SECONDS
    ) {
      return candidate;
    }
  }
  return null;
}

function decodeAndParseJsonObject(rawBytes, secrets) {
  let jsonText;
  try {
    jsonText = fatalUtf8Decoder.decode(rawBytes);
  } catch (err) {
    throw new PaymosError("Paymos API returned invalid UTF-8.", { cause: err, secrets });
  }

  let parsed;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
        secrets,
      });
    }
    if (err instanceof JsonNestingDepthError) {
      throw new PaymosError("Paymos API response exceeded maximum JSON nesting depth.", {
        secrets,
      });
    }
    throw new PaymosError("Paymos API returned invalid JSON.", { cause: err, secrets });
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PaymosError("Paymos API returned a non-object JSON response.", { secrets });
  }
  if (hasUnsafeOwnKeys(parsed)) {
    throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
      secrets,
    });
  }
  return parsed;
}

/**
 * Queries `GET /v1/time` without requiring merchant API credentials, using strict HTTPS anti-SSRF
 * validation, redirect refusal, response size caps, and safe JSON parsing.
 */
export async function fetchPaymosServerTime(options = {}) {
  const baseUrl = normalizeApiBaseUrl(options.baseUrl);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new PaymosConfigurationError(
      `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
  }
  const fetchImpl = resolveFetchImpl(options.fetch);
  const clock = options.clock ?? Date.now;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(`${baseUrl}/v1/time`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      redirect: "manual",
      credentials: "omit",
      cache: "no-store",
      signal: controller.signal,
    });

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw new RedirectRefusedError(
        `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
      );
    }

    const rawBytes = await readBoundedResponseBytes(response, maxResponseBytes, []);
    if (!response.ok) {
      const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
      throw new PaymosApiError(response.status, text, response.headers);
    }

    const decoded = decodeAndParseJsonObject(rawBytes, []);
    const serverTime = extractServerTimeSeconds(decoded);
    if (serverTime === null) {
      throw new PaymosError("Paymos /v1/time response did not contain a valid server_time.");
    }
    const localTime = Math.floor(clock() / 1000);
    return {
      serverTime,
      localTime,
      skewSeconds: localTime - serverTime,
    };
  } catch (err) {
    if (err instanceof PaymosError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new PaymosError(`Paymos /v1/time request failed: ${msg}`, { cause: err });
  } finally {
    clearTimeout(timer);
  }
}

export class PaymosClient {
  #apiKey;
  #apiSecret;
  #timeoutMs;
  #maxResponseBytes;
  #maxRetries;
  #baseDelayMs;
  #fetchImpl;
  #clock;
  #sleep;

  constructor(options) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }
    const { apiKey, env } = validatePaymentApiKey(options.apiKey);
    const apiSecret = validatePaymentApiSecret(options.apiSecret, env);
    this.#apiKey = apiKey;
    this.#apiSecret = apiSecret;
    this.isTestMode = env === "test";
    this.baseUrl = normalizeApiBaseUrl(options.baseUrl);

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
    }
    this.#maxResponseBytes = maxResponseBytes;

    const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new PaymosConfigurationError("maxRetries must be an integer between 0 and 5.");
    }
    this.#maxRetries = maxRetries;

    const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError("baseDelayMs must be a non-negative safe integer.");
    }
    this.#baseDelayMs = baseDelayMs;

    this.#fetchImpl = resolveFetchImpl(options.fetch);
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;
  }

  get #secrets() {
    return [this.#apiKey, this.#apiSecret];
  }

  async request(method, path, payload, query = "") {
    const upperMethod = method.toUpperCase();
    const bodyText = payload === undefined ? "" : JSON.stringify(payload);
    const url = `${this.baseUrl}${path}${query}`;

    const parsedTarget = new URL(url);
    const parsedBase = new URL(this.baseUrl);
    if (parsedTarget.origin !== parsedBase.origin) {
      throw new PaymosConfigurationError("Constructed request URL diverged from apiBaseUrl origin.");
    }

    const canRetryTransport = isIdempotentMethod(upperMethod);

    for (let attempt = 0; attempt <= this.#maxRetries; attempt += 1) {
      const timestamp = Math.floor(this.#clock() / 1000);
      const signed = await signPaymosRequest({
        apiKey: this.#apiKey,
        apiSecret: this.#apiSecret,
        timestamp,
        method: upperMethod,
        path,
        query,
        body: bodyText,
      });

      const headers = new Headers({
        Authorization: signed.authorization,
        [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });
      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
      let retryDelayMs;

      try {
        const init = {
          method: upperMethod,
          headers,
          redirect: "manual",
          credentials: "omit",
          cache: "no-store",
          signal: controller.signal,
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const fetchImpl = this.#fetchImpl;
        const response = await fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => undefined);
          throw new RedirectRefusedError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
            { secrets: this.#secrets },
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(response.headers.get("retry-after"), this.#clock());
          await response.body?.cancel().catch(() => undefined);
          retryDelayMs = Math.max(
            computeBackoffMs(this.#baseDelayMs, attempt + 1),
            retryAfter ?? 0,
          );
        } else {
          const rawBytes = await readBoundedResponseBytes(
            response,
            this.#maxResponseBytes,
            this.#secrets,
          );
          if (!response.ok) {
            const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
            throw new PaymosApiError(response.status, text, response.headers, {
              secrets: this.#secrets,
            });
          }
          if (rawBytes.byteLength === 0) {
            return {};
          }
          return decodeAndParseJsonObject(rawBytes, this.#secrets);
        }
      } catch (err) {
        if (err instanceof PaymosError) throw err;
        if (canRetryTransport && attempt < this.#maxRetries) {
          retryDelayMs = computeBackoffMs(this.#baseDelayMs, attempt + 1);
        } else {
          const msg = err instanceof Error ? err.message : String(err);
          throw new PaymosError(`Paymos request failed: ${msg}`, {
            cause: err,
            secrets: this.#secrets,
          });
        }
      } finally {
        clearTimeout(timer);
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs);
      }
    }

    throw new PaymosError("Paymos request exhausted retry attempts.", { secrets: this.#secrets });
  }

  async getServerTime() {
    return fetchPaymosServerTime({
      baseUrl: this.baseUrl,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
      fetch: this.#fetchImpl,
      clock: this.#clock,
    });
  }

  async createInvoice(input) {
    const projectId = validateProjectId(input?.projectId);
    const amount = validatePositiveDecimalAmount(input?.amount);
    const currency = normalizeCurrency(input?.currency);
    const network = normalizeOptionalDepositNetwork(input?.network);

    if (network !== undefined && !isPaymosCryptoAsset(currency)) {
      throw new PaymosConfigurationError(
        `Deposit network '${network}' can only be specified for crypto-priced invoices (USDT, USDC, USD1, DAI, or XAUT), not fiat currency '${currency}'.`,
      );
    }

    if (
      typeof input?.externalOrderId !== "string" ||
      input.externalOrderId.trim() === "" ||
      !isWellFormedUtf8String(input.externalOrderId) ||
      countUnicodeScalars(input.externalOrderId.trim()) > 128 ||
      CONTROL_OR_C1_RE.test(input.externalOrderId)
    ) {
      throw new PaymosConfigurationError(
        "externalOrderId must be 1 to 128 valid UTF-8 characters without control characters.",
      );
    }

    const body = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: input.externalOrderId.trim(),
    };

    if (network !== undefined) {
      body.network = network;
    }

    if (input?.title !== undefined && String(input.title).trim() !== "") {
      const cleanTitle = String(input.title).trim();
      if (
        !isWellFormedUtf8String(cleanTitle) ||
        countUnicodeScalars(cleanTitle) > 200 ||
        CONTROL_OR_C1_RE.test(cleanTitle)
      ) {
        throw new PaymosConfigurationError(
          "title must be at most 200 valid UTF-8 characters without control characters.",
        );
      }
      body.products = [
        {
          title: cleanTitle,
          quantity: 1,
          unit_amount: amount,
        },
      ];
    }

    const result = await this.request("POST", "/v1/invoices", body);
    if (typeof result.invoice_id !== "string" || typeof result.status !== "string") {
      throw new PaymosError("Paymos createInvoice returned an unexpected invoice payload.", {
        secrets: this.#secrets,
      });
    }
    let validReturnedId;
    try {
      validReturnedId = validateInvoiceId(result.invoice_id);
    } catch {
      throw new PaymosError("Paymos createInvoice returned an invalid invoice_id.", {
        secrets: this.#secrets,
      });
    }
    if (result.invoice_id !== validReturnedId) {
      throw new PaymosError("Paymos createInvoice returned an invalid invoice_id.", {
        secrets: this.#secrets,
      });
    }
    return result;
  }

  async getInvoice(invoiceId) {
    const validId = validateInvoiceId(invoiceId);
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("GET", `/v1/invoices/${segment}`);
    if (typeof result.invoice_id !== "string" || typeof result.status !== "string") {
      throw new PaymosError("Paymos getInvoice returned an unexpected invoice payload.", {
        secrets: this.#secrets,
      });
    }
    let returnedId;
    try {
      returnedId = validateInvoiceId(result.invoice_id);
    } catch {
      throw new PaymosError("Paymos getInvoice returned an invalid invoice_id.", {
        secrets: this.#secrets,
      });
    }
    if (result.invoice_id !== returnedId || returnedId !== validId) {
      throw new PaymosError("Paymos getInvoice returned a mismatched invoice_id.", {
        secrets: this.#secrets,
      });
    }
    return result;
  }
}
