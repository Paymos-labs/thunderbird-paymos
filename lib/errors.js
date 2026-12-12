/**
 * Linear-time secret redaction, control-character scrubbing, RFC 9457 Problem Details parsing,
 * and structured Paymos error classes.
 */

import { safeJsonParse } from "./json.js";
import { isWellFormedUtf8String } from "./utf8.js";

const REDACTED = "[REDACTED]";
const MAX_DECODE_PASSES = 6;

const SECRET_TOKEN_RE =
  /(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})/gi;
const AUTH_HEADER_TOKEN_RE = /(HMAC-SHA256\s+)([^\s,"'}\\;]+)/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;

function isHexDigit(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp) {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlCodePoint(cp) {
  return (cp >= 0x00 && cp <= 0x1f) || (cp >= 0x7f && cp <= 0x9f);
}

function parseHexSlice(str, start, len) {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

function isSecretStartBoundary(str, idx) {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66)
  ) {
    return true;
  }

  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  return false;
}

function isSecretEndBoundary(str, endIdx) {
  if (endIdx >= str.length) return true;
  const ch = str.charCodeAt(endIdx);
  return !(
    isAsciiWordChar(ch) ||
    ch === 0x2b ||
    ch === 0x2f ||
    ch === 0x3d ||
    ch === 0x2d
  );
}

/**
 * Strictly linear O(N) decode pass over printable ASCII escapes (`\uXXXX`, `\u{...}`, `\xXX`,
 * `\/`, and `%XX`), tracking exact `[origStart, origEnd)` source spans for every emitted character.
 */
function decodeOnePass(state) {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars = [];
  const outStarts = [];
  const outEnds = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        if (nextCh === 0x2f) {
          outChars.push("/");
          outStarts.push(starts[i]);
          outEnds.push(ends[j]);
          changed = true;
          i = j + 1;
          continue;
        }

        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 2]);
            changed = true;
            i = j + 3;
            continue;
          }
        }

        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 8);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= 6) {
            const cp = parseHexSlice(text, j + 2, hexLen);
            if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
              outChars.push(String.fromCharCode(cp));
              outStarts.push(starts[i]);
              outEnds.push(ends[closeIdx]);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }

        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 4]);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push("\\");
        outStarts.push(starts[k]);
        outEnds.push(ends[k]);
      }
      i = j;
      continue;
    }

    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
        outChars.push(String.fromCharCode(cp));
        outStarts.push(starts[i]);
        outEnds.push(ends[i + 2]);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]);
    outStarts.push(starts[i]);
    outEnds.push(ends[i]);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(""),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input) {
  const len = input.length;
  const starts = new Array(len);
  const ends = new Array(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }

  const initial = { text: input, starts, ends };
  const states = [initial];

  if (!input.includes("\\") && !input.includes("%")) {
    return states;
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function sortUniqueSecrets(secrets) {
  const unique = new Set();
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

/**
 * ASCII-only lowercasing preserving exact UTF-16 string length and code-unit indices.
 * Avoids Unicode length-expanding case folds such as Turkish `'İ'` (U+0130 -> `"i\u0307"`).
 * @param {string} input
 * @returns {string}
 */
export function toAsciiLowerCase(input) {
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function safeEncodeURIComponent(value) {
  if (!isWellFormedUtf8String(value)) {
    return null;
  }
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRfc3986EncodeSecret(value) {
  const encoded = safeEncodeURIComponent(value);
  if (encoded === null) return null;
  return encoded.replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function collectSubstringSpans(haystack, needle, caseInsensitive, starts, ends, spans) {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx];
      const end = ends[endIdx];
      if (
        typeof start === "number" &&
        typeof end === "number" &&
        Number.isFinite(start) &&
        Number.isFinite(end) &&
        end > start
      ) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(state, sortedSecrets, spans) {
  const { text, starts, ends } = state;

  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
      if (jsonEscaped.includes("/")) {
        collectSubstringSpans(text, jsonEscaped.split("/").join("\\/"), false, starts, ends, spans);
      }
    }
    if (secret.includes("/")) {
      collectSubstringSpans(text, secret.split("/").join("\\/"), false, starts, ends, spans);
    }
    const urlEncoded = safeEncodeURIComponent(secret);
    if (urlEncoded !== null && urlEncoded !== secret) {
      collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
    }
    const rfc3986 = safeRfc3986EncodeSecret(secret);
    if (rfc3986 !== null && rfc3986 !== urlEncoded && rfc3986 !== secret) {
      collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
    }
  }

  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const prefixLen = match[1].length;
    const tokenLen = match[2].length;
    if (tokenLen > 0) {
      const tokenStart = match.index + prefixLen;
      const tokenEnd = tokenStart + tokenLen - 1;
      spans.push({ start: starts[tokenStart], end: ends[tokenEnd] });
    }
  }

  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    const matchEndExclusive = matchStart + match[0].length;
    if (isSecretStartBoundary(text, matchStart) && isSecretEndBoundary(text, matchEndExclusive)) {
      spans.push({ start: starts[matchStart], end: ends[matchEndExclusive - 1] });
    }
  }
}

function mergeSpans(spans) {
  const valid = [];
  for (const s of spans) {
    if (
      typeof s.start === "number" &&
      typeof s.end === "number" &&
      Number.isFinite(s.start) &&
      Number.isFinite(s.end) &&
      s.start >= 0 &&
      s.end > s.start
    ) {
      valid.push({ start: s.start, end: s.end });
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged = [valid[0]];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i];
    const last = merged[merged.length - 1];
    if (current.start <= last.end) {
      if (current.end > last.end) {
        last.end = current.end;
      }
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Scrubs C0 (`0x00..0x1f`), DEL (`0x7f`), C1 (`0x80..0x9f`), and Unicode line/paragraph separators
 * (`\u2028`, `\u2029`) from a string to prevent log, header, and UI injection.
 * @param {string} input
 * @returns {string}
 */
export function scrubControlChars(input) {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }
  return input.replace(CONTROL_AND_LINE_SEP_RE, " ").trim();
}

/**
 * Redacts explicit secret values and recognizable Paymos credential patterns (`pk_*`, `rk_*`,
 * `sk_*`, `whsec_*`, `HMAC-SHA256 ...`) across raw, JSON-escaped, `\uXXXX`, `\u{...}`, `\xXX`,
 * multi-level `\u005cu00XX` / `\u005cxXX`, `\/`, and URL/percent-encoded representations in
 * strictly linear O(N) time without Turkish-`'İ'` index drift or lone-surrogate `URIError`.
 * @param {string} input
 * @param {readonly string[]} [secrets]
 * @returns {string}
 */
export function redactSecrets(input, secrets = []) {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }

  const sortedSecrets = sortUniqueSecrets(secrets);
  const states = buildDecodedStates(input);
  const spans = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }

  if (spans.length === 0) {
    return input;
  }

  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return input;
  }

  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      out += input.slice(cursor, span.start);
    }
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) {
    out += input.slice(cursor);
  }
  return out;
}

export function sanitizeHeaders(headers, secrets = []) {
  const safe = new Headers();
  if (headers && typeof headers.forEach === "function") {
    headers.forEach((value, key) => {
      if (SENSITIVE_HEADER_RE.test(key)) {
        safe.set(key, REDACTED);
      } else {
        safe.set(key, scrubControlChars(redactSecrets(value, secrets)));
      }
    });
  }
  return safe;
}

export function sanitizeErrorCause(cause, secrets = []) {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(scrubControlChars(redactSecrets(cause.message, secrets)));
    safeCause.name = scrubControlChars(redactSecrets(cause.name || "Error", secrets));
    return safeCause;
  }
  let serialized;
  try {
    serialized = String(cause);
  } catch {
    serialized = "[Unserializable error cause]";
  }
  return new Error(scrubControlChars(redactSecrets(serialized, secrets)));
}

export function normalizeProblemErrors(rawErrors, secrets = []) {
  if (!Array.isArray(rawErrors)) return [];
  const valid = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const code =
      typeof item.code === "string"
        ? scrubControlChars(redactSecrets(item.code, secrets))
        : "";
    const message =
      typeof item.message === "string"
        ? scrubControlChars(redactSecrets(item.message, secrets))
        : "";
    const field =
      typeof item.field === "string"
        ? scrubControlChars(redactSecrets(item.field, secrets))
        : item.field === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function redactProblemDetails(problem, secrets = []) {
  if (problem === null || typeof problem !== "object" || Array.isArray(problem)) {
    return null;
  }
  const cloned = {};
  if (typeof problem.type === "string") {
    cloned.type = scrubControlChars(redactSecrets(problem.type, secrets));
  }
  if (typeof problem.title === "string") {
    cloned.title = scrubControlChars(redactSecrets(problem.title, secrets));
  }
  if (typeof problem.status === "number" && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === "string") {
    cloned.detail = scrubControlChars(redactSecrets(problem.detail, secrets));
  }
  if (typeof problem.code === "string") {
    cloned.code = scrubControlChars(redactSecrets(problem.code, secrets));
  }
  if (typeof problem.field === "string") {
    cloned.field = scrubControlChars(redactSecrets(problem.field, secrets));
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === "string") {
    cloned.trace_id = scrubControlChars(redactSecrets(problem.trace_id, secrets));
  } else if (problem.trace_id === null) {
    cloned.trace_id = null;
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  } else if (problem.errors === null) {
    cloned.errors = null;
  }
  return cloned;
}

export function parseProblemDetails(rawBody, secrets = []) {
  if (typeof rawBody !== "string" || rawBody.trim() === "") return null;
  try {
    const parsed = safeJsonParse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed, secrets);
  } catch {
    return null;
  }
}

export class PaymosError extends Error {
  constructor(message, options) {
    const secrets = options?.secrets ?? [];
    const safeMessage = scrubControlChars(redactSecrets(message, secrets));
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON() {
    const base = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosError() {
    return this.toJSON();
  },
  configurable: true,
  writable: true,
});

export class PaymosConfigurationError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  constructor(status, rawBody, headers, options) {
    const secrets = options?.secrets ?? [];
    const problem = parseProblemDetails(rawBody, secrets);
    const code = problem?.code || mapStatusToCode(status);
    const detail =
      problem?.detail ||
      problem?.title ||
      `Paymos API request failed with HTTP ${status}.`;
    super(`Paymos API error (HTTP ${status}, ${code}): ${detail}`, { secrets });
    this.status = status;
    this.code = code;
    this.problem = problem;
    this.headers = sanitizeHeaders(headers, secrets);
  }

  toJSON() {
    return {
      ...super.toJSON(),
      status: this.status,
      code: this.code,
      problem: this.problem,
    };
  }
}

function mapStatusToCode(status) {
  switch (status) {
    case 400:
      return "validation";
    case 401:
      return "authentication";
    case 403:
      return "permission";
    case 404:
      return "not_found";
    case 409:
      return "conflict";
    case 410:
      return "gone";
    case 429:
      return "rate_limit";
    case 503:
      return "unavailable";
    default:
      return status >= 500 ? "server" : "api_error";
  }
}
