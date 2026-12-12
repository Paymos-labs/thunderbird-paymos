import { describe, expect, it } from "vitest";
import {
  isPrivateOrReservedHostname,
  isValidApiBaseUrl,
  normalizeApiBaseUrl,
  validateInvoiceId,
  validatePaymentApiKey,
  validatePaymentApiSecret,
  validatePositiveDecimalAmount,
  validateProjectId,
  validateWebhookSecret,
} from "../lib/client.js";
import {
  PaymosConfigurationError,
  PaymosError,
  parseProblemDetails,
  redactSecrets,
  sanitizeErrorCause,
  sanitizeHeaders,
  scrubControlChars,
  toAsciiLowerCase,
} from "../lib/errors.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "../lib/json.js";
import {
  parsePaymosWebhookSignatureHeader,
  signPaymosWebhook,
  verifyAndInspectPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../lib/webhooks.js";

describe("Linear O(N) secret redaction and control scrubbing", () => {
  it("redacts raw, JSON-escaped, Unicode/hex-escaped, nested, and URL-encoded Paymos secrets", () => {
    const secret = "sk_live_TopSecret/Alpha+Beta=99";
    const samples = [
      `Leaked ${secret} here`,
      `JSON ${secret.replace("/", "\\/")}`,
      `Hex \\x73\\x6b_live_TopSecret/Alpha+Beta=99`,
      `Unicode \\u0073\\u006b_live_TopSecret/Alpha+Beta=99`,
      `Brace \\u{73}\\u{6b}_live_TopSecret/Alpha+Beta=99`,
      `Nested \\u005cu0073\\u005cu006b_live_TopSecret/Alpha+Beta=99`,
      `Percent ${encodeURIComponent(secret)}`,
      `Auth HMAC-SHA256 pk_live_abc123:Base64Sig== done`,
      `Webhook whsec_rotation_key_999 leaked`,
      `Payout rk_live_never_allowed leaked`,
    ];

    for (const sample of samples) {
      const redacted = redactSecrets(sample, [secret]);
      expect(redacted).not.toContain("TopSecret");
      expect(redacted).not.toContain("pk_live_abc123");
      expect(redacted).not.toContain("Base64Sig==");
      expect(redacted).not.toContain("whsec_rotation_key_999");
      expect(redacted).not.toContain("rk_live_never_allowed");
      expect(redacted).toContain("[REDACTED]");
    }
  });

  it("handles Turkish dotted capital I (U+0130) without index drift", () => {
    const secret = "sk_live_Alpha+Beta";
    const encoded = encodeURIComponent(secret).toLowerCase();
    const input = `İstanbul İİİ ${encoded} tail`;
    expect(toAsciiLowerCase("İABC")).toBe("İabc");
    const redacted = redactSecrets(input, [secret]);
    expect(redacted).toBe("İstanbul İİİ [REDACTED] tail");
  });

  it("handles unpaired UTF-16 surrogates in both input and secrets without throwing URIError", () => {
    const weirdSecret = "sk_live_part\uD800tail";
    const input = `prefix \uD800 ${weirdSecret} \uDFFF suffix`;
    const redacted = redactSecrets(input, [weirdSecret]);
    expect(redacted).not.toContain("sk_live_part");
    expect(redacted).toContain("[REDACTED]");
  });

  it("scrubs C0, DEL, C1, and Unicode U+2028/U+2029 line separators", () => {
    const dirty = "line1\u0000\u0007\r\nline2\u007f\u0085\u2028line3\u2029";
    expect(scrubControlChars(dirty)).toBe("line1 line2 line3");
  });

  it("executes in linear O(N) time on large adversarial escape inputs without ReDoS", () => {
    const bigNoise = "\\u0041".repeat(8_000) + " pk_live_secret_tail_99";
    const started = Date.now();
    const out = redactSecrets(bigNoise);
    expect(Date.now() - started).toBeLessThan(2000);
    expect(out).not.toContain("pk_live_secret_tail_99");
    expect(out).toContain("[REDACTED]");
  });

  it("sanitizes sensitive HTTP headers, error causes, and RFC 9457 Problem Details", () => {
    const headers = new Headers({
      Authorization: "HMAC-SHA256 pk_live_abc:sig",
      "X-Webhook-Signature": "t=1700000000,v1=abcd",
      "X-Custom-Token": "tok_123",
      "X-Request-Id": "req_123 pk_live_xyz99",
    });
    const clean = sanitizeHeaders(headers, ["pk_live_xyz99"]);
    expect(clean.get("authorization")).toBe("[REDACTED]");
    expect(clean.get("x-webhook-signature")).toBe("[REDACTED]");
    expect(clean.get("x-custom-token")).toBe("[REDACTED]");
    expect(clean.get("x-request-id")).toBe("req_123 [REDACTED]");

    const rawHeaderMap = new Map([["x-trace", "trace_1\r\nInjected: pk_live_xyz99"]]);
    const cleanMap = sanitizeHeaders(rawHeaderMap, ["pk_live_xyz99"]);
    expect(cleanMap.get("x-trace")).toBe("trace_1 Injected: [REDACTED]");

    const cause = sanitizeErrorCause(new Error("boom sk_live_cause99\r\nnext"), [
      "sk_live_cause99",
    ]);
    expect(cause?.message).toBe("boom [REDACTED] next");

    const err = new PaymosError("failed with whsec_err99", {
      secrets: ["whsec_err99"],
      cause: new Error("root pk_live_root99"),
    });
    expect(err.toJSON()).toEqual({
      name: "PaymosError",
      message: "failed with [REDACTED]",
      cause: { name: "Error", message: "root [REDACTED]" },
    });

    const parsed = parseProblemDetails(
      JSON.stringify({
        status: 400,
        code: "validation_failed",
        detail: "bad sk_test_leak123",
        errors: [{ code: "invalid", field: "amount", message: "nope whsec_leak99" }],
      }),
      ["sk_test_leak123", "whsec_leak99"],
    );
    expect(parsed?.detail).toBe("bad [REDACTED]");
    expect(parsed?.errors?.[0]?.message).toBe("nope [REDACTED]");
  });
});

describe("Anti-SSRF URL validation and Payment-key-only enforcement", () => {
  it("accepts canonical public https:// API base URLs", () => {
    expect(normalizeApiBaseUrl()).toBe("https://api.paymos.io");
    expect(normalizeApiBaseUrl("https://api.paymos.io/")).toBe("https://api.paymos.io");
    expect(isValidApiBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isPrivateOrReservedHostname("api.paymos.io")).toBe(false);
  });

  it("rejects cleartext http://, userinfo, non-root paths, queries, fragments, and invalid ports", () => {
    const blocked = [
      "http://api.paymos.io",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io#hash",
      "https://api.paymos.io:0",
      "https://api.paymos.io:99999",
      "https://api%2epaymos.io",
    ];
    for (const url of blocked) {
      expect(isValidApiBaseUrl(url), `expected rejected: ${url}`).toBe(false);
    }
  });

  it("rejects loopback, RFC 1918, CGNAT, cloud metadata, non-global IPv6, octal/hex IPv4, and internal suffixes", () => {
    const blocked = [
      "https://localhost",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://172.16.0.1",
      "https://192.168.1.1",
      "https://100.64.0.1",
      "https://[::1]",
      "https://[fe80::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[2001:db8::1]",
      "https://0177.0.0.1",
      "https://2130706433",
      "https://0x7f000001",
      "https://api.internal",
      "https://service.local",
      "https://printer.home.arpa",
      "https://host.localhost",
    ];
    for (const url of blocked) {
      expect(isValidApiBaseUrl(url), `expected rejected: ${url}`).toBe(false);
    }
  });

  it("enforces Payment keys (pk_*) only, rejecting Payout keys (rk_*), rs_* secrets, and env mismatches", () => {
    expect(validatePaymentApiKey("pk_live_abc123")).toEqual({
      apiKey: "pk_live_abc123",
      env: "live",
    });
    expect(validatePaymentApiSecret("sk_live_secret123", "live")).toBe("sk_live_secret123");
    expect(validateWebhookSecret("whsec_valid_123")).toBe("whsec_valid_123");
    expect(validateProjectId("prj_1")).toBe("prj_1");
    expect(validateInvoiceId("inv_1")).toBe("inv_1");
    expect(validatePositiveDecimalAmount("47.00")).toBe("47.00");

    expect(() => validatePaymentApiKey("rk_live_payout123")).toThrow(PaymosConfigurationError);
    expect(() => validatePaymentApiKey("rk_test_payout123")).toThrow(/Payout API keys/);
    expect(() => validatePaymentApiSecret("rs_live_legacy123", "live")).toThrow(
      PaymosConfigurationError,
    );
    expect(() => validatePaymentApiSecret("sk_test_wrongenv", "live")).toThrow(/mismatch/i);
    expect(() => validateWebhookSecret("sk_live_wrong_prefix")).toThrow(PaymosConfigurationError);
    expect(() => validatePositiveDecimalAmount("0.00")).toThrow(PaymosConfigurationError);
    expect(() => validatePositiveDecimalAmount("-5.00")).toThrow(PaymosConfigurationError);
    expect(() => validateProjectId("inv_wrong")).toThrow(PaymosConfigurationError);
    expect(() => validateInvoiceId("../etc")).toThrow(PaymosConfigurationError);

    try {
      validatePaymentApiKey("rk_live_SuperSecretPayout999");
      expect.unreachable();
    } catch (err) {
      expect(err.message).not.toContain("SuperSecretPayout999");
    }
  });
});

describe("Safe JSON parser and offline webhook edge cases", () => {
  it("blocks deep nesting (> 64) while allowing brackets inside string literals", () => {
    const deep = "[".repeat(65) + "]".repeat(65);
    expect(() => safeJsonParse(deep)).toThrow(JsonNestingDepthError);

    const bracketsInString = JSON.stringify({ note: "[".repeat(100) });
    expect(safeJsonParse(bracketsInString)).toEqual({ note: "[".repeat(100) });
  });

  it("blocks prototype-polluting keys (__proto__, constructor, prototype)", () => {
    expect(() => safeJsonParse('{"__proto__":{"polluted":true}}')).toThrow(UnsafeJsonKeyError);
    expect(() => safeJsonParse('{"nested":{"constructor":{}}}')).toThrow(UnsafeJsonKeyError);
    expect(() => safeJsonParse('{"prototype":{}}')).toThrow(UnsafeJsonKeyError);

    const unsafeObj = Object.create(null);
    unsafeObj.constructor = "bad";
    expect(hasUnsafeOwnKeys(unsafeObj)).toBe(true);
  });

  it("supports dual-v1 and secret-array rotation via Headers object", async () => {
    const rawBody =
      '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    const signed = await signPaymosWebhook({
      secret: "whsec_primary_1",
      secondarySecret: "whsec_secondary_2",
      timestamp: 1700000000,
      rawBody,
    });

    const matchSecond = await verifyPaymosWebhookSignature({
      secret: ["whsec_unrelated", "whsec_secondary_2"],
      headers: new Headers({ "X-Webhook-Signature": signed.header }),
      rawBody,
      nowSeconds: 1700000010,
      toleranceSeconds: 300,
    });
    expect(matchSecond.valid).toBe(true);
    expect(matchSecond.matchedIndex).toBe(1);
    expect(matchSecond.matchedSecretIndex).toBe(1);
    expect(matchSecond.skewSeconds).toBe(10);
  });

  it("rejects stale timestamps, oversized bodies, duplicate headers, empty secrets, and malformed headers", async () => {
    const rawBody =
      '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    const signed = await signPaymosWebhook({
      secret: "whsec_primary_1",
      timestamp: 1700000000,
      rawBody,
    });

    const stale = await verifyPaymosWebhookSignature({
      secret: "whsec_primary_1",
      signatureHeader: signed.header,
      rawBody,
      nowSeconds: 1700000500,
      toleranceSeconds: 300,
    });
    expect(stale.valid).toBe(false);
    expect(stale.reason).toBe("timestamp_skew");

    const tooLarge = await verifyPaymosWebhookSignature({
      secret: "whsec_primary_1",
      signatureHeader: signed.header,
      rawBody,
      maxBodyBytes: 10,
      nowSeconds: 1700000000,
    });
    expect(tooLarge.valid).toBe(false);
    expect(tooLarge.reason).toBe("payload_too_large");

    const dupHeaders = await verifyPaymosWebhookSignature({
      secret: "whsec_primary_1",
      headers: {
        "x-webhook-signature": signed.header,
        "X-Webhook-Signature": signed.header,
      },
      rawBody,
      nowSeconds: 1700000000,
    });
    expect(dupHeaders.valid).toBe(false);
    expect(dupHeaders.reason).toBe("malformed_header");

    const emptySecret = await verifyPaymosWebhookSignature({
      secret: "",
      signatureHeader: signed.header,
      rawBody,
      nowSeconds: 1700000000,
    });
    expect(emptySecret.valid).toBe(false);
    expect(emptySecret.reason).toBe("empty_secret");

    expect(parsePaymosWebhookSignatureHeader("t=01700000000,v1=" + "a".repeat(64))).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000, v1=" + "a".repeat(64))).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000,v1=" + "A".repeat(64))).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000,v2=" + "a".repeat(64))).toBeNull();
  });

  it("rejects prototype-polluting JSON and invalid UTF-8 bytes in verifyAndInspectPaymosWebhook", async () => {
    const pollutedBody =
      '{"event_id":"evt_bad","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}';
    const pollutedSigned = await signPaymosWebhook({
      secret: "whsec_primary_1",
      timestamp: 1700000000,
      rawBody: pollutedBody,
    });
    const inspected = await verifyAndInspectPaymosWebhook({
      secret: "whsec_primary_1",
      signatureHeader: pollutedSigned.header,
      rawBody: pollutedBody,
      nowSeconds: 1700000000,
    });
    expect(inspected.ok).toBe(false);
    expect(inspected.stage).toBe("payload");
    expect(inspected.reason).toBe("unsafe_json_payload");

    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
    const utf8Signed = await signPaymosWebhook({
      secret: "whsec_primary_1",
      timestamp: 1700000000,
      rawBody: invalidUtf8,
    });
    const utf8Res = await verifyAndInspectPaymosWebhook({
      secret: "whsec_primary_1",
      signatureHeader: utf8Signed.header,
      rawBody: invalidUtf8,
      nowSeconds: 1700000000,
    });
    expect(utf8Res.ok).toBe(false);
    expect(utf8Res.stage).toBe("payload");
    expect(utf8Res.reason).toBe("invalid_utf8");
  });
});
