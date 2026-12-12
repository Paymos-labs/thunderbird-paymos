# Security Policy — `thunderbird-paymos`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (or via https://paymos.io/docs/overview). Do not open public GitHub issues for undisclosed security vulnerabilities.

## Security Architecture & Threat Model

### 1. Zero-Bundler, Plain Unobfuscated Source & Least-Privilege Manifest
- **Plain Human-Readable ES Modules:** Every file packaged inside `paymos-thunderbird-1.0.0.xpi` is plain, unminified, unobfuscated JavaScript (`type="module"`), HTML, and CSS with zero third-party runtime dependencies so `addons.thunderbird.net` reviewers and users can inspect every line directly.
- **Minimal Permissions Only:** Declares only `["compose", "storage"]` and `"host_permissions": ["https://api.paymos.io/*"]`. Does **not** request `<all_urls>`, `messagesRead`, `accountsRead`, `tabs`, or any background mail-scanning permissions.
- **Strict Content Security Policy (MV3):** Enforces `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; connect-src https://api.paymos.io; base-uri 'none'; form-action 'none';` with zero inline scripts, zero dynamic code evaluation, and zero raw HTML string injection into extension pages.

### 2. Credential Least Privilege & Redaction
- **Payment Keys Only (`pk_live_*` / `pk_test_*`):** Only invoice endpoints (`POST /v1/invoices`, `GET /v1/invoices/{id}`) and unauthenticated server time (`GET /v1/time`) are ever called. Payout API keys (`rk_live_*` / `rk_test_*`), non-canonical secret prefixes (`rs_*`), and live/test environment mismatches are rejected fail-closed before saving or signing.
- **Local Extension Storage Only:** Credentials are saved in Thunderbird `browser.storage.local` behind password-masked `autocomplete="off"` inputs with a one-click **Clear Saved Credentials** control. The signing secret (`sk_*`) is used solely by `crypto.subtle` to compute HMAC-SHA256 request signatures and is never sent over the network.
- **Linear O(N) Secret Redaction:** All UI feedback, errors, and sanitized HTTP headers pass through `redactSecrets()` and `scrubControlChars()`, covering raw, JSON-escaped, `\uXXXX`, `\u{...}`, `\xXX`, multi-level `\u005cu00XX`, `\/`, and URL/percent-encoded representations in O(N) time without ReDoS, Turkish `'İ'` index drift, or lone-surrogate `URIError`.

### 3. Transport & Anti-SSRF Controls
- **Single Canonical Public HTTPS Origin (`https://api.paymos.io`):** Rejects cleartext `http://`, userinfo (`@`), non-root paths, query strings, fragments, backslashes, non-ASCII characters, invalid ports, loopback (`localhost`, `127.0.0.1`, `[::1]`), RFC 1918 private networks, CGNAT (`100.64.0.0/10`), link-local/cloud metadata (`169.254.0.0/16`), non-global/special-purpose IPv6, octal/hex/decimal integer IPv4 obfuscation, and internal suffixes (`.localhost`, `.local`, `.internal`, `.home.arpa`, `.localdomain`, `.lan`, `.arpa`).
- **Fail-Closed Redirect Refusal:** Uses `fetch(..., { redirect: "manual" })` and refuses all `3xx` and `opaqueredirect` responses so signed `Authorization` headers are never forwarded to another origin.
- **Bounded Streaming & Safe JSON Parsing:** Enforces a 10 MiB streaming response byte cap, per-attempt `AbortController` timeouts, safe retries (`GET`/`HEAD`/`OPTIONS` on `5xx`/transient errors and `GET`/`HEAD`/`OPTIONS`/`POST` on `429` with capped `Retry-After`), strict UTF-8 decoding, O(N) JSON nesting-depth caps (64), and prototype-pollution rejection (`__proto__`, `constructor`, `prototype`).

### 4. Email Compose Injection & Phishing Defense
- **Strict Hosted Checkout URL Validation:** Every returned `payment_url` is validated by `validateSafePaymentUrl()` — requiring clean public `https://` on `paymos.io` or `*.paymos.io` without whitespace, control characters, quotes, angle brackets, backslashes, backticks, brackets, or parentheses (blocking `javascript:`, `data:`, and phishing redirects).
- **Safe Compose Insertion:** HTML compose drafts are modified via `DOMParser`, `document.createElement` + `.textContent` + `.setAttribute`, and direct DOM tree serialization (never unescaped string interpolation). Plain-text compose drafts strip control and Unicode `Cf` invisible/bidi characters before inserting cleanly above the `-- ` email signature delimiter.

### 5. 100% Offline Webhook Integrity
- **Zero-Network Web Crypto Verification:** `verifyPaymosWebhookSignature()` validates `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]` completely offline using constant-time `crypto.subtle.verify` across every `(secret, signature)` pair without short-circuiting, supporting dual-`v1=` secret rotation and configurable replay tolerance (`0..86400s`, default `300s`).
