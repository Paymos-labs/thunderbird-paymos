# Paymos Crypto Payments for Thunderbird (`thunderbird-paymos`)

Official plain, unobfuscated JavaScript **Thunderbird MailExtension** (`paymos-payments@paymos.io`, `v1.0.0`, Manifest V3 for Thunderbird 128+) by **Paymos Labs** for creating Paymos crypto payment invoices, inserting clean payment blocks directly into Thunderbird emails (both HTML and plain-text), checking live invoice status, and verifying `X-Webhook-Signature` webhooks 100% offline — with **zero runtime dependencies**, **zero bundler/minification**, and **minimal least-privilege permissions**.

- **Paymos Platform:** https://paymos.io
- **Developer Documentation:** https://paymos.io/docs/overview
- **Webhooks Guide:** https://paymos.io/docs/webhooks
- **Supported Assets & Currencies:** https://paymos.io/docs/supported-currencies
- **Source Repository:** https://github.com/Paymos-labs/thunderbird-paymos
- **Security Contact:** security@paymos.io
- **License:** MIT

## Supported Assets, Networks & Currencies

Paymos is a custodial crypto payment processor with a unified double-entry merchant balance per asset, a standard **1.0%** incoming processing fee, and **0% withdrawal commission** (standard blockchain network fee only):

- **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset:** `XAUT` *(gold-backed asset, tracked separately from stablecoins)*
- **13 mainnet deposit networks (canonical API wire codes):**
  `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 mainnet withdrawal networks:** `NEAR` and `SUI` are deposit-only.
- **45 ISO-4217 fiat invoicing currencies:** `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `JPY`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `KRW`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `VND`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `CLP`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BHD`, `BMD`, `KWD`, `LKR`, `MMK`, `SAR`, `TWD`
- **Single canonical API origin:** `https://api.paymos.io` (shared by Sandbox `pk_test_*` and Live `pk_live_*` keys)

## Features

1. **Compose Toolbar Button (`Insert Paymos Payment Link`):**
   - Open any Thunderbird compose window and click the **Paymos** toolbar button.
   - Enter the amount, choose any of the 45 fiat currencies, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), or gold-backed `XAUT`, optionally pick one of the 13 crypto deposit networks (for crypto-priced invoices; `TRC20` for Tron), and add an optional product title and order reference.
   - Signs `POST https://api.paymos.io/v1/invoices` locally with Web Crypto `crypto.subtle` HMAC-SHA256 (`Authorization: HMAC-SHA256 <key>:<base64>`, `X-Request-Timestamp`), validates that the returned `payment_url` belongs to `https://paymos.io` / `https://*.paymos.io`, and inserts a formatted payment block directly into your email draft (above your `-- ` / `.moz-signature` email signature) in both **HTML** and **plain-text** compose modes.
2. **Check Invoice Status (`GET /v1/invoices/{id}`):**
   - Inspect live invoice status (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), mode (`Live`/`Sandbox`), amount, network, and validated checkout URL directly from the popup.
3. **100% Offline Webhook Verifier:**
   - Paste an `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`) and raw JSON webhook payload to verify signatures locally via constant-time Web Crypto `crypto.subtle.verify` with dual-`v1=` & secret-rotation support, configurable replay tolerance (`0..86400s`), and canonical event validation across all 18 Paymos webhook event types — zero network calls.
4. **Settings & Live Clock-Skew Test (`GET /v1/time`):**
   - Configure Payment API Key (`pk_live_*` / `pk_test_*`), API Signing Secret (`sk_live_*` / `sk_test_*`), optional default Project ID (`prj_*`), optional Webhook Secret (`whsec_*`), and default currency in Thunderbird's Add-on Options page with masked inputs, one-click credential clearing, and live `GET /v1/time` reachability & clock-skew checks.

## Permissions & Privacy

`thunderbird-paymos` requests only the minimum Manifest V3 permissions needed:

| Permission | Purpose |
|---|---|
| `compose` | Read and update the active compose window body when you click **Create & Insert into Email**. |
| `storage` | Store your Paymos Payment API credentials and preferences locally in `browser.storage.local`. |
| `https://api.paymos.io/*` | Communicate exclusively with the canonical Paymos Merchant API origin. |

No `<all_urls>`, no `messagesRead`, no `tabs`, no analytics, and no remote scripts. See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md) for full details.

## Installation

### From Thunderbird Add-ons (ATN)
1. Open Thunderbird (`>= 128.0`) and go to **Tools → Add-ons and Themes**.
2. Search for **Paymos Crypto Payments** (`paymos-payments@paymos.io`) and click **Add to Thunderbird**.
3. Open the add-on's **Preferences / Options** to save your Paymos Payment API key (`pk_live_*` or `pk_test_*`) and signing secret (`sk_live_*` or `sk_test_*`).

### Manual `.xpi` Installation
1. Download `paymos-thunderbird-1.0.0.xpi` from [GitHub Releases](https://github.com/Paymos-labs/thunderbird-paymos/releases) or build it locally with `npm run build`.
2. In Thunderbird, open **Add-ons and Themes → gear icon → Install Add-on From File…** and select `paymos-thunderbird-1.0.0.xpi`.

## Development & Building Locally

```bash
npm ci
npm test           # Run Vitest conformance, security, compose, client, and package tests
npm run build      # Lint packaged source & build deterministic dist/paymos-thunderbird-1.0.0.xpi
```
