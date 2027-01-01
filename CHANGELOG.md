# Changelog — `thunderbird-paymos`

All notable changes to the **Paymos Crypto Payments** Thunderbird MailExtension (`paymos-payments@paymos.io`) are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-12

### Added
- Plain, unobfuscated JavaScript Manifest V3 Thunderbird MailExtension (`strict_min_version: "128.0"`) with zero runtime dependencies and minimal permissions (`compose`, `storage`, `https://api.paymos.io/*`).
- Compose toolbar (`compose_action`) and main toolbar (`action`) popup supporting:
  - Creating Paymos invoices (`POST /v1/invoices`) across 45 ISO-4217 fiat currencies, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT`, and 13 deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`).
  - Safe insertion of formatted payment blocks into both HTML and plain-text Thunderbird compose drafts directly above signatures (`.moz-signature` / `-- `) and quoted threads (`.moz-cite-prefix` / `blockquote[type="cite"]`).
  - Live invoice status lookups (`GET /v1/invoices/{id}`).
  - 100% offline `X-Webhook-Signature` HMAC-SHA256 verification with dual-`v1=` & secret-rotation support across all 18 canonical Paymos webhook event types.
- Add-on Options page (`options_ui`) with Payment-key-only validation (`pk_live_*` / `pk_test_*`, rejecting Payout `rk_*` and `rs_*` keys), masked inputs, one-click credential clearing, live `storage.onChanged` synchronization, and `GET /v1/time` clock-skew diagnostics.
- Security hardening: Web Crypto canonical HMAC-SHA256 signing, fail-closed redirect refusal, streaming 10 MiB response caps, linear O(N) secret redaction (immune to Turkish `'İ'` drift, lone surrogates, and ReDoS), strict `https://paymos.io` / `https://*.paymos.io` checkout URL validation, hardened HTML5 serialization, and deterministic PKZIP `.xpi` packaging verified with `@thunderbirdops/webext-linter`.
