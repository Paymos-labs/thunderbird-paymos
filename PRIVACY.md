# Privacy Policy — Paymos Crypto Payments for Thunderbird (`thunderbird-paymos`)

**Effective Date:** December 12, 2026  
**Add-on ID:** `paymos-payments@paymos.io`  
**Publisher:** Paymos Labs

This privacy policy describes how the **Paymos Crypto Payments** Thunderbird MailExtension (`thunderbird-paymos`) handles local settings, email drafts, and network requests.

## 1. Data Stored Locally on Your Device

When you configure the add-on in Thunderbird's Options page, the following settings are stored exclusively on your local machine in Thunderbird's extension storage (`browser.storage.local`):

- Paymos Payment API Key (`pk_live_*` or `pk_test_*`)
- Paymos API Signing Secret (`sk_live_*` or `sk_test_*`)
- Optional default Paymos Project ID (`prj_*`)
- Optional Paymos Webhook Signing Secret (`whsec_*`)
- Default invoice pricing currency (e.g., `USD`, `EUR`, `USDT`)

You can delete all stored credentials at any time using the **Clear Saved Credentials** button in the add-on's Settings page, or by uninstalling the add-on.

## 2. Data Sent to Paymos (`https://api.paymos.io`)

`thunderbird-paymos` communicates **only** with the canonical Paymos Merchant API origin (`https://api.paymos.io`) and **only** when you explicitly trigger an action:

- **Create Invoice (`POST https://api.paymos.io/v1/invoices`):** Sends the invoice parameters you enter in the popup (amount, currency, project ID, optional deposit network, optional product title, and order reference) signed with a local Web Crypto HMAC-SHA256 request signature (`Authorization: HMAC-SHA256 <api_key>:<signature>` and `X-Request-Timestamp`). Your API Signing Secret (`sk_*`) is never transmitted over the network.
- **Check Invoice Status (`GET https://api.paymos.io/v1/invoices/{id}`):** Sends the invoice ID you enter together with a local HMAC-SHA256 request signature to retrieve current invoice status.
- **Test API Connection (`GET https://api.paymos.io/v1/time`):** Sends an unauthenticated request to check API reachability and local clock skew.

Requests are sent with `credentials: "omit"`, `cache: "no-store"`, and `redirect: "manual"` (all redirects are refused).

## 3. Data Never Collected or Transmitted

- **No mail reading or background scanning:** The add-on does not request `messagesRead`, `accountsRead`, `tabs`, or `<all_urls>`. It never reads your inbox, folders, contacts, or email recipients.
- **Active draft insertion only on explicit click:** When you click **Create & Insert into Email** inside a compose window, the add-on reads only the active compose draft's body locally in Thunderbird to insert the Paymos payment block above your signature/quoted text. Your email body and recipients are never sent to Paymos or any third party.
- **100% offline webhook verification:** The **Verify Webhook** tab computes HMAC-SHA256 verification entirely locally via Web Crypto (`crypto.subtle.verify`) with zero network calls.
- **No analytics, telemetry, ads, or third-party tracking:** Zero external scripts, pixels, or analytics SDKs are loaded or bundled.

## 4. Contact

For privacy or security questions, contact **security@paymos.io** or visit https://paymos.io/docs/overview.
