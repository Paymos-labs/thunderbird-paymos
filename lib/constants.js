/**
 * Canonical Paymos API constants, supported assets, networks, fiat currencies,
 * invoice statuses, and webhook event types for `thunderbird-paymos`.
 */

export const PAYMOS_ADDON_ID = "paymos-payments@paymos.io";
export const PAYMOS_ADDON_VERSION = "1.0.0";
export const PAYMOS_USER_AGENT = `paymos-thunderbird/${PAYMOS_ADDON_VERSION}`;

export const PAYMOS_API_BASE_URL = "https://api.paymos.io";
export const PAYMOS_API_ORIGIN_PATTERN = "https://api.paymos.io/*";
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp";
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_BASE_DELAY_MS = 150;
export const MAX_RETRY_DELAY_MS = 30_000;

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const MAX_SAFE_UNIX_SECONDS = 8_640_000_000_000;

/**
 * Supported Paymos stablecoins (4).
 * `XAUT` is a gold-backed asset tracked separately in `PAYMOS_GOLD_BACKED_ASSETS`.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"]);

/** Supported Paymos gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"]);

/**
 * All 5 accepted Paymos crypto assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * and 1 gold-backed asset (`XAUT`).
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze(["USDT", "USDC", "USD1", "DAI", "XAUT"]);

/**
 * All 13 mainnet networks supported for deposits (invoices and Payment Channels).
 * Tron uses the canonical API code `TRC20` (never `tron`).
 */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
]);

/**
 * All 11 mainnet networks supported for withdrawals.
 * `NEAR` and `SUI` are deposit-only and are excluded from withdrawal routes.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
]);

/** Networks accepted for deposits that cannot be used for withdrawals. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"]);

/** Exact 45 ISO-4217 fiat currency codes supported for Paymos invoice pricing. */
export const PAYMOS_FIAT_CURRENCIES = Object.freeze([
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "CAD",
  "AUD",
  "NZD",
  "JPY",
  "PLN",
  "CZK",
  "DKK",
  "SEK",
  "NOK",
  "HUF",
  "RUB",
  "UAH",
  "GEL",
  "CNY",
  "HKD",
  "KRW",
  "INR",
  "IDR",
  "MYR",
  "PHP",
  "THB",
  "VND",
  "PKR",
  "SGD",
  "BRL",
  "MXN",
  "ARS",
  "CLP",
  "TRY",
  "AED",
  "ILS",
  "NGN",
  "ZAR",
  "BDT",
  "BHD",
  "BMD",
  "KWD",
  "LKR",
  "MMK",
  "SAR",
  "TWD",
]);

/** All 50 supported invoice pricing currencies (45 fiat currencies + 5 crypto assets). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_FIAT_CURRENCIES,
  ...PAYMOS_CRYPTO_ASSETS,
]);

/** Canonical Paymos invoice statuses (9). */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
]);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
]);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
]);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
]);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
]);

/** Canonical Paymos resource and credential identifier prefixes. */
export const PAYMOS_ID_PREFIXES = Object.freeze({
  paymentKey: "pk_",
  payoutKey: "rk_",
  apiSecret: "sk_",
  webhookSecret: "whsec_",
  invoice: "inv_",
  withdrawal: "wdr_",
  paymentChannel: "pc_",
  paymentChannelDeposit: "pcd_",
  event: "evt_",
  project: "prj_",
  price: "price_",
});

const STABLECOIN_SET = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET = new Set(PAYMOS_INVOICE_STATUSES);

export const PAYMOS_WEBHOOK_EVENT_SET = new Set(PAYMOS_WEBHOOK_EVENTS);

export function isPaymosStablecoin(value) {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value) {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value) {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value) {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosSupportedCurrency(value) {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value) {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value) {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value) {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value) {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEvent(value) {
  return typeof value === "string" && PAYMOS_WEBHOOK_EVENT_SET.has(value);
}
