/**
 * Strict Paymos checkout URL validation and XSS-free Thunderbird compose body insertion
 * (supporting both plain-text emails and HTML emails via safe DOM nodes).
 */

import { isPrivateOrReservedHostname, isValidApiBaseUrl, validateInvoiceId } from "./client.js";
import { MAX_SAFE_UNIX_SECONDS } from "./constants.js";
import { redactSecrets, scrubControlChars, toAsciiLowerCase } from "./errors.js";
import { isWellFormedUtf8String } from "./utf8.js";

const UNSAFE_PAYMENT_URL_CHAR_RE = /[^\x21-\x7e]|["'<>\\`{}()[\]]/;
const CANONICAL_PORT_RE = /^[1-9]\d{0,4}$/;
const UNICODE_FORMAT_RE = /\p{Cf}/gu;
const SAFE_STATUS_TOKEN_RE = /^[a-z0-9_]{1,40}$/;

const HTML_VOID_ELEMENTS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

const HTML_RAWTEXT_ELEMENTS = new Set([
  "style",
  "script",
  "xmp",
  "iframe",
  "noembed",
  "noframes",
  "plaintext",
]);

const HTML_LEADING_NEWLINE_ELEMENTS = new Set(["pre", "textarea", "listing"]);

/**
 * Escapes HTML special characters for safe text/attribute serialization.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  if (typeof value !== "string" || value.length === 0) return "";
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

/**
 * Strips control characters, Unicode `Cf` invisible/bidi format characters, and secrets.
 * @param {unknown} value
 * @param {readonly string[]} [secrets]
 * @returns {string}
 */
export function sanitizeEmailText(value, secrets = []) {
  if (value === null || value === undefined) return "";
  const raw = typeof value === "string" ? value : String(value);
  return scrubControlChars(redactSecrets(raw, secrets))
    .replace(UNICODE_FORMAT_RE, "")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Restricts invoice status values to canonical lowercase tokens (`[a-z0-9_]{1,40}`).
 * @param {unknown} status
 * @returns {string}
 */
export function sanitizeInvoiceStatus(status) {
  if (typeof status !== "string") return "unknown";
  const normalized = toAsciiLowerCase(scrubControlChars(status).replace(UNICODE_FORMAT_RE, ""));
  return SAFE_STATUS_TOKEN_RE.test(normalized) ? normalized : "unknown";
}

export function isPaymosCheckoutHostname(hostname) {
  const lower = toAsciiLowerCase(hostname);
  return lower === "paymos.io" || lower.endsWith(".paymos.io");
}

/**
 * Strictly validates a hosted checkout `payment_url` against XSS (`javascript:`, `data:`),
 * HTML/URL breakout (`"`, `'`, `<`, `>`, whitespace, backticks, brackets), percent-encoded/octal
 * host spoofing, SSRF (private/loopback/metadata IPs), userinfo spoofing (`@`), and untrusted
 * phishing domains (strictly restricted to `paymos.io` / `*.paymos.io` by default).
 * @param {unknown} url
 * @param {{ readonly allowExternalPublicHttps?: boolean }} [options]
 * @returns {string | null}
 */
export function validateSafePaymentUrl(url, options = {}) {
  if (typeof url !== "string") return null;
  const cleaned = url.trim();
  if (cleaned.length === 0 || cleaned.length > 2_048) return null;
  if (!isWellFormedUtf8String(cleaned)) return null;
  if (UNSAFE_PAYMENT_URL_CHAR_RE.test(cleaned)) return null;
  if (toAsciiLowerCase(cleaned.slice(0, 8)) !== "https://") return null;

  const afterScheme = cleaned.slice(8);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.length === 0 || rawAuthority.includes("@")) return null;

  let rawHost;
  let rawPort;
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    if (closeIdx === -1) return null;
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    const afterBracket = rawAuthority.slice(closeIdx + 1);
    if (afterBracket.length > 0) {
      if (!afterBracket.startsWith(":")) return null;
      rawPort = afterBracket.slice(1);
    }
  } else {
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx !== -1) {
      if (rawAuthority.indexOf(":", colonIdx + 1) !== -1) return null;
      rawHost = rawAuthority.slice(0, colonIdx);
      rawPort = rawAuthority.slice(colonIdx + 1);
    } else {
      rawHost = rawAuthority;
    }
  }

  if (rawHost.length === 0 || rawHost.includes("%")) return null;

  if (rawPort !== undefined) {
    if (!CANONICAL_PORT_RE.test(rawPort)) return null;
    const portNum = Number(rawPort);
    if (!Number.isSafeInteger(portNum) || portNum < 1 || portNum > 65_535) return null;
  }

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  const rawHostLower = toAsciiLowerCase(rawHost);
  const host = toAsciiLowerCase(parsed.hostname);
  if (host.length === 0 || host.includes("%")) return null;

  if (!rawHostLower.startsWith("[") && rawHostLower !== host) {
    return null;
  }

  const hostForCheck = rawHostLower.startsWith("[")
    ? host.startsWith("[")
      ? host
      : `[${host}]`
    : host;
  if (isPrivateOrReservedHostname(hostForCheck)) return null;

  const rawOrigin = rawPort ? `https://${rawHostLower}:${rawPort}` : `https://${rawHostLower}`;
  if (!isValidApiBaseUrl(rawOrigin)) return null;

  if (options.allowExternalPublicHttps !== true && !isPaymosCheckoutHostname(host)) {
    return null;
  }

  return cleaned;
}

/**
 * Opens a validated Paymos HTTPS URL via Thunderbird's `windows.openDefaultBrowser`,
 * falling back to `tabs.create({ url })` and then `globalThis.open(...)`.
 * Catches both synchronous throws and rejected promises at every step.
 * @param {unknown} url
 * @param {Record<string, any> | null | undefined} extApi
 * @returns {Promise<boolean>}
 */
export async function openSafeExternalUrl(url, extApi) {
  const safeUrl = validateSafePaymentUrl(url);
  if (!safeUrl) {
    return false;
  }

  const openDefault = extApi?.windows?.openDefaultBrowser;
  if (typeof openDefault === "function") {
    try {
      await openDefault.call(extApi.windows, safeUrl);
      return true;
    } catch {
      // Fall through to tabs.create fallback.
    }
  }

  const createTab = extApi?.tabs?.create;
  if (typeof createTab === "function") {
    try {
      await createTab.call(extApi.tabs, { url: safeUrl });
      return true;
    } catch {
      // Fall through to window.open fallback.
    }
  }

  if (typeof globalThis.open === "function") {
    try {
      const opened = globalThis.open(safeUrl, "_blank", "noopener,noreferrer");
      return Boolean(opened);
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Configures an `<a>` element with a validated Paymos HTTPS URL and intercepts clicks
 * via `openSafeExternalUrl()` when Thunderbird extension navigation APIs are available.
 * Invokes `onError(safeUrl)` if all opening strategies fail; never throws synchronously.
 * @param {HTMLAnchorElement} anchorEl
 * @param {unknown} url
 * @param {Record<string, any> | null | undefined} extApi
 * @param {(safeUrl: string) => void} [onError]
 * @returns {boolean}
 */
export function wireSafeExternalLink(anchorEl, url, extApi, onError) {
  const safeUrl = validateSafePaymentUrl(url);
  if (!anchorEl || !safeUrl) {
    return false;
  }
  anchorEl.setAttribute("href", safeUrl);
  anchorEl.setAttribute("target", "_blank");
  anchorEl.setAttribute("rel", "noopener noreferrer");
  anchorEl.addEventListener("click", (event) => {
    const hasExtNav =
      typeof extApi?.windows?.openDefaultBrowser === "function" ||
      typeof extApi?.tabs?.create === "function";
    if (!hasExtNav) {
      return;
    }
    event.preventDefault();
    openSafeExternalUrl(safeUrl, extApi)
      .then((ok) => {
        if (!ok && typeof onError === "function") {
          onError(safeUrl);
        }
      })
      .catch(() => {
        if (typeof onError === "function") {
          onError(safeUrl);
        }
      });
  });
  return true;
}

export function formatUnixSecondsIso(seconds) {
  if (typeof seconds !== "number" || !Number.isSafeInteger(seconds) || Math.abs(seconds) > MAX_SAFE_UNIX_SECONDS) {
    return "out-of-range";
  }
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? "invalid-date" : date.toISOString();
}

export function buildDefaultOrderId(nowMs = Date.now()) {
  const unix = Math.floor(nowMs / 1000);
  const cryptoApi = globalThis.crypto;
  let suffix;
  if (cryptoApi && typeof cryptoApi.randomUUID === "function") {
    suffix = cryptoApi.randomUUID().replace(/-/g, "").slice(0, 8);
  } else if (cryptoApi && typeof cryptoApi.getRandomValues === "function") {
    const bytes = new Uint8Array(4);
    cryptoApi.getRandomValues(bytes);
    suffix = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  } else {
    suffix = Math.floor(nowMs % 1_000_000)
      .toString(36)
      .padStart(4, "0");
  }
  return `tb-${unix}-${suffix}`;
}

function extractInvoiceDisplayFields(invoice, options = {}) {
  const secrets = options.secrets ?? [];
  const invoiceId = validateInvoiceId(invoice?.invoice_id);
  const safeUrl = validateSafePaymentUrl(invoice?.payment_url, {
    allowExternalPublicHttps: options.allowExternalPublicHttps,
  });
  if (!safeUrl) {
    throw new Error(
      "Paymos API returned an invalid or unsafe payment_url; refusing to insert payment link into email.",
    );
  }

  const rawAmount =
    typeof invoice.order?.amount === "string" && invoice.order.amount.trim() !== ""
      ? invoice.order.amount.trim()
      : typeof invoice.payment?.expected === "string" && invoice.payment.expected.trim() !== ""
        ? invoice.payment.expected.trim()
        : "";
  const rawCurrency =
    typeof invoice.order?.currency === "string" && invoice.order.currency.trim() !== ""
      ? invoice.order.currency.trim()
      : typeof invoice.payment?.currency === "string" && invoice.payment.currency.trim() !== ""
        ? invoice.payment.currency.trim()
        : "";
  const rawNetwork =
    typeof invoice.payment?.network === "string" && invoice.payment.network.trim() !== ""
      ? invoice.payment.network.trim()
      : typeof invoice.order?.network === "string" && invoice.order.network.trim() !== ""
        ? invoice.order.network.trim()
        : "";
  const rawTitle =
    typeof options.title === "string" && options.title.trim() !== ""
      ? options.title.trim()
      : typeof invoice.order?.products?.[0]?.title === "string" &&
          invoice.order.products[0].title.trim() !== ""
        ? invoice.order.products[0].title.trim()
        : "";
  const rawExternalId =
    typeof invoice.order?.external_id === "string" && invoice.order.external_id.trim() !== ""
      ? invoice.order.external_id.trim()
      : "";

  const amount = sanitizeEmailText(rawAmount, secrets);
  const currency = sanitizeEmailText(rawCurrency, secrets);
  const network = sanitizeEmailText(rawNetwork, secrets);
  const title = sanitizeEmailText(rawTitle, secrets);
  const externalId = sanitizeEmailText(rawExternalId, secrets);
  const status = sanitizeInvoiceStatus(invoice.status);
  const isTest = invoice.is_test === true;
  const amountDisplay =
    amount && currency ? `${amount} ${currency}` : amount || currency || "";

  return {
    invoiceId,
    safeUrl,
    amount,
    currency,
    amountDisplay,
    network,
    title,
    externalId,
    status,
    isTest,
  };
}

/**
 * Formats a validated Paymos invoice as a clean plain-text email payment block.
 */
export function formatInvoicePlainTextBlock(invoice, options = {}) {
  const fields = extractInvoiceDisplayFields(invoice, options);
  const modeSuffix = fields.isTest ? " [Sandbox]" : "";
  const lines = [
    "----------------------------------------",
    `Paymos Crypto Invoice${modeSuffix} (${fields.invoiceId})`,
  ];

  if (fields.amountDisplay) {
    lines.push(`Amount: ${fields.amountDisplay}`);
  }
  if (fields.network) {
    lines.push(`Network: ${fields.network}`);
  }
  if (fields.title) {
    lines.push(`Item: ${fields.title}`);
  }
  if (fields.externalId) {
    lines.push(`Reference: ${fields.externalId}`);
  }
  lines.push(`Status: ${fields.status}`);
  lines.push(`Pay via Paymos: ${fields.safeUrl}`);
  lines.push("----------------------------------------");

  return lines.join("\n");
}

/**
 * Inserts a sanitized plain-text payment block into a Thunderbird plain-text compose body,
 * placing it before an existing `-- ` email signature delimiter when present.
 */
export function insertPlainTextPaymentBlock(existingBody, invoice, options = {}) {
  const current = typeof existingBody === "string" ? existingBody : "";
  const lineBreak = current.includes("\r\n") ? "\r\n" : "\n";
  const block = formatInvoicePlainTextBlock(invoice, options).replace(/\n/g, lineBreak);

  if (current.trim().length === 0) {
    return `${block}${lineBreak}`;
  }

  const sigMatch = /(?:^|\r?\n)-- (?:\r?\n|$)/.exec(current);
  if (sigMatch) {
    const startsWithDelimiter = sigMatch[0].startsWith("-- ");
    const sigStart = startsWithDelimiter
      ? sigMatch.index
      : sigMatch.index + (current[sigMatch.index] === "\r" ? 2 : 1);
    const before = current.slice(0, sigMatch.index).replace(/(?:\r?\n)+$/, "");
    const signature = current.slice(sigStart);
    const prefix = before.length > 0 ? `${before}${lineBreak}${lineBreak}` : "";
    return `${prefix}${block}${lineBreak}${lineBreak}${signature}`;
  }

  const trimmedEnd = current.replace(/(?:\r?\n)+$/, "");
  return `${trimmedEnd}${lineBreak}${lineBreak}${block}${lineBreak}`;
}

/**
 * Builds a Paymos HTML payment card element using ONLY safe DOM methods
 * (`createElement`, `textContent`, `setAttribute`).
 * @param {Document} doc
 * @param {Record<string, unknown>} invoice
 * @param {Record<string, unknown>} [options]
 */
export function buildPaymentCardDomElement(doc, invoice, options = {}) {
  const fields = extractInvoiceDisplayFields(invoice, options);

  const wrapper = doc.createElement("div");
  wrapper.setAttribute("data-paymos-invoice", fields.invoiceId);
  wrapper.setAttribute(
    "style",
    "margin: 16px 0; padding: 14px 16px; border: 1px solid #d4dae3; border-radius: 8px; " +
      "background-color: #f8fafc; color: #0f172a; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; " +
      "font-size: 14px; line-height: 1.5; max-width: 520px;",
  );

  const heading = doc.createElement("p");
  heading.setAttribute("style", "margin: 0 0 8px 0; font-size: 15px; font-weight: 600;");
  heading.textContent = fields.isTest
    ? "Paymos Crypto Invoice [Sandbox]"
    : "Paymos Crypto Invoice";
  wrapper.appendChild(heading);

  const detailsList = doc.createElement("p");
  detailsList.setAttribute("style", "margin: 0 0 12px 0; color: #334155;");

  const appendDetailRow = (label, value, isCode = false, isFirst = false) => {
    if (!isFirst) {
      detailsList.appendChild(doc.createElement("br"));
    }
    const labelEl = doc.createElement("strong");
    labelEl.textContent = `${label}: `;
    detailsList.appendChild(labelEl);
    if (isCode) {
      const codeEl = doc.createElement("code");
      codeEl.setAttribute("style", "font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;");
      codeEl.textContent = value;
      detailsList.appendChild(codeEl);
    } else {
      detailsList.appendChild(doc.createTextNode(value));
    }
  };

  let isFirstRow = true;
  if (fields.amountDisplay) {
    appendDetailRow("Amount", fields.amountDisplay, false, isFirstRow);
    isFirstRow = false;
  }
  if (fields.network) {
    appendDetailRow("Network", fields.network, false, isFirstRow);
    isFirstRow = false;
  }
  if (fields.title) {
    appendDetailRow("Item", fields.title, false, isFirstRow);
    isFirstRow = false;
  }
  if (fields.externalId) {
    appendDetailRow("Reference", fields.externalId, true, isFirstRow);
    isFirstRow = false;
  }
  appendDetailRow("Invoice ID", fields.invoiceId, true, isFirstRow);
  appendDetailRow("Status", fields.status, true, false);
  wrapper.appendChild(detailsList);

  const ctaParagraph = doc.createElement("p");
  ctaParagraph.setAttribute("style", "margin: 0 0 8px 0;");
  const buttonLink = doc.createElement("a");
  buttonLink.setAttribute("href", fields.safeUrl);
  buttonLink.setAttribute("rel", "noopener noreferrer");
  buttonLink.setAttribute(
    "style",
    "display: inline-block; padding: 9px 16px; background-color: #0b57d0; color: #ffffff; " +
      "text-decoration: none; border-radius: 6px; font-weight: 600;",
  );
  buttonLink.textContent = fields.amountDisplay
    ? `Pay ${fields.amountDisplay} via Paymos`
    : "Pay via Paymos";
  ctaParagraph.appendChild(buttonLink);
  wrapper.appendChild(ctaParagraph);

  const urlParagraph = doc.createElement("p");
  urlParagraph.setAttribute(
    "style",
    "margin: 0; font-size: 12px; color: #475569; word-break: break-all;",
  );
  urlParagraph.appendChild(doc.createTextNode("Payment link: "));
  const visibleLink = doc.createElement("a");
  visibleLink.setAttribute("href", fields.safeUrl);
  visibleLink.setAttribute("rel", "noopener noreferrer");
  visibleLink.setAttribute("style", "color: #0b57d0;");
  visibleLink.textContent = fields.safeUrl;
  urlParagraph.appendChild(visibleLink);
  wrapper.appendChild(urlParagraph);

  return wrapper;
}

function escapeAttrValue(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escapeTextNodeValue(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function sanitizeHtmlComment(rawValue) {
  let text = String(rawValue ?? "");
  while (text.includes("--")) {
    text = text.replace(/--+/g, "-");
  }
  if (text.startsWith(">") || text.startsWith("->")) {
    text = ` ${text}`;
  }
  if (text.endsWith("-") || text.endsWith("!")) {
    text = `${text} `;
  }
  return text;
}

function neutralizeRawTextEndTag(rawText, tagLower) {
  const endTagRe = new RegExp(`</${tagLower}`, "gi");
  let result = rawText;
  let prev;
  do {
    prev = result;
    result = result.replace(endTagRe, `<\\/${tagLower}`);
  } while (result !== prev);
  return result;
}

function serializeChildNodes(node, parentTagLower) {
  let children = "";
  if (node.childNodes) {
    for (let i = 0; i < node.childNodes.length; i += 1) {
      children += serializeHtmlNode(node.childNodes[i], parentTagLower);
    }
  }
  return children;
}

function serializeHtmlNode(node, parentTagLower = "") {
  if (!node) return "";
  if (node.nodeType === 3) {
    const raw = node.nodeValue ?? "";
    if (HTML_RAWTEXT_ELEMENTS.has(parentTagLower)) {
      return raw;
    }
    return escapeTextNodeValue(raw);
  }
  if (node.nodeType === 8) {
    return `<!--${sanitizeHtmlComment(node.nodeValue)}-->`;
  }
  if (node.nodeType !== 1) {
    return "";
  }

  const tagLower = toAsciiLowerCase(node.tagName || "");
  if (!/^[a-z][a-z0-9:-]*$/.test(tagLower)) {
    return serializeChildNodes(node, parentTagLower);
  }

  let attrs = "";
  if (node.attributes) {
    for (let i = 0; i < node.attributes.length; i += 1) {
      const attr = node.attributes[i];
      if (!attr || !/^[a-zA-Z_:][a-zA-Z0-9_.:-]*$/.test(attr.name)) {
        continue;
      }
      attrs += ` ${attr.name}="${escapeAttrValue(attr.value)}"`;
    }
  }

  if (HTML_VOID_ELEMENTS.has(tagLower)) {
    return `<${tagLower}${attrs}>`;
  }

  let children = serializeChildNodes(node, tagLower);
  if (HTML_RAWTEXT_ELEMENTS.has(tagLower)) {
    children = neutralizeRawTextEndTag(children, tagLower);
  } else if (
    HTML_LEADING_NEWLINE_ELEMENTS.has(tagLower) &&
    node.childNodes &&
    node.childNodes.length > 0 &&
    node.childNodes[0].nodeType === 3 &&
    /^(?:\r\n|\n)/.test(node.childNodes[0].nodeValue ?? "")
  ) {
    children = `\n${children}`;
  }

  return `<${tagLower}${attrs}>${children}</${tagLower}>`;
}

/**
 * Serializes a parsed HTML `Document` to HTML5 via direct DOM tree traversal.
 * @param {Document} doc
 * @returns {string}
 */
export function serializeHtmlDocument(doc) {
  if (!doc || !doc.documentElement) return "";
  const doctype = doc.doctype ? "<!DOCTYPE html>\n" : "";
  return `${doctype}${serializeHtmlNode(doc.documentElement)}`;
}

/**
 * Pure escaped-string HTML payment card builder (used when DOMParser is not available).
 * Escapes every dynamic field with `escapeHtml()` and validates `payment_url`.
 */
export function buildInvoiceHtmlBlock(invoice, options = {}) {
  const fields = extractInvoiceDisplayFields(invoice, options);
  const heading = fields.isTest
    ? "Paymos Crypto Invoice [Sandbox]"
    : "Paymos Crypto Invoice";
  const ctaLabel = fields.amountDisplay
    ? `Pay ${fields.amountDisplay} via Paymos`
    : "Pay via Paymos";

  const rows = [];
  if (fields.amountDisplay) {
    rows.push(`<strong>Amount: </strong>${escapeHtml(fields.amountDisplay)}`);
  }
  if (fields.network) {
    rows.push(`<strong>Network: </strong>${escapeHtml(fields.network)}`);
  }
  if (fields.title) {
    rows.push(`<strong>Item: </strong>${escapeHtml(fields.title)}`);
  }
  if (fields.externalId) {
    rows.push(
      `<strong>Reference: </strong><code style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;">${escapeHtml(fields.externalId)}</code>`,
    );
  }
  rows.push(
    `<strong>Invoice ID: </strong><code style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;">${escapeHtml(fields.invoiceId)}</code>`,
  );
  rows.push(
    `<strong>Status: </strong><code style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;">${escapeHtml(fields.status)}</code>`,
  );

  const safeHref = escapeHtml(fields.safeUrl);
  return (
    `<div data-paymos-invoice="${escapeHtml(fields.invoiceId)}" ` +
    `style="margin: 16px 0; padding: 14px 16px; border: 1px solid #d4dae3; border-radius: 8px; ` +
    `background-color: #f8fafc; color: #0f172a; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; ` +
    `font-size: 14px; line-height: 1.5; max-width: 520px;">` +
    `<p style="margin: 0 0 8px 0; font-size: 15px; font-weight: 600;">${escapeHtml(heading)}</p>` +
    `<p style="margin: 0 0 12px 0; color: #334155;">${rows.join("<br>")}</p>` +
    `<p style="margin: 0 0 8px 0;"><a href="${safeHref}" rel="noopener noreferrer" ` +
    `style="display: inline-block; padding: 9px 16px; background-color: #0b57d0; color: #ffffff; ` +
    `text-decoration: none; border-radius: 6px; font-weight: 600;">${escapeHtml(ctaLabel)}</a></p>` +
    `<p style="margin: 0; font-size: 12px; color: #475569; word-break: break-all;">Payment link: ` +
    `<a href="${safeHref}" rel="noopener noreferrer" style="color: #0b57d0;">${safeHref}</a></p>` +
    `</div>`
  );
}

function isHtmlWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d;
}

function isAsciiLetter(code) {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * Strictly linear O(n) HTML tag scanner for DOM-less fallback insertion.
 * Skips HTML comments, enforces exact attribute-name boundaries (never matching
 * `data-class` or `data-type`), respects quoted attribute values, and returns the
 * earliest insertion offset among `.moz-signature`, `.moz-cite-prefix`,
 * `blockquote[type="cite"]`, or `</body>` (or `-1` if none exist).
 */
export function findEarliestHtmlInsertOffset(html) {
  const len = html.length;
  let closeBodyOffset = -1;
  let i = 0;

  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;

    // Skip HTML comments <!-- ... -->
    if (html.startsWith("<!--", lt)) {
      const commentEnd = html.indexOf("-->", lt + 4);
      if (commentEnd === -1) break;
      i = commentEnd + 3;
      continue;
    }

    // Track first </body>
    if (lt + 6 < len && html.charCodeAt(lt + 1) === 0x2f) {
      let endTag = lt + 2;
      while (endTag < len && isAsciiLetter(html.charCodeAt(endTag))) {
        endTag += 1;
      }
      const closeName = toAsciiLowerCase(html.slice(lt + 2, endTag));
      if (closeName === "body") {
        let p = endTag;
        while (p < len && isHtmlWhitespace(html.charCodeAt(p))) p += 1;
        if (p < len && html.charCodeAt(p) === 0x3e) {
          if (closeBodyOffset === -1) {
            closeBodyOffset = lt;
          }
          i = p + 1;
          continue;
        }
      }
      i = lt + 2;
      continue;
    }

    // Parse opening tag name
    if (lt + 1 >= len || !isAsciiLetter(html.charCodeAt(lt + 1))) {
      i = lt + 1;
      continue;
    }

    let nameEnd = lt + 1;
    while (nameEnd < len) {
      const c = html.charCodeAt(nameEnd);
      if (isAsciiLetter(c) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x3a) {
        nameEnd += 1;
      } else {
        break;
      }
    }

    const tagLower = toAsciiLowerCase(html.slice(lt + 1, nameEnd));
    const isCandidateTag = tagLower === "div" || tagLower === "pre" || tagLower === "blockquote";
    if (!isCandidateTag || nameEnd >= len || !isHtmlWhitespace(html.charCodeAt(nameEnd))) {
      i = nameEnd;
      continue;
    }

    // Scan attributes strictly linearly until unquoted '>'
    let pos = nameEnd;
    let matchedAnchor = false;
    let tagClosed = false;

    while (pos < len) {
      while (pos < len && isHtmlWhitespace(html.charCodeAt(pos))) {
        pos += 1;
      }
      if (pos >= len) break;

      const ch = html.charCodeAt(pos);
      if (ch === 0x3e) {
        pos += 1;
        tagClosed = true;
        break;
      }
      if (ch === 0x2f) {
        pos += 1;
        continue;
      }

      const attrStart = pos;
      while (
        pos < len &&
        !isHtmlWhitespace(html.charCodeAt(pos)) &&
        html.charCodeAt(pos) !== 0x3d &&
        html.charCodeAt(pos) !== 0x3e &&
        html.charCodeAt(pos) !== 0x2f
      ) {
        pos += 1;
      }
      const attrName = toAsciiLowerCase(html.slice(attrStart, pos));

      while (pos < len && isHtmlWhitespace(html.charCodeAt(pos))) {
        pos += 1;
      }

      let attrValue = "";
      if (pos < len && html.charCodeAt(pos) === 0x3d) {
        pos += 1;
        while (pos < len && isHtmlWhitespace(html.charCodeAt(pos))) {
          pos += 1;
        }
        if (pos < len && (html.charCodeAt(pos) === 0x22 || html.charCodeAt(pos) === 0x27)) {
          const quote = html.charCodeAt(pos);
          pos += 1;
          const valStart = pos;
          while (pos < len && html.charCodeAt(pos) !== quote) {
            pos += 1;
          }
          attrValue = html.slice(valStart, pos);
          if (pos < len) pos += 1;
        } else {
          const valStart = pos;
          while (
            pos < len &&
            !isHtmlWhitespace(html.charCodeAt(pos)) &&
            html.charCodeAt(pos) !== 0x3e
          ) {
            pos += 1;
          }
          attrValue = html.slice(valStart, pos);
        }
      }

      if ((tagLower === "div" || tagLower === "pre") && attrName === "class") {
        const tokens = attrValue.trim().split(/\s+/);
        if (
          tokens.includes("moz-signature") ||
          (tagLower === "div" && tokens.includes("moz-cite-prefix"))
        ) {
          matchedAnchor = true;
        }
      } else if (tagLower === "blockquote" && attrName === "type") {
        if (toAsciiLowerCase(attrValue.trim()) === "cite") {
          matchedAnchor = true;
        }
      }
    }

    if (matchedAnchor && tagClosed) {
      return lt;
    }
    i = pos;
  }

  return closeBodyOffset;
}

/**
 * Inserts a sanitized payment card into an HTML email string using an explicit DOMParser
 * (`createElement` + `textContent` + `serializeHtmlDocument`) when available, or strict
 * `escapeHtml` splicing with a linear O(n) tag scanner in DOM-less environments.
 */
export function insertHtmlPaymentBlock(existingHtml, invoice, options = {}) {
  const current = typeof existingHtml === "string" ? existingHtml : "";
  const ParserCtor =
    options.DOMParser !== undefined ? options.DOMParser : globalThis.DOMParser;

  if (typeof ParserCtor === "function") {
    const parser = new ParserCtor();
    const baseHtml =
      current.trim().length > 0
        ? current
        : "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body></body></html>";
    const doc = parser.parseFromString(baseHtml, "text/html");
    const card = buildPaymentCardDomElement(doc, invoice, options);
    let body = doc.body;
    if (!body) {
      body = doc.createElement("body");
      if (doc.documentElement) {
        doc.documentElement.appendChild(body);
      }
    }
    const anchor =
      typeof body.querySelector === "function"
        ? body.querySelector(".moz-signature, .moz-cite-prefix, blockquote[type='cite']")
        : null;
    if (anchor && anchor.parentNode) {
      anchor.parentNode.insertBefore(card, anchor);
    } else {
      body.appendChild(card);
    }
    return serializeHtmlDocument(doc);
  }

  const snippet = buildInvoiceHtmlBlock(invoice, options);
  if (current.trim().length === 0) {
    return `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>${snippet}</body></html>`;
  }

  const insertAt = findEarliestHtmlInsertOffset(current);
  if (insertAt !== -1) {
    return `${current.slice(0, insertAt)}${snippet}${current.slice(insertAt)}`;
  }
  return `${current}${snippet}`;
}

/**
 * Inserts a validated Paymos payment block into the active Thunderbird compose tab,
 * automatically preserving plain-text vs HTML compose mode.
 */
export async function insertInvoiceIntoComposeTab(composeApi, tabId, invoice, options = {}) {
  if (!composeApi || typeof composeApi.getComposeDetails !== "function" || typeof composeApi.setComposeDetails !== "function") {
    throw new Error("Thunderbird compose API is not available.");
  }
  if (!Number.isSafeInteger(tabId) || tabId < 0) {
    throw new TypeError("Valid Thunderbird compose tabId is required.");
  }

  const fields = extractInvoiceDisplayFields(invoice, options);
  const details = await composeApi.getComposeDetails(tabId);
  if (details && details.isPlainText === true) {
    const updatedPlainText = insertPlainTextPaymentBlock(
      details.plainTextBody ?? "",
      invoice,
      options,
    );
    await composeApi.setComposeDetails(tabId, { plainTextBody: updatedPlainText });
    return {
      mode: "plain",
      invoiceId: fields.invoiceId,
      paymentUrl: fields.safeUrl,
    };
  }

  const updatedHtml = insertHtmlPaymentBlock(details?.body ?? "", invoice, options);
  await composeApi.setComposeDetails(tabId, { body: updatedHtml });
  return {
    mode: "html",
    invoiceId: fields.invoiceId,
    paymentUrl: fields.safeUrl,
  };
}
