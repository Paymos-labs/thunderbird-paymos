/**
 * Thunderbird compose & toolbar popup controller for `thunderbird-paymos`.
 * Plain unobfuscated ES module using ONLY safe DOM APIs (`createElement`, `textContent`,
 * `setAttribute`, `replaceChildren`) and external module scripts.
 */

import {
  PaymosClient,
  normalizeCurrency,
  normalizeOptionalDepositNetwork,
  validateInvoiceId,
  validatePositiveDecimalAmount,
  validateProjectId,
} from "../lib/client.js";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_SAFE_UNIX_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  isPaymosCryptoAsset,
} from "../lib/constants.js";
import {
  buildDefaultOrderId,
  formatUnixSecondsIso,
  insertInvoiceIntoComposeTab,
  sanitizeEmailText,
  sanitizeInvoiceStatus,
  validateSafePaymentUrl,
  wireSafeExternalLink,
} from "../lib/compose.js";
import { PaymosConfigurationError, redactSecrets, scrubControlChars } from "../lib/errors.js";
import {
  DEFAULT_SETTINGS,
  ensurePermissionAndReloadSettings,
  getExtensionApi,
  getStoredSecrets,
  loadSettings,
  subscribeLocalSettingsChanges,
} from "../lib/storage.js";
import { verifyAndInspectPaymosWebhook } from "../lib/webhooks.js";

const MAX_FEEDBACK_LENGTH = 800;
const copyResetTimers = new WeakMap();

const state = {
  extApi: getExtensionApi(),
  settings: { ...DEFAULT_SETTINGS },
  activeComposeTabId: null,
  activeComposeIsPlainText: false,
};

function getLocalStorage() {
  if (typeof browser !== "undefined" && browser.storage?.local) {
    return browser.storage.local;
  }
  return state.extApi?.storage?.local ?? null;
}

function getComposeApi() {
  if (typeof browser !== "undefined" && browser.compose) {
    return browser.compose;
  }
  return state.extApi?.compose ?? null;
}

function truncateText(text) {
  if (text.length <= MAX_FEEDBACK_LENGTH) return text;
  return `${text.slice(0, MAX_FEEDBACK_LENGTH - 3)}...`;
}

function formatSafeError(err, extraSecrets = []) {
  const secrets = [...getStoredSecrets(state.settings), ...extraSecrets];
  const raw = err instanceof Error ? err.message : String(err);
  return truncateText(scrubControlChars(redactSecrets(raw, secrets)));
}

function populateCurrencySelect(selectEl, defaultCurrency) {
  selectEl.replaceChildren();

  const stableGroup = document.createElement("optgroup");
  stableGroup.label = "Stablecoins (4)";
  for (const code of PAYMOS_STABLECOINS) {
    const opt = document.createElement("option");
    opt.value = code;
    opt.textContent = code;
    stableGroup.appendChild(opt);
  }
  selectEl.appendChild(stableGroup);

  const goldGroup = document.createElement("optgroup");
  goldGroup.label = "Gold-Backed Asset (1)";
  for (const code of PAYMOS_GOLD_BACKED_ASSETS) {
    const opt = document.createElement("option");
    opt.value = code;
    opt.textContent = `${code} (Gold-backed)`;
    goldGroup.appendChild(opt);
  }
  selectEl.appendChild(goldGroup);

  const fiatGroup = document.createElement("optgroup");
  fiatGroup.label = `Fiat Currencies (${PAYMOS_FIAT_CURRENCIES.length})`;
  for (const code of PAYMOS_FIAT_CURRENCIES) {
    const opt = document.createElement("option");
    opt.value = code;
    opt.textContent = code;
    fiatGroup.appendChild(opt);
  }
  selectEl.appendChild(fiatGroup);

  selectEl.value = defaultCurrency || "USD";
}

function populateNetworkSelect(selectEl) {
  selectEl.replaceChildren();

  const autoOpt = document.createElement("option");
  autoOpt.value = "";
  autoOpt.textContent = "Auto / Let payer choose on checkout";
  selectEl.appendChild(autoOpt);

  for (const net of PAYMOS_DEPOSIT_NETWORKS) {
    const opt = document.createElement("option");
    opt.value = net;
    opt.textContent = net === "TRC20" ? "TRC20 (Tron)" : net;
    selectEl.appendChild(opt);
  }
}

function syncNetworkAvailability(currencySelect, networkSelect) {
  const isCrypto = isPaymosCryptoAsset(currencySelect.value);
  networkSelect.disabled = !isCrypto;
  if (!isCrypto) {
    networkSelect.value = "";
  }
}

function renderMessageBox(container, kind, title, lines, actions = []) {
  container.hidden = false;
  container.className = `feedback ${kind === "ok" ? "feedback-ok" : "feedback-err"}`;

  const nodes = [];
  const heading = document.createElement("p");
  heading.className = "feedback-title";
  heading.textContent = title;
  nodes.push(heading);

  if (lines.length > 0) {
    const list = document.createElement("ul");
    list.className = "kv-list";
    for (const item of lines) {
      const li = document.createElement("li");
      li.className = "kv-item";
      if (typeof item === "string") {
        li.textContent = item;
      } else {
        const labelSpan = document.createElement("span");
        labelSpan.className = "kv-label";
        labelSpan.textContent = `${item.label}: `;
        li.appendChild(labelSpan);

        const validatedHref = item.href ? validateSafePaymentUrl(item.href) : null;
        if (validatedHref) {
          const link = document.createElement("a");
          link.className = "result-link";
          wireSafeExternalLink(link, validatedHref, state.extApi, () => {
            let notice = container.querySelector(".link-open-warning");
            if (!notice) {
              notice = document.createElement("p");
              notice.className = "hint link-open-warning";
              container.appendChild(notice);
            }
            notice.textContent =
              "Could not open browser automatically — use Copy Payment Link to open the URL manually.";
          });
          link.textContent = item.value;
          li.appendChild(link);
        } else {
          const valSpan = document.createElement("span");
          if (item.mono) valSpan.className = "mono";
          valSpan.textContent = item.value;
          li.appendChild(valSpan);
        }
      }
      list.appendChild(li);
    }
    nodes.push(list);
  }

  if (actions.length > 0) {
    const actionRow = document.createElement("div");
    actionRow.className = "result-actions";
    for (const act of actions) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-small";
      btn.textContent = act.label;
      btn.dataset.origLabel = act.label;
      btn.addEventListener("click", act.onClick);
      actionRow.appendChild(btn);
    }
    nodes.push(actionRow);
  }

  container.replaceChildren(...nodes);
}

function showTemporaryButtonLabel(statusButton, label) {
  if (!statusButton) return;
  if (!statusButton.dataset.origLabel) {
    statusButton.dataset.origLabel = statusButton.textContent || "";
  }
  const prevTimer = copyResetTimers.get(statusButton);
  if (prevTimer !== undefined) {
    clearTimeout(prevTimer);
  }
  statusButton.textContent = label;
  const timerId = setTimeout(() => {
    statusButton.textContent = statusButton.dataset.origLabel || "";
    copyResetTimers.delete(statusButton);
  }, 1500);
  copyResetTimers.set(statusButton, timerId);
}

async function copyTextToClipboard(text, statusButton) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      showTemporaryButtonLabel(statusButton, "Copied");
      return;
    }
    showTemporaryButtonLabel(statusButton, "Copy failed");
  } catch {
    showTemporaryButtonLabel(statusButton, "Copy failed");
  }
}

function updateModeBadge(badgeEl, warningEl) {
  if (!state.settings.apiKey || !state.settings.apiSecret) {
    badgeEl.textContent = "Not configured";
    badgeEl.className = "badge badge-muted";
    warningEl.hidden = false;
    return;
  }
  warningEl.hidden = true;
  if (state.settings.apiKey.startsWith("pk_test_")) {
    badgeEl.textContent = "Sandbox";
    badgeEl.className = "badge badge-sandbox";
  } else {
    badgeEl.textContent = "Live";
    badgeEl.className = "badge badge-live";
  }
}

async function detectActiveComposeTab(bannerEl, submitBtn) {
  const tabsApi = state.extApi?.tabs;
  const composeApi = getComposeApi();
  if (
    !tabsApi ||
    typeof tabsApi.query !== "function" ||
    !composeApi ||
    typeof composeApi.getComposeDetails !== "function"
  ) {
    state.activeComposeTabId = null;
    bannerEl.textContent =
      "Standalone mode — invoices will be created with a copyable Paymos payment link.";
    submitBtn.textContent = "Create Payment Link";
    return;
  }

  try {
    const tabs = await tabsApi.query({ active: true, currentWindow: true });
    const tab = Array.isArray(tabs) ? tabs[0] : null;
    if (
      tab &&
      Number.isSafeInteger(tab.id) &&
      tab.id >= 0 &&
      (tab.type === "messageCompose" || tab.type === undefined)
    ) {
      const details =
        typeof browser !== "undefined" && typeof browser.compose?.getComposeDetails === "function"
          ? await browser.compose.getComposeDetails(tab.id)
          : await composeApi.getComposeDetails(tab.id);
      if (details && typeof details === "object") {
        state.activeComposeTabId = tab.id;
        state.activeComposeIsPlainText = details.isPlainText === true;
        const modeLabel = state.activeComposeIsPlainText ? "Plain text" : "HTML";
        bannerEl.textContent = `Active Thunderbird compose draft detected (${modeLabel}) — invoice block will be inserted into this email.`;
        submitBtn.textContent = "Create & Insert into Email";
        return;
      }
    }
  } catch {
    // Not a compose window (e.g. opened from Thunderbird main mail toolbar).
  }

  state.activeComposeTabId = null;
  bannerEl.textContent =
    "Opened from main toolbar — invoice will be created so you can copy or open the payment link.";
  submitBtn.textContent = "Create Payment Link";
}

function wireTabs() {
  const tabPairs = [
    { tab: document.getElementById("tab-create"), panel: document.getElementById("panel-create") },
    { tab: document.getElementById("tab-status"), panel: document.getElementById("panel-status") },
    { tab: document.getElementById("tab-webhook"), panel: document.getElementById("panel-webhook") },
  ];

  const activate = (activeIndex) => {
    tabPairs.forEach((pair, idx) => {
      const isSelected = idx === activeIndex;
      pair.tab.classList.toggle("is-active", isSelected);
      pair.tab.setAttribute("aria-selected", String(isSelected));
      pair.panel.hidden = !isSelected;
    });
  };

  tabPairs.forEach((pair, idx) => {
    pair.tab.addEventListener("click", () => activate(idx));
  });
}

function wireSecretToggles() {
  const buttons = document.querySelectorAll(".toggle-secret-btn");
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      const revealing = input.type === "password";
      input.type = revealing ? "text" : "password";
      btn.setAttribute("aria-pressed", String(revealing));
      btn.textContent = revealing ? "Hide" : "Show";
    });
  }
}

function openExtensionOptions() {
  const runtime = state.extApi?.runtime;
  if (runtime && typeof runtime.openOptionsPage === "function") {
    try {
      Promise.resolve(runtime.openOptionsPage()).catch(() => undefined);
    } catch {
      // Ignore options-open failures cleanly.
    }
  }
}

function createConfiguredClient(settings = state.settings) {
  if (!settings.apiKey || !settings.apiSecret) {
    throw new PaymosConfigurationError(
      "Configure your Paymos Payment API Key and Signing Secret in Settings first.",
    );
  }
  return new PaymosClient({
    apiKey: settings.apiKey,
    apiSecret: settings.apiSecret,
  });
}

function applyRefreshedSettings(nextSettings) {
  state.settings = nextSettings;
  const modeBadgeEl = document.getElementById("mode-badge");
  const configWarningEl = document.getElementById("config-warning");
  const projectInput = document.getElementById("invoice-project-id");
  if (modeBadgeEl && configWarningEl) {
    updateModeBadge(modeBadgeEl, configWarningEl);
  }
  if (projectInput && !projectInput.value.trim() && nextSettings.projectId) {
    projectInput.value = nextSettings.projectId;
  }
}

async function handleCreateInvoiceSubmit(event) {
  event.preventDefault();
  const feedbackEl = document.getElementById("create-feedback");
  const submitBtn = document.getElementById("create-submit-btn");
  const amountEl = document.getElementById("invoice-amount");
  const currencyEl = document.getElementById("invoice-currency");
  const networkEl = document.getElementById("invoice-network");
  const projectEl = document.getElementById("invoice-project-id");
  const titleEl = document.getElementById("invoice-title");
  const orderRefEl = document.getElementById("invoice-order-ref");

  submitBtn.disabled = true;
  try {
    // Perform all input and cached credential validation synchronously before calling
    // permissions.request() so Gecko preserves handlingUserInput activation.
    createConfiguredClient();
    const projectId = validateProjectId(projectEl.value.trim());
    const amount = validatePositiveDecimalAmount(amountEl.value.trim());
    const currency = normalizeCurrency(currencyEl.value);
    const network = networkEl.disabled
      ? undefined
      : normalizeOptionalDepositNetwork(networkEl.value);
    if (network !== undefined && !isPaymosCryptoAsset(currency)) {
      throw new PaymosConfigurationError(
        `Deposit network '${network}' can only be specified for crypto-priced invoices (USDT, USDC, USD1, DAI, or XAUT), not fiat currency '${currency}'.`,
      );
    }
    const orderRef = orderRefEl.value.trim() || buildDefaultOrderId();
    const cleanTitle = titleEl.value.trim() || undefined;

    const { granted, settings: freshSettings } = await ensurePermissionAndReloadSettings(
      state.extApi,
      getLocalStorage(),
      applyRefreshedSettings,
    );
    if (!granted) {
      throw new Error("Host permission for https://api.paymos.io/* is required to create invoices.");
    }

    const client = createConfiguredClient(freshSettings);
    const invoice = await client.createInvoice({
      projectId,
      amount,
      currency,
      network,
      title: cleanTitle,
      externalOrderId: orderRef,
    });

    const safeUrl = validateSafePaymentUrl(invoice.payment_url);
    if (!safeUrl) {
      throw new Error("Paymos API returned an invalid or untrusted payment_url.");
    }

    const secrets = getStoredSecrets(state.settings);
    let insertedLabel = "Not inserted (no active compose tab)";
    const composeApi = getComposeApi();

    if (state.activeComposeTabId !== null && composeApi) {
      try {
        const inserted = await insertInvoiceIntoComposeTab(
          composeApi,
          state.activeComposeTabId,
          invoice,
          { title: cleanTitle, secrets },
        );
        insertedLabel = `Inserted into ${inserted.mode === "plain" ? "plain-text" : "HTML"} email draft`;
      } catch (insertErr) {
        insertedLabel = `Could not insert automatically (${formatSafeError(insertErr)}) — copy the payment link below`;
      }
    }

    const statusEl = document.getElementById("status-invoice-id");
    if (statusEl && !statusEl.value.trim()) {
      statusEl.value = invoice.invoice_id;
    }

    const amountText = sanitizeEmailText(invoice.order?.amount || amount, secrets);
    const currencyText = sanitizeEmailText(invoice.order?.currency || currency, secrets);
    const networkText = sanitizeEmailText(
      invoice.payment?.network || invoice.order?.network || "",
      secrets,
    );

    const rows = [
      { label: "Email Draft", value: insertedLabel },
      { label: "Invoice ID", value: invoice.invoice_id, mono: true },
      { label: "Amount", value: `${amountText} ${currencyText}` },
      { label: "Status", value: sanitizeInvoiceStatus(invoice.status), mono: true },
      { label: "Mode", value: invoice.is_test === true ? "Sandbox" : "Live" },
      { label: "Checkout URL", value: safeUrl, href: safeUrl },
    ];
    if (networkText) {
      rows.splice(3, 0, { label: "Network", value: networkText });
    }

    renderMessageBox(feedbackEl, "ok", "Invoice Created", rows, [
      {
        label: "Copy Payment Link",
        onClick: (ev) => copyTextToClipboard(safeUrl, ev.currentTarget),
      },
      {
        label: "Copy Invoice ID",
        onClick: (ev) => copyTextToClipboard(invoice.invoice_id, ev.currentTarget),
      },
    ]);
  } catch (err) {
    renderMessageBox(feedbackEl, "err", "Could not create invoice", [formatSafeError(err)]);
  } finally {
    submitBtn.disabled = false;
  }
}

async function handleCheckStatusSubmit(event) {
  event.preventDefault();
  const feedbackEl = document.getElementById("status-feedback");
  const submitBtn = document.getElementById("status-submit-btn");
  const invoiceIdEl = document.getElementById("status-invoice-id");

  submitBtn.disabled = true;
  try {
    // Synchronous validation before permissions.request() preserves Gecko handlingUserInput.
    const invoiceId = validateInvoiceId(invoiceIdEl.value.trim());
    createConfiguredClient();

    const { granted, settings: freshSettings } = await ensurePermissionAndReloadSettings(
      state.extApi,
      getLocalStorage(),
      applyRefreshedSettings,
    );
    if (!granted) {
      throw new Error(
        "Host permission for https://api.paymos.io/* is required to query invoice status.",
      );
    }

    const client = createConfiguredClient(freshSettings);
    const invoice = await client.getInvoice(invoiceId);
    const secrets = getStoredSecrets(state.settings);
    const safeUrl = validateSafePaymentUrl(invoice.payment_url);

    const amountText = sanitizeEmailText(
      invoice.order?.amount || invoice.payment?.expected || "",
      secrets,
    );
    const currencyText = sanitizeEmailText(
      invoice.order?.currency || invoice.payment?.currency || "",
      secrets,
    );
    const networkText = sanitizeEmailText(
      invoice.payment?.network || invoice.order?.network || "",
      secrets,
    );

    const rows = [
      { label: "Invoice ID", value: invoice.invoice_id, mono: true },
      { label: "Status", value: sanitizeInvoiceStatus(invoice.status), mono: true },
      { label: "Mode", value: invoice.is_test === true ? "Sandbox" : "Live" },
    ];
    if (amountText || currencyText) {
      rows.push({ label: "Amount", value: `${amountText} ${currencyText}`.trim() });
    }
    if (networkText) {
      rows.push({ label: "Network", value: networkText });
    }
    if (typeof invoice.payment?.paid === "string" && invoice.payment.paid.trim() !== "") {
      rows.push({ label: "Paid", value: sanitizeEmailText(invoice.payment.paid, secrets) });
    }
    if (typeof invoice.updated_at === "number") {
      rows.push({ label: "Updated", value: formatUnixSecondsIso(invoice.updated_at), mono: true });
    }
    if (safeUrl) {
      rows.push({ label: "Checkout URL", value: safeUrl, href: safeUrl });
    }

    const actions = safeUrl
      ? [
          {
            label: "Copy Payment Link",
            onClick: (ev) => copyTextToClipboard(safeUrl, ev.currentTarget),
          },
        ]
      : [];

    renderMessageBox(feedbackEl, "ok", "Invoice Status", rows, actions);
  } catch (err) {
    renderMessageBox(feedbackEl, "err", "Status check failed", [formatSafeError(err)]);
  } finally {
    submitBtn.disabled = false;
  }
}

async function handleVerifyWebhookSubmit(event) {
  event.preventDefault();
  const feedbackEl = document.getElementById("webhook-feedback");
  const submitBtn = document.getElementById("webhook-submit-btn");
  const headerEl = document.getElementById("webhook-header");
  const bodyEl = document.getElementById("webhook-body");
  const secretEl = document.getElementById("webhook-secret");
  const secondaryEl = document.getElementById("webhook-secondary-secret");
  const toleranceEl = document.getElementById("webhook-tolerance");
  const nowEl = document.getElementById("webhook-now");

  submitBtn.disabled = true;
  const typedSecrets = [secretEl.value.trim(), secondaryEl.value.trim()].filter(Boolean);

  try {
    if (secretEl.value.trim() === "") {
      const fresh = await loadSettings(getLocalStorage());
      applyRefreshedSettings(fresh);
    }
    const primary = secretEl.value.trim() || state.settings.webhookSecret;
    const secondary = secondaryEl.value.trim();
    const secretList = [primary, secondary].filter((s) => s.length > 0);
    const secretInput = secretList.length <= 1 ? secretList[0] ?? "" : secretList;

    const rawTolerance = toleranceEl.value.trim();
    let toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    if (rawTolerance !== "") {
      if (!/^\d+$/.test(rawTolerance)) {
        throw new Error(
          `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
        );
      }
      toleranceSeconds = Number(rawTolerance);
    }

    const rawNow = nowEl.value.trim();
    let nowSeconds;
    if (rawNow !== "") {
      if (!/^\d+$/.test(rawNow) || Number(rawNow) > MAX_SAFE_UNIX_SECONDS) {
        throw new Error("Reference Unix timestamp must be a valid non-negative integer.");
      }
      nowSeconds = Number(rawNow);
    }

    const result = await verifyAndInspectPaymosWebhook({
      secret: secretInput,
      signatureHeader: headerEl.value.trim(),
      rawBody: bodyEl.value,
      toleranceSeconds,
      nowSeconds,
    });

    if (!result.ok) {
      renderMessageBox(feedbackEl, "err", "Webhook Verification Failed", [
        { label: "Stage", value: result.stage, mono: true },
        { label: "Reason", value: result.reason, mono: true },
        { label: "Detail", value: result.message },
      ]);
      return;
    }

    renderMessageBox(feedbackEl, "ok", "Webhook Signature Valid (Offline)", [
      { label: "Event ID", value: result.eventId, mono: true },
      { label: "Event Type", value: result.eventType, mono: true },
      { label: "Canonical Event", value: result.knownEventType ? "Yes" : "Unknown / custom" },
      { label: "Schema Version", value: String(result.version) },
      { label: "Occurred At", value: formatUnixSecondsIso(result.occurredAt), mono: true },
      {
        label: "Matched Signature",
        value: `v1[${result.verification.matchedIndex}] of ${result.verification.signatureCount} (secret #${result.verification.matchedSecretIndex + 1})`,
        mono: true,
      },
      { label: "Clock Skew", value: `${result.verification.skewSeconds}s` },
    ]);
  } catch (err) {
    renderMessageBox(feedbackEl, "err", "Webhook verification error", [
      formatSafeError(err, typedSecrets),
    ]);
  } finally {
    submitBtn.disabled = false;
  }
}

async function init() {
  // Attach all listeners synchronously before any await so native form submit and
  // Options settings updates never race with async initialization.
  wireTabs();
  wireSecretToggles();
  subscribeLocalSettingsChanges(state.extApi, applyRefreshedSettings);

  const openOptionsBtn = document.getElementById("open-options-btn");
  const configureNowBtn = document.getElementById("configure-now-btn");
  const modeBadgeEl = document.getElementById("mode-badge");
  const configWarningEl = document.getElementById("config-warning");
  const contextBannerEl = document.getElementById("context-banner");
  const createSubmitBtn = document.getElementById("create-submit-btn");
  const statusSubmitBtn = document.getElementById("status-submit-btn");
  const webhookSubmitBtn = document.getElementById("webhook-submit-btn");
  const currencySelect = document.getElementById("invoice-currency");
  const networkSelect = document.getElementById("invoice-network");
  const projectInput = document.getElementById("invoice-project-id");
  const createFeedbackEl = document.getElementById("create-feedback");

  openOptionsBtn.addEventListener("click", openExtensionOptions);
  configureNowBtn.addEventListener("click", openExtensionOptions);
  currencySelect.addEventListener("change", () => {
    syncNetworkAvailability(currencySelect, networkSelect);
  });
  document
    .getElementById("create-invoice-form")
    .addEventListener("submit", handleCreateInvoiceSubmit);
  document.getElementById("status-form").addEventListener("submit", handleCheckStatusSubmit);
  document.getElementById("webhook-form").addEventListener("submit", handleVerifyWebhookSubmit);

  populateCurrencySelect(currencySelect, DEFAULT_SETTINGS.defaultCurrency);
  populateNetworkSelect(networkSelect);
  syncNetworkAvailability(currencySelect, networkSelect);

  createSubmitBtn.disabled = true;
  statusSubmitBtn.disabled = true;
  webhookSubmitBtn.disabled = true;

  try {
    state.settings = await loadSettings(getLocalStorage());
    updateModeBadge(modeBadgeEl, configWarningEl);
    populateCurrencySelect(currencySelect, state.settings.defaultCurrency);
    syncNetworkAvailability(currencySelect, networkSelect);
    if (state.settings.projectId) {
      projectInput.value = state.settings.projectId;
    }
    await detectActiveComposeTab(contextBannerEl, createSubmitBtn);
  } catch (err) {
    renderMessageBox(createFeedbackEl, "err", "Initialization error", [formatSafeError(err)]);
  } finally {
    createSubmitBtn.disabled = false;
    statusSubmitBtn.disabled = false;
    webhookSubmitBtn.disabled = false;
  }
}

init();
