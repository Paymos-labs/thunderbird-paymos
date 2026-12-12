/**
 * Thunderbird Options page controller for `thunderbird-paymos`.
 * Plain unobfuscated ES module using ONLY safe DOM APIs (`createElement`, `textContent`,
 * `replaceChildren`) and external module scripts.
 */

import { fetchPaymosServerTime } from "../lib/client.js";
import { formatUnixSecondsIso, wireSafeExternalLink } from "../lib/compose.js";
import {
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
} from "../lib/constants.js";
import { redactSecrets, scrubControlChars } from "../lib/errors.js";
import {
  DEFAULT_SETTINGS,
  clearSavedCredentials,
  ensurePaymosApiHostPermission,
  getExtensionApi,
  loadSettings,
  saveSettings,
} from "../lib/storage.js";

const extApi = getExtensionApi();

function getLocalStorage() {
  if (typeof browser !== "undefined" && browser.storage?.local) {
    return browser.storage.local;
  }
  return extApi?.storage?.local ?? null;
}

function populateCurrencySelect(selectEl, selected) {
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

  selectEl.value = selected || "USD";
}

function showFeedback(container, kind, title, lines) {
  container.hidden = false;
  container.className = `feedback ${kind === "ok" ? "feedback-ok" : "feedback-err"}`;

  const heading = document.createElement("p");
  heading.className = "feedback-title";
  heading.textContent = title;

  const nodes = [heading];
  if (lines.length > 0) {
    const list = document.createElement("ul");
    list.className = "feedback-list";
    for (const line of lines) {
      const li = document.createElement("li");
      li.textContent = line;
      list.appendChild(li);
    }
    nodes.push(list);
  }

  container.replaceChildren(...nodes);
}

function getFormSecrets() {
  return [
    document.getElementById("api-key")?.value?.trim() || "",
    document.getElementById("api-secret")?.value?.trim() || "",
    document.getElementById("webhook-secret")?.value?.trim() || "",
  ].filter(Boolean);
}

function formatError(err) {
  const raw = err instanceof Error ? err.message : String(err);
  return scrubControlChars(redactSecrets(raw, getFormSecrets()));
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

function maskAllSecretInputs() {
  for (const id of ["api-key", "api-secret", "webhook-secret"]) {
    const input = document.getElementById(id);
    if (input) {
      input.type = "password";
    }
  }
  const buttons = document.querySelectorAll(".toggle-secret-btn");
  for (const btn of buttons) {
    btn.setAttribute("aria-pressed", "false");
    btn.textContent = "Show";
  }
}

function wireFooterExternalLinks() {
  const feedbackEl = document.getElementById("options-feedback");
  const links = document.querySelectorAll(".footer a[href]");
  for (const link of links) {
    const href = link.getAttribute("href");
    if (href) {
      wireSafeExternalLink(link, href, extApi, (failedUrl) => {
        if (feedbackEl) {
          showFeedback(feedbackEl, "err", "Could not open browser link", [
            `Open this URL manually in your browser: ${failedUrl}`,
          ]);
        }
      });
    }
  }
}

async function handleSave(event) {
  event.preventDefault();
  const feedbackEl = document.getElementById("options-feedback");
  const saveBtn = document.getElementById("save-btn");

  saveBtn.disabled = true;
  try {
    const saved = await saveSettings(getLocalStorage(), {
      apiKey: document.getElementById("api-key").value,
      apiSecret: document.getElementById("api-secret").value,
      projectId: document.getElementById("project-id").value,
      webhookSecret: document.getElementById("webhook-secret").value,
      defaultCurrency: document.getElementById("default-currency").value,
    });

    const modeSummary = !saved.apiKey
      ? "Credentials cleared (offline webhook verification still works)."
      : saved.apiKey.startsWith("pk_test_")
        ? "Sandbox mode active (pk_test_* + sk_test_*)."
        : "Live mode active (pk_live_* + sk_live_*).";

    showFeedback(feedbackEl, "ok", "Settings Saved", [
      modeSummary,
      `Default currency: ${saved.defaultCurrency}`,
      saved.projectId ? `Default Project ID: ${saved.projectId}` : "Default Project ID: (not set)",
    ]);
  } catch (err) {
    showFeedback(feedbackEl, "err", "Could not save settings", [formatError(err)]);
  } finally {
    saveBtn.disabled = false;
  }
}

async function handleTestConnection() {
  const feedbackEl = document.getElementById("options-feedback");
  const testBtn = document.getElementById("test-connection-btn");

  testBtn.disabled = true;
  try {
    // Invoked immediately before any await to preserve Gecko handlingUserInput activation.
    const granted = await ensurePaymosApiHostPermission(extApi);
    if (!granted) {
      throw new Error("Host permission for https://api.paymos.io/* was not granted.");
    }

    const result = await fetchPaymosServerTime();
    const absSkew = Math.abs(result.skewSeconds);
    const skewNote =
      absSkew > 60
        ? `Warning: clock skew is ${result.skewSeconds}s (> 60s). Sync your system clock for HMAC request signing.`
        : `Clock skew is ${result.skewSeconds}s (healthy for HMAC-SHA256 signing).`;

    showFeedback(feedbackEl, "ok", "Paymos API Reachable (GET /v1/time)", [
      `Server UTC: ${formatUnixSecondsIso(result.serverTime)} (${result.serverTime})`,
      `Local UTC: ${formatUnixSecondsIso(result.localTime)} (${result.localTime})`,
      skewNote,
    ]);
  } catch (err) {
    showFeedback(feedbackEl, "err", "API Connection Test Failed", [formatError(err)]);
  } finally {
    testBtn.disabled = false;
  }
}

async function handleClearCredentials() {
  const feedbackEl = document.getElementById("options-feedback");
  const clearBtn = document.getElementById("clear-credentials-btn");

  clearBtn.disabled = true;
  try {
    await clearSavedCredentials(getLocalStorage());
    document.getElementById("api-key").value = "";
    document.getElementById("api-secret").value = "";
    document.getElementById("webhook-secret").value = "";
    maskAllSecretInputs();

    showFeedback(feedbackEl, "ok", "Credentials Cleared", [
      "Payment API Key, API Signing Secret, and Webhook Secret were removed from browser.storage.local.",
    ]);
  } catch (err) {
    showFeedback(feedbackEl, "err", "Could not clear credentials", [formatError(err)]);
  } finally {
    clearBtn.disabled = false;
  }
}

async function init() {
  // Wire all listeners synchronously before any await so user actions never race with loadSettings.
  wireSecretToggles();
  wireFooterExternalLinks();

  const saveBtn = document.getElementById("save-btn");
  const testBtn = document.getElementById("test-connection-btn");
  const clearBtn = document.getElementById("clear-credentials-btn");
  const feedbackEl = document.getElementById("options-feedback");
  const currencySelect = document.getElementById("default-currency");

  document.getElementById("options-form").addEventListener("submit", handleSave);
  testBtn.addEventListener("click", handleTestConnection);
  clearBtn.addEventListener("click", handleClearCredentials);

  populateCurrencySelect(currencySelect, DEFAULT_SETTINGS.defaultCurrency);
  saveBtn.disabled = true;
  testBtn.disabled = true;
  clearBtn.disabled = true;

  try {
    const settings = await loadSettings(getLocalStorage());
    document.getElementById("api-key").value = settings.apiKey;
    document.getElementById("api-secret").value = settings.apiSecret;
    document.getElementById("project-id").value = settings.projectId;
    document.getElementById("webhook-secret").value = settings.webhookSecret;
    populateCurrencySelect(currencySelect, settings.defaultCurrency);
  } catch (err) {
    showFeedback(feedbackEl, "err", "Could not load saved settings", [formatError(err)]);
  } finally {
    saveBtn.disabled = false;
    testBtn.disabled = false;
    clearBtn.disabled = false;
  }
}

init();
