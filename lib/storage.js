/**
 * `browser.storage.local` persistence, live change subscription, and strict credential validation
 * for `thunderbird-paymos`.
 */

import {
  normalizeCurrency,
  validatePaymentApiKey,
  validatePaymentApiSecret,
  validateProjectId,
  validateWebhookSecret,
} from "./client.js";
import { PAYMOS_API_ORIGIN_PATTERN, isPaymosSupportedCurrency } from "./constants.js";
import { PaymosConfigurationError } from "./errors.js";

export const SETTINGS_STORAGE_KEY = "paymos_settings_v1";

export const DEFAULT_SETTINGS = Object.freeze({
  apiKey: "",
  apiSecret: "",
  projectId: "",
  webhookSecret: "",
  defaultCurrency: "USD",
});

function asTrimmedString(value) {
  return typeof value === "string" ? value.trim() : "";
}

/**
 * Normalizes a raw stored settings record into safe defaults.
 * @param {unknown} raw
 */
export function normalizeSettingsRecord(raw) {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const candidateCurrency = asTrimmedString(obj.defaultCurrency).toUpperCase();
  const defaultCurrency = isPaymosSupportedCurrency(candidateCurrency)
    ? candidateCurrency
    : DEFAULT_SETTINGS.defaultCurrency;

  return {
    apiKey: asTrimmedString(obj.apiKey),
    apiSecret: asTrimmedString(obj.apiSecret),
    projectId: asTrimmedString(obj.projectId),
    webhookSecret: asTrimmedString(obj.webhookSecret),
    defaultCurrency,
  };
}

/**
 * Returns the active WebExtension API namespace (`browser` preferred in Thunderbird/Gecko,
 * with `chrome` fallback).
 */
export function getExtensionApi() {
  if (typeof globalThis.browser !== "undefined" && globalThis.browser !== null) {
    return globalThis.browser;
  }
  if (typeof globalThis.chrome !== "undefined" && globalThis.chrome !== null) {
    return globalThis.chrome;
  }
  return null;
}

/**
 * Loads normalized Paymos extension settings from `storage.local`.
 */
export async function loadSettings(storageLocal) {
  if (!storageLocal || typeof storageLocal.get !== "function") {
    return { ...DEFAULT_SETTINGS };
  }
  const stored = await storageLocal.get(SETTINGS_STORAGE_KEY);
  const raw =
    stored && typeof stored === "object" && Object.prototype.hasOwnProperty.call(stored, SETTINGS_STORAGE_KEY)
      ? stored[SETTINGS_STORAGE_KEY]
      : {};
  return normalizeSettingsRecord(raw);
}

/**
 * Subscribes to `storage.onChanged` for local Paymos settings updates so an open popup
 * stays immediately synchronized when the user edits or clears credentials in Options.
 * @param {Record<string, any> | null | undefined} extApi
 * @param {(nextSettings: ReturnType<typeof normalizeSettingsRecord>) => void} onChange
 * @returns {() => void} Unsubscribe callback.
 */
export function subscribeLocalSettingsChanges(extApi, onChange) {
  const onChanged = extApi?.storage?.onChanged;
  if (
    !onChanged ||
    typeof onChanged.addListener !== "function" ||
    typeof onChange !== "function"
  ) {
    return () => undefined;
  }

  const listener = (changes, areaName) => {
    if (areaName !== "local" || !changes || typeof changes !== "object") {
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(changes, SETTINGS_STORAGE_KEY)) {
      return;
    }
    const nextSettings = normalizeSettingsRecord(changes[SETTINGS_STORAGE_KEY]?.newValue);
    onChange(nextSettings);
  };

  onChanged.addListener(listener);
  return () => {
    if (typeof onChanged.removeListener === "function") {
      onChanged.removeListener(listener);
    }
  };
}

/**
 * Validates and saves Paymos extension settings into `storage.local`.
 * Rejects Payout keys (`rk_*`), non-canonical secrets (`rs_*`), and live/test mismatches.
 */
export async function saveSettings(storageLocal, input) {
  if (!storageLocal || typeof storageLocal.set !== "function") {
    throw new PaymosConfigurationError("Extension local storage is unavailable.");
  }

  const rawApiKey = asTrimmedString(input?.apiKey);
  const rawApiSecret = asTrimmedString(input?.apiSecret);
  const rawProjectId = asTrimmedString(input?.projectId);
  const rawWebhookSecret = asTrimmedString(input?.webhookSecret);
  const rawCurrency = asTrimmedString(input?.defaultCurrency) || DEFAULT_SETTINGS.defaultCurrency;

  let apiKey = "";
  let apiSecret = "";
  if (rawApiKey !== "" || rawApiSecret !== "") {
    if (rawApiKey === "" || rawApiSecret === "") {
      throw new PaymosConfigurationError(
        "Provide both Payment API Key (pk_live_* / pk_test_*) and API Signing Secret (sk_live_* / sk_test_*), or leave both blank.",
        { secrets: [rawApiKey, rawApiSecret] },
      );
    }
    const validatedKey = validatePaymentApiKey(rawApiKey);
    apiKey = validatedKey.apiKey;
    apiSecret = validatePaymentApiSecret(rawApiSecret, validatedKey.env);
  }

  const projectId = rawProjectId !== "" ? validateProjectId(rawProjectId) : "";
  const webhookSecret = rawWebhookSecret !== "" ? validateWebhookSecret(rawWebhookSecret) : "";
  const defaultCurrency = normalizeCurrency(rawCurrency);

  const normalized = {
    apiKey,
    apiSecret,
    projectId,
    webhookSecret,
    defaultCurrency,
  };

  await storageLocal.set({ [SETTINGS_STORAGE_KEY]: normalized });
  return normalized;
}

/**
 * Clears all saved credentials (`apiKey`, `apiSecret`, `webhookSecret`) from `storage.local`
 * while preserving non-secret preferences (`projectId`, `defaultCurrency`).
 */
export async function clearSavedCredentials(storageLocal) {
  if (!storageLocal || typeof storageLocal.set !== "function") {
    throw new PaymosConfigurationError("Extension local storage is unavailable.");
  }
  const current = await loadSettings(storageLocal);
  const cleared = {
    apiKey: "",
    apiSecret: "",
    projectId: current.projectId,
    webhookSecret: "",
    defaultCurrency: current.defaultCurrency,
  };
  await storageLocal.set({ [SETTINGS_STORAGE_KEY]: cleared });
  return cleared;
}

/**
 * Collects all non-empty stored secrets for passing into `redactSecrets(...)`.
 */
export function getStoredSecrets(settings) {
  const list = [];
  if (settings && typeof settings.apiKey === "string" && settings.apiKey !== "") {
    list.push(settings.apiKey);
  }
  if (settings && typeof settings.apiSecret === "string" && settings.apiSecret !== "") {
    list.push(settings.apiSecret);
  }
  if (settings && typeof settings.webhookSecret === "string" && settings.webhookSecret !== "") {
    list.push(settings.webhookSecret);
  }
  return list;
}

function safePermissionsContains(perms, query) {
  if (typeof perms?.contains !== "function") {
    return Promise.resolve(false);
  }
  try {
    return Promise.resolve(perms.contains(query)).then(
      (has) => Boolean(has),
      () => false,
    );
  } catch {
    return Promise.resolve(false);
  }
}

/**
 * Ensures the extension holds host permission for `https://api.paymos.io/*` in Manifest V3.
 * Calls `permissions.request()` synchronously before any `await` so Gecko/Thunderbird 128+
 * preserves `handlingUserInput` user activation, falling back to `permissions.contains()`
 * only on rejection/throw or when `permissions.request` is unavailable.
 */
export function ensurePaymosApiHostPermission(extApi) {
  const perms = extApi?.permissions;
  if (!perms) {
    return Promise.resolve(true);
  }
  const query = { origins: [PAYMOS_API_ORIGIN_PATTERN] };
  if (typeof perms.request === "function") {
    try {
      const requestResult = perms.request(query);
      return Promise.resolve(requestResult).then(
        (granted) => Boolean(granted),
        () => safePermissionsContains(perms, query),
      );
    } catch {
      return safePermissionsContains(perms, query);
    }
  }
  if (typeof perms.contains === "function") {
    return safePermissionsContains(perms, query);
  }
  return Promise.resolve(true);
}

/**
 * Requests host permission synchronously (preserving Gecko `handlingUserInput`) and then
 * immediately reloads the latest Paymos settings from `storage.local` so cleared or
 * switched credentials in Options can never be bypassed by an already-open popup.
 */
export function ensurePermissionAndReloadSettings(extApi, storageLocal, onRefreshed) {
  const permPromise = ensurePaymosApiHostPermission(extApi);
  return permPromise.then(async (granted) => {
    if (!granted) {
      return { granted: false, settings: null };
    }
    const freshSettings = await loadSettings(storageLocal);
    if (typeof onRefreshed === "function") {
      onRefreshed(freshSettings);
    }
    return { granted: true, settings: freshSettings };
  });
}
