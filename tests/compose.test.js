import { describe, expect, it } from "vitest";
import {
  buildDefaultOrderId,
  buildInvoiceHtmlBlock,
  buildPaymentCardDomElement,
  findEarliestHtmlInsertOffset,
  formatInvoicePlainTextBlock,
  formatUnixSecondsIso,
  insertHtmlPaymentBlock,
  insertInvoiceIntoComposeTab,
  insertPlainTextPaymentBlock,
  openSafeExternalUrl,
  sanitizeEmailText,
  sanitizeInvoiceStatus,
  serializeHtmlDocument,
  validateSafePaymentUrl,
  wireSafeExternalLink,
} from "../lib/compose.js";
import {
  SETTINGS_STORAGE_KEY,
  clearSavedCredentials,
  ensurePaymosApiHostPermission,
  ensurePermissionAndReloadSettings,
  getStoredSecrets,
  loadSettings,
  saveSettings,
  subscribeLocalSettingsChanges,
} from "../lib/storage.js";

function createMinimalMockDocument() {
  class MockNode {
    constructor(nodeType) {
      this.nodeType = nodeType;
      this.childNodes = [];
      this.parentNode = null;
    }
    appendChild(child) {
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    insertBefore(child, ref) {
      const idx = this.childNodes.indexOf(ref);
      if (idx === -1) return this.appendChild(child);
      child.parentNode = this;
      this.childNodes.splice(idx, 0, child);
      return child;
    }
  }
  class MockText extends MockNode {
    constructor(value) {
      super(3);
      this.nodeValue = String(value);
    }
  }
  class MockComment extends MockNode {
    constructor(value) {
      super(8);
      this.nodeValue = String(value);
    }
  }
  class MockElement extends MockNode {
    constructor(tagName) {
      super(1);
      this.tagName = tagName.toUpperCase();
      this.attributes = [];
    }
    setAttribute(name, value) {
      const existing = this.attributes.find((a) => a.name === name);
      if (existing) {
        existing.value = String(value);
      } else {
        this.attributes.push({ name, value: String(value) });
      }
    }
    getAttribute(name) {
      return this.attributes.find((a) => a.name === name)?.value ?? null;
    }
    set textContent(val) {
      this.childNodes = [new MockText(val)];
    }
    get textContent() {
      return this.childNodes
        .map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent ?? ""))
        .join("");
    }
    matchesSingleSelector(sel) {
      const trimmed = sel.trim();
      if (trimmed.startsWith(".")) {
        const cls = this.getAttribute("class") || "";
        return cls.split(/\s+/).includes(trimmed.slice(1));
      }
      if (trimmed === "blockquote[type='cite']" || trimmed === 'blockquote[type="cite"]') {
        return this.tagName === "BLOCKQUOTE" && this.getAttribute("type") === "cite";
      }
      return false;
    }
    querySelector(selector) {
      const parts = selector.split(",");
      const walk = (node) => {
        for (const child of node.childNodes) {
          if (child.nodeType === 1) {
            if (parts.some((p) => child.matchesSingleSelector(p))) {
              return child;
            }
            const nested = walk(child);
            if (nested) return nested;
          }
        }
        return null;
      };
      return walk(this);
    }
  }

  const html = new MockElement("html");
  const head = new MockElement("head");
  const style = new MockElement("style");
  style.appendChild(new MockText(".mail > p { color: #111; }"));
  head.appendChild(style);
  const body = new MockElement("body");
  const greeting = new MockElement("p");
  greeting.textContent = "Hi Alice,";
  const sig = new MockElement("div");
  sig.setAttribute("class", "moz-signature");
  sig.textContent = "-- Bob";
  body.appendChild(greeting);
  body.appendChild(sig);
  html.appendChild(head);
  html.appendChild(body);

  return {
    doctype: { name: "html" },
    documentElement: html,
    body,
    createElement: (tag) => new MockElement(tag),
    createTextNode: (text) => new MockText(text),
    createComment: (text) => new MockComment(text),
  };
}

describe("Strict payment_url anti-phishing / anti-XSS validation and sanitizers", () => {
  it("accepts clean https:// paymos.io checkout URLs", () => {
    expect(validateSafePaymentUrl("https://pay.paymos.io/i/inv_123")).toBe(
      "https://pay.paymos.io/i/inv_123",
    );
    expect(validateSafePaymentUrl("https://paymos.io/docs/overview")).toBe(
      "https://paymos.io/docs/overview",
    );
  });

  it("blocks javascript:, data:, cleartext http://, phishing hosts, userinfo, and HTML/URL breakouts", () => {
    const malicious = [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "http://pay.paymos.io/i/inv_123",
      "https://evil.example/i/inv_123",
      "https://paymos.io.evil.example/i/inv_123",
      "https://attacker@pay.paymos.io/i/inv_123",
      "https://pay%2epaymos.io/i/inv_123",
      "https://127.0.0.1/i/inv_123",
      'https://pay.paymos.io/i/inv_123" onclick="alert(1)',
      "https://pay.paymos.io/i/inv_123<script>",
      "https://pay.paymos.io/i/inv_123`backtick`",
      "https://pay.paymos.io/i/inv_123(paren)",
      "https://pay.paymos.io/i/inv_123 with space",
      "https://pay.paymos.io/i/inv_\uD800",
    ];

    for (const url of malicious) {
      expect(validateSafePaymentUrl(url), `expected null for ${url}`).toBeNull();
    }
  });

  it("sanitizes statuses, bidi/control chars, timestamps, and default order IDs", () => {
    expect(sanitizeInvoiceStatus("PAID_OVER")).toBe("paid_over");
    expect(sanitizeInvoiceStatus("<script>alert(1)</script>")).toBe("unknown");
    expect(sanitizeEmailText("Hi\u202E\r\n sk_live_secret12", ["sk_live_secret12"])).toBe(
      "Hi [REDACTED]",
    );
    expect(formatUnixSecondsIso(1700000000)).toBe("2023-11-14T22:13:20.000Z");
    expect(formatUnixSecondsIso(9_999_999_999_999)).toBe("out-of-range");
    expect(buildDefaultOrderId(1700000000 * 1000)).toMatch(/^tb-1700000000-[0-9a-z]+$/i);
  });
});

describe("Thunderbird compose insertion (plain-text & HTML XSS defense)", () => {
  const sampleInvoice = {
    invoice_id: "inv_tb_001",
    status: "awaiting_client",
    is_test: true,
    payment_url: "https://pay.paymos.io/i/inv_tb_001",
    order: {
      external_id: "ord-42",
      amount: "99.50",
      currency: "USDT",
      network: "TRC20",
      products: [{ title: 'Plan <img src=x onerror=alert(1)> "Pro"\u202E' }],
    },
  };

  it("formats plain-text payment block and inserts above Thunderbird -- signature (CRLF & LF)", () => {
    const block = formatInvoicePlainTextBlock(sampleInvoice, { secrets: ["sk_test_secret"] });
    expect(block).toContain("Paymos Crypto Invoice [Sandbox] (inv_tb_001)");
    expect(block).toContain("Amount: 99.50 USDT");
    expect(block).toContain("Network: TRC20");
    expect(block).toContain("Pay via Paymos: https://pay.paymos.io/i/inv_tb_001");
    expect(block).not.toContain("\u202E");

    const withSigCrlf = "Hi team,\r\n\r\nPlease pay below.\r\n\r\n-- \r\nAlice";
    const updatedCrlf = insertPlainTextPaymentBlock(withSigCrlf, sampleInvoice);
    expect(updatedCrlf.indexOf("Paymos Crypto Invoice")).toBeLessThan(
      updatedCrlf.indexOf("-- \r\nAlice"),
    );

    const noSig = "Hello";
    const updatedNoSig = insertPlainTextPaymentBlock(noSig, sampleInvoice);
    expect(updatedNoSig).toContain("Hello\n\n----------------------------------------");

    // Fresh draft starting directly at index 0 with "-- \nSignature"
    const startWithSig = "-- \nAlice";
    const updatedStartSig = insertPlainTextPaymentBlock(startWithSig, sampleInvoice);
    expect(updatedStartSig.startsWith("----------------------------------------")).toBe(true);
    expect(updatedStartSig.endsWith("\n\n-- \nAlice")).toBe(true);
  });

  it("escapes XSS payloads in HTML fallback insertion and inserts above earliest quote or <pre class=moz-signature>", () => {
    const cardHtml = buildInvoiceHtmlBlock(sampleInvoice);
    expect(cardHtml).toContain('href="https://pay.paymos.io/i/inv_tb_001"');
    expect(cardHtml).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(cardHtml).not.toContain("<img src=x");

    const existingPreSig =
      '<!DOCTYPE html><html><body><p>Hello</p><pre class="moz-signature">-- Bob</pre></body></html>';
    const updatedPreSig = insertHtmlPaymentBlock(existingPreSig, sampleInvoice, { DOMParser: null });
    expect(updatedPreSig.indexOf('data-paymos-invoice="inv_tb_001"')).toBeLessThan(
      updatedPreSig.indexOf('class="moz-signature"'),
    );

    // Reply where .moz-cite-prefix comes BEFORE a bottom .moz-signature: must insert above .moz-cite-prefix!
    const replyThenSig =
      '<!DOCTYPE html><html><body><p>Reply</p><div class="moz-cite-prefix">On Mon wrote:</div><blockquote type="cite">old</blockquote><div class="moz-signature">-- Bob</div></body></html>';
    const updatedReply = insertHtmlPaymentBlock(replyThenSig, sampleInvoice, { DOMParser: null });
    expect(updatedReply.indexOf('data-paymos-invoice="inv_tb_001"')).toBeLessThan(
      updatedReply.indexOf('class="moz-cite-prefix"'),
    );

    // Must skip HTML comments, ignore data-class/data-type false matches, and stay O(n) on unclosed tags
    const trickyHtml =
      '<!DOCTYPE html><html><body><!-- <div class="moz-signature"> -->' +
      '<div data-class="moz-signature">real text</div>' +
      '<blockquote data-type="cite">not a quote</blockquote>' +
      '<div class="moz-signature">-- Bob</div></body></html>';
    const trickyInserted = insertHtmlPaymentBlock(trickyHtml, sampleInvoice, { DOMParser: null });
    expect(trickyInserted.indexOf('data-paymos-invoice="inv_tb_001"')).toBeGreaterThan(
      trickyInserted.indexOf("not a quote"),
    );
    expect(trickyInserted.indexOf('data-paymos-invoice="inv_tb_001"')).toBeLessThan(
      trickyInserted.indexOf('<div class="moz-signature">-- Bob'),
    );

    const unclosedStorm = "<div ".repeat(20_000) + "</body>";
    const startMs = Date.now();
    expect(findEarliestHtmlInsertOffset(unclosedStorm)).toBe(-1);
    expect(Date.now() - startMs).toBeLessThan(1000);
  });

  it("inserts payment card via DOMParser before earliest nested quote/signature and guards null doc.body", () => {
    const doc = createMinimalMockDocument();
    // Insert a nested wrapper containing .moz-cite-prefix BEFORE .moz-signature
    const wrapper = doc.createElement("div");
    const cite = doc.createElement("div");
    cite.setAttribute("class", "moz-cite-prefix");
    cite.textContent = "On Mon wrote:";
    wrapper.appendChild(cite);
    doc.body.insertBefore(wrapper, doc.body.childNodes[1]);

    const FakeDOMParser = class {
      parseFromString() {
        return doc;
      }
    };

    const htmlOut = insertHtmlPaymentBlock("<ignored>", sampleInvoice, {
      DOMParser: FakeDOMParser,
    });
    expect(htmlOut).toContain("<!DOCTYPE html>");
    expect(htmlOut).toContain(".mail > p { color: #111; }");
    expect(htmlOut).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(htmlOut).not.toContain("<img ");
    expect(htmlOut.indexOf('data-paymos-invoice="inv_tb_001"')).toBeLessThan(
      htmlOut.indexOf('class="moz-cite-prefix"'),
    );

    // Null doc.body guard
    const bodylessDoc = createMinimalMockDocument();
    bodylessDoc.documentElement.childNodes = [bodylessDoc.documentElement.childNodes[0]];
    bodylessDoc.body = null;
    const BodylessParser = class {
      parseFromString() {
        return bodylessDoc;
      }
    };
    const bodylessOut = insertHtmlPaymentBlock("<ignored>", sampleInvoice, {
      DOMParser: BodylessParser,
    });
    expect(bodylessOut).toContain("<body>");
    expect(bodylessOut).toContain('data-paymos-invoice="inv_tb_001"');

    const standaloneCard = buildPaymentCardDomElement(createMinimalMockDocument(), sampleInvoice);
    expect(standaloneCard.getAttribute("data-paymos-invoice")).toBe("inv_tb_001");
    expect(serializeHtmlDocument(doc)).toContain("inv_tb_001");
  });

  it("hardens serializeHtmlDocument against comment breakout, Outlook/Word XML tags, rawtext end-tags, and <pre> leading newlines", () => {
    const doc = createMinimalMockDocument();
    doc.body.childNodes = [];

    // 1. Adversarial HTML comments
    for (const payload of [
      "foo --><script>alert(1)</script><!-- bar",
      "foo --!><img src=x>",
      ">leading",
      "->leading",
      "trailing-",
      "trailing!",
      "----",
    ]) {
      doc.body.appendChild(doc.createComment(payload));
    }

    // 2. Outlook/Word XML-prefixed tags & invalid tag child preservation
    const outlookP = doc.createElement("o:p");
    outlookP.textContent = "Outlook line";
    doc.body.appendChild(outlookP);
    const wordSdt = doc.createElement("w:sdt");
    wordSdt.textContent = "Word content";
    doc.body.appendChild(wordSdt);
    const badTag = doc.createElement("123bad");
    badTag.textContent = "Keep user text";
    doc.body.appendChild(badTag);

    // 3. HTML5 rawtext elements neutralizing their own end-tags
    for (const rawTag of ["style", "xmp", "iframe", "noembed", "noframes", "plaintext"]) {
      const el = doc.createElement(rawTag);
      el.appendChild(doc.createTextNode(`a > b </${rawTag.toUpperCase()}> tail`));
      doc.body.appendChild(el);
    }

    // 4. Split adjacent text nodes inside rawtext <style> and <script> (cross-boundary end-tag breakout)
    const splitStyle = doc.createElement("style");
    splitStyle.appendChild(doc.createTextNode("body { color: red; }</"));
    splitStyle.appendChild(doc.createTextNode("style><img src=x onerror=alert(1)>"));
    doc.body.appendChild(splitStyle);

    const splitScript = doc.createElement("script");
    splitScript.appendChild(doc.createTextNode("const a = '</"));
    splitScript.appendChild(doc.createTextNode("script>alert(1)</script>';"));
    doc.body.appendChild(splitScript);

    // 5. <pre>, <textarea>, <listing> leading newline preservation
    for (const preTag of ["pre", "textarea", "listing"]) {
      const el = doc.createElement(preTag);
      el.appendChild(doc.createTextNode("\nfirst-line"));
      doc.body.appendChild(el);
    }

    const out = serializeHtmlDocument(doc);
    // Comments cannot break out with --> or --!> or <!-->
    const comments = out.match(/<!--[\s\S]*?-->/g) || [];
    expect(comments).toHaveLength(7);
    for (const c of comments) {
      const inner = c.slice(4, -3);
      expect(inner).not.toContain("--");
      expect(inner.startsWith(">")).toBe(false);
      expect(inner.startsWith("->")).toBe(false);
      expect(inner.endsWith("-")).toBe(false);
      expect(inner.endsWith("!")).toBe(false);
    }

    expect(out).toContain("<o:p>Outlook line</o:p>");
    expect(out).toContain("<w:sdt>Word content</w:sdt>");
    expect(out).toContain("Keep user text");
    expect(out).not.toContain("<123bad>");

    expect(out).toContain("<style>a > b <\\/style> tail</style>");
    expect(out).toContain("<xmp>a > b <\\/xmp> tail</xmp>");
    expect(out).toContain("<iframe>a > b <\\/iframe> tail</iframe>");
    expect(out).toContain("<noembed>a > b <\\/noembed> tail</noembed>");
    expect(out).toContain("<noframes>a > b <\\/noframes> tail</noframes>");
    expect(out).toContain("<plaintext>a > b <\\/plaintext> tail</plaintext>");

    expect(out).toContain("<style>body { color: red; }<\\/style><img src=x onerror=alert(1)></style>");
    expect(out).toContain("<script>const a = '<\\/script>alert(1)<\\/script>';</script>");

    expect(out).toContain("<pre>\n\nfirst-line</pre>");
    expect(out).toContain("<textarea>\n\nfirst-line</textarea>");
    expect(out).toContain("<listing>\n\nfirst-line</listing>");
  });

  it("opens validated Paymos links with fallback chain (openDefaultBrowser -> tabs.create -> open) and reports total failure via onError", async () => {
    const opened = [];
    const extApi = {
      windows: {
        openDefaultBrowser: async (url) => {
          opened.push(url);
        },
      },
    };

    expect(await openSafeExternalUrl("https://pay.paymos.io/i/inv_1", extApi)).toBe(true);
    expect(await openSafeExternalUrl("https://evil.example/phish", extApi)).toBe(false);
    expect(await openSafeExternalUrl("javascript:alert(1)", extApi)).toBe(false);
    expect(opened).toEqual(["https://pay.paymos.io/i/inv_1"]);

    // Async rejection on openDefaultBrowser -> falls back cleanly to tabs.create
    const tabUrls = [];
    const fallbackOnRejectApi = {
      windows: {
        openDefaultBrowser: async () => {
          throw new Error("OS handler unavailable");
        },
      },
      tabs: {
        create: async ({ url }) => {
          tabUrls.push(url);
        },
      },
    };
    expect(await openSafeExternalUrl("https://pay.paymos.io/i/inv_2", fallbackOnRejectApi)).toBe(
      true,
    );
    expect(tabUrls).toEqual(["https://pay.paymos.io/i/inv_2"]);

    // Sync throw on openDefaultBrowser -> falls back cleanly to tabs.create (never throws sync)
    const syncThrowApi = {
      windows: {
        openDefaultBrowser: () => {
          throw new Error("sync failure");
        },
      },
      tabs: {
        create: async ({ url }) => {
          tabUrls.push(url);
        },
      },
    };
    expect(await openSafeExternalUrl("https://pay.paymos.io/i/inv_3", syncThrowApi)).toBe(true);
    expect(tabUrls).toContain("https://pay.paymos.io/i/inv_3");

    // Total failure across all strategies -> returns false and invokes onError callback
    const origOpen = globalThis.open;
    globalThis.open = () => {
      throw new Error("popup blocked");
    };
    try {
      const allFailApi = {
        windows: {
          openDefaultBrowser: () => {
            throw new Error("sync fail");
          },
        },
        tabs: {
          create: async () => {
            throw new Error("async fail");
          },
        },
      };
      expect(await openSafeExternalUrl("https://paymos.io/docs/overview", allFailApi)).toBe(false);

      const listeners = {};
      const attrs = {};
      const fakeAnchor = {
        setAttribute: (k, v) => {
          attrs[k] = v;
        },
        addEventListener: (type, fn) => {
          listeners[type] = fn;
        },
      };
      const errors = [];
      expect(
        wireSafeExternalLink(fakeAnchor, "https://paymos.io/docs/overview", allFailApi, (u) =>
          errors.push(u),
        ),
      ).toBe(true);
      expect(attrs.href).toBe("https://paymos.io/docs/overview");
      expect(attrs.rel).toBe("noopener noreferrer");

      let prevented = false;
      expect(() =>
        listeners.click({
          preventDefault: () => {
            prevented = true;
          },
        }),
      ).not.toThrow();
      expect(prevented).toBe(true);
      await new Promise((r) => setTimeout(r, 10));
      expect(errors).toEqual(["https://paymos.io/docs/overview"]);
      expect(wireSafeExternalLink(fakeAnchor, "https://evil.example/", extApi)).toBe(false);
    } finally {
      globalThis.open = origOpen;
    }
  });

  it("supports plain-text & HTML Thunderbird compose tabs and refuses untrusted payment_url", async () => {
    const writes = [];
    const composeApiPlain = {
      getComposeDetails: async () => ({
        isPlainText: true,
        plainTextBody: "Hello,\n\n-- \nSender",
      }),
      setComposeDetails: async (tabId, details) => {
        writes.push({ tabId, details });
      },
    };

    const resPlain = await insertInvoiceIntoComposeTab(composeApiPlain, 7, sampleInvoice);
    expect(resPlain.mode).toBe("plain");
    expect(writes[0].tabId).toBe(7);
    expect(writes[0].details.plainTextBody).toContain("https://pay.paymos.io/i/inv_tb_001");

    const composeApiHtml = {
      getComposeDetails: async () => ({
        isPlainText: false,
        body: '<html><body><p>Hello</p><div class="moz-signature">-- Sender</div></body></html>',
      }),
      setComposeDetails: async (tabId, details) => {
        writes.push({ tabId, details });
      },
    };
    const resHtml = await insertInvoiceIntoComposeTab(composeApiHtml, 8, sampleInvoice, {
      DOMParser: null,
    });
    expect(resHtml.mode).toBe("html");
    expect(writes[1].details.body).toContain('data-paymos-invoice="inv_tb_001"');

    const badInvoice = { ...sampleInvoice, payment_url: "https://phishing.example/pay" };
    await expect(insertInvoiceIntoComposeTab(composeApiPlain, 7, badInvoice)).rejects.toThrow(
      /unsafe payment_url/i,
    );
  });
});

describe("Extension storage.local settings and host permission helper", () => {
  it("validates, persists, extracts secrets, and clears credentials cleanly", async () => {
    const store = new Map();
    const storageLocal = {
      get: async (key) => ({ [key]: store.get(key) }),
      set: async (obj) => {
        for (const [k, v] of Object.entries(obj)) store.set(k, v);
      },
    };

    const initial = await loadSettings(storageLocal);
    expect(initial.defaultCurrency).toBe("USD");
    expect(initial.apiKey).toBe("");

    await expect(
      saveSettings(storageLocal, {
        apiKey: "rk_live_payout",
        apiSecret: "sk_live_secret",
        defaultCurrency: "USD",
      }),
    ).rejects.toThrow(/Payout API keys/);

    await expect(
      saveSettings(storageLocal, {
        apiKey: "pk_test_only",
        apiSecret: "",
        defaultCurrency: "USD",
      }),
    ).rejects.toThrow(/Provide both/);

    const saved = await saveSettings(storageLocal, {
      apiKey: "pk_test_abc",
      apiSecret: "sk_test_xyz",
      projectId: "prj_main",
      webhookSecret: "whsec_local_1",
      defaultCurrency: "eur",
    });
    expect(saved.defaultCurrency).toBe("EUR");
    expect((await loadSettings(storageLocal)).projectId).toBe("prj_main");
    expect(getStoredSecrets(saved)).toEqual(["pk_test_abc", "sk_test_xyz", "whsec_local_1"]);

    const cleared = await clearSavedCredentials(storageLocal);
    expect(cleared.apiKey).toBe("");
    expect(cleared.apiSecret).toBe("");
    expect(cleared.webhookSecret).toBe("");
    expect(cleared.projectId).toBe("prj_main");
    expect(cleared.defaultCurrency).toBe("EUR");
  });

  it("calls permissions.request synchronously before any microtask turn (preserving Gecko handlingUserInput) and falls back to contains on rejection", async () => {
    let handlingUserInput = true;
    queueMicrotask(() => {
      handlingUserInput = false;
    });

    let requestedOrigins = null;
    const geckoApi = {
      permissions: {
        contains: async () => false,
        request: async (q) => {
          if (!handlingUserInput) {
            throw new Error("permissions.request may only be called from a user input handler");
          }
          requestedOrigins = q.origins;
          return true;
        },
      },
    };
    expect(await ensurePaymosApiHostPermission(geckoApi)).toBe(true);
    expect(requestedOrigins).toEqual(["https://api.paymos.io/*"]);

    // Fallback to contains() if request() rejects, and never throws sync if contains() throws sync
    const fallbackApi = {
      permissions: {
        request: async () => {
          throw new Error("User gesture expired");
        },
        contains: async (q) => q.origins.includes("https://api.paymos.io/*"),
      },
    };
    expect(await ensurePaymosApiHostPermission(fallbackApi)).toBe(true);

    const syncContainsThrowApi = {
      permissions: {
        contains: () => {
          throw new Error("contains exploded synchronously");
        },
      },
    };
    expect(await ensurePaymosApiHostPermission(syncContainsThrowApi)).toBe(false);
  });

  it("synchronizes live storage.onChanged updates and reloads fresh settings after permission without losing handlingUserInput", async () => {
    const listeners = new Set();
    const store = new Map();
    const storageLocal = {
      get: async (key) => ({ [key]: store.get(key) }),
      set: async (obj) => {
        for (const [k, v] of Object.entries(obj)) store.set(k, v);
      },
    };
    const extApi = {
      storage: {
        local: storageLocal,
        onChanged: {
          addListener: (fn) => listeners.add(fn),
          removeListener: (fn) => listeners.delete(fn),
        },
      },
    };

    const observed = [];
    const unsubscribe = subscribeLocalSettingsChanges(extApi, (s) => observed.push(s));
    for (const fn of listeners) {
      // Unrelated area and key should be ignored
      fn({ [SETTINGS_STORAGE_KEY]: { newValue: { apiKey: "pk_live_ignored" } } }, "sync");
      fn({ other_key: { newValue: {} } }, "local");
      // Local Paymos settings update should propagate normalized
      fn(
        {
          [SETTINGS_STORAGE_KEY]: {
            newValue: {
              apiKey: "pk_test_livechange",
              apiSecret: "sk_test_livechange",
              projectId: "prj_new",
              defaultCurrency: "usdt",
            },
          },
        },
        "local",
      );
    }
    expect(observed).toHaveLength(1);
    expect(observed[0]).toEqual({
      apiKey: "pk_test_livechange",
      apiSecret: "sk_test_livechange",
      projectId: "prj_new",
      webhookSecret: "",
      defaultCurrency: "USDT",
    });
    unsubscribe();
    expect(listeners.size).toBe(0);

    // Post-permission reload catches Live->Sandbox switch or cleared credentials while keeping handlingUserInput intact
    await saveSettings(storageLocal, {
      apiKey: "pk_test_switched",
      apiSecret: "sk_test_switched",
      projectId: "prj_sandbox",
      defaultCurrency: "USD",
    });
    let handlingUserInput = true;
    queueMicrotask(() => {
      handlingUserInput = false;
    });
    const permApi = {
      permissions: {
        request: async () => {
          if (!handlingUserInput) throw new Error("lost handlingUserInput");
          return true;
        },
      },
    };
    let refreshedSnapshot = null;
    const outcome = await ensurePermissionAndReloadSettings(permApi, storageLocal, (fresh) => {
      refreshedSnapshot = fresh;
    });
    expect(outcome.granted).toBe(true);
    expect(outcome.settings?.apiKey).toBe("pk_test_switched");
    expect(refreshedSnapshot?.apiKey).toBe("pk_test_switched");

    // Cleared credentials are observed immediately on next reload
    await clearSavedCredentials(storageLocal);
    let handlingUserInput2 = true;
    queueMicrotask(() => {
      handlingUserInput2 = false;
    });
    const permApi2 = {
      permissions: {
        request: async () => {
          if (!handlingUserInput2) throw new Error("lost handlingUserInput");
          return true;
        },
      },
    };
    const clearedOutcome = await ensurePermissionAndReloadSettings(permApi2, storageLocal);
    expect(clearedOutcome.granted).toBe(true);
    expect(clearedOutcome.settings?.apiKey).toBe("");
  });
});
