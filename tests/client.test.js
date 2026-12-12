import { describe, expect, it } from "vitest";
import { PaymosClient, fetchPaymosServerTime } from "../lib/client.js";
import { PaymosApiError, PaymosConfigurationError } from "../lib/errors.js";

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("PaymosClient endpoints and validation", () => {
  it("signs POST /v1/invoices with canonical HMAC-SHA256 headers for crypto + TRC20 + title", async () => {
    const calls = [];
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async (url, init) => {
        calls.push({ url, init });
        return jsonResponse(
          {
            invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
            project_id: "prj_1",
            status: "awaiting_client",
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX",
            order: {
              external_id: "tb-order-1",
              amount: "47.00",
              currency: "USDT",
              network: "TRC20",
              products: [{ title: "Retainer", quantity: 1, unit_amount: "47.00" }],
            },
          },
          201,
        );
      },
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });

    const inv = await client.createInvoice({
      projectId: "prj_1",
      amount: "47.00",
      currency: "USDT",
      network: "TRC20",
      title: "Retainer",
      externalOrderId: "tb-order-1",
    });

    expect(inv.invoice_id).toBe("inv_74BPZFhr9qy9Uz2fbRkdJX");
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://api.paymos.io/v1/invoices");
    expect(calls[0].init.method).toBe("POST");
    expect(calls[0].init.redirect).toBe("manual");
    expect(calls[0].init.credentials).toBe("omit");
    expect(calls[0].init.cache).toBe("no-store");
    const headers = calls[0].init.headers;
    expect(headers.get("Authorization")).toMatch(/^HMAC-SHA256 pk_test_key:[A-Za-z0-9+/=]+$/);
    expect(headers.get("X-Request-Timestamp")).toBe("1700000000");
    expect(JSON.parse(calls[0].init.body)).toEqual({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USDT",
      network: "TRC20",
      external_order_id: "tb-order-1",
      products: [{ title: "Retainer", quantity: 1, unit_amount: "47.00" }],
    });
  });

  it("supports fiat USD and gold-backed XAUT invoices without products", async () => {
    const bodies = [];
    const client = new PaymosClient({
      apiKey: "pk_live_abc",
      apiSecret: "sk_live_def",
      fetch: async (_url, init) => {
        bodies.push(JSON.parse(init.body));
        return jsonResponse({
          invoice_id: "inv_fiat_1",
          status: "awaiting_client",
          is_test: false,
          payment_url: "https://pay.paymos.io/i/inv_fiat_1",
        });
      },
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });

    expect(client.isTestMode).toBe(false);
    await client.createInvoice({
      projectId: "prj_1",
      amount: "125.50",
      currency: "USD",
      externalOrderId: "ord-usd",
    });
    await client.createInvoice({
      projectId: "prj_1",
      amount: "0.25",
      currency: "XAUT",
      network: "ERC20",
      externalOrderId: "ord-xaut",
    });

    expect(bodies[0]).toEqual({
      project_id: "prj_1",
      amount: "125.50",
      currency: "USD",
      external_order_id: "ord-usd",
    });
    expect(bodies[1]).toEqual({
      project_id: "prj_1",
      amount: "0.25",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "ord-xaut",
    });
  });

  it("rejects network with fiat currency, rejects 'tron' with TRC20 hint, and rejects control chars in title", async () => {
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async () => {
        throw new Error("should not reach network");
      },
    });

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "47.00",
        currency: "USD",
        network: "TRC20",
        externalOrderId: "tb-order-fiat",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "47.00",
        currency: "USDT",
        network: "tron",
        externalOrderId: "tb-order-tron",
      }),
    ).rejects.toThrow(/TRC20/);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "47.00",
        currency: "USD",
        title: "Bad\u0007Title",
        externalOrderId: "tb-order-ctrl",
      }),
    ).rejects.toThrow(PaymosConfigurationError);
  });

  it("fetches GET /v1/invoices/{id} and rejects mismatched or invalid invoice_id responses", async () => {
    let mode = "ok";
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async (url) => {
        expect(url).toBe("https://api.paymos.io/v1/invoices/inv_match_1");
        if (mode === "ok") {
          return jsonResponse({
            invoice_id: "inv_match_1",
            status: "paid",
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_match_1",
          });
        }
        return jsonResponse({
          invoice_id: "inv_other_2",
          status: "paid",
        });
      },
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });

    const ok = await client.getInvoice("inv_match_1");
    expect(ok.status).toBe("paid");

    mode = "mismatch";
    await expect(client.getInvoice("inv_match_1")).rejects.toThrow(/mismatched invoice_id/);
  });

  it("queries GET /v1/time without credentials and computes clock skew", async () => {
    const res = await fetchPaymosServerTime({
      fetch: async (url, init) => {
        expect(url).toBe("https://api.paymos.io/v1/time");
        expect(init.method).toBe("GET");
        expect(init.redirect).toBe("manual");
        expect(init.credentials).toBe("omit");
        expect(init.cache).toBe("no-store");
        return jsonResponse({ server_time: 1700000000 });
      },
      clock: () => 1700000005 * 1000,
    });

    expect(res).toEqual({
      serverTime: 1700000000,
      localTime: 1700000005,
      skewSeconds: 5,
    });
  });

  it("refuses 3xx and opaqueredirect responses fail-closed", async () => {
    const clientRedirect = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async () =>
        new Response(null, { status: 302, headers: { Location: "https://evil.example/" } }),
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });
    await expect(clientRedirect.getInvoice("inv_redir")).rejects.toThrow(/redirect/i);

    await expect(
      fetchPaymosServerTime({
        fetch: async () => ({
          type: "opaqueredirect",
          status: 0,
          ok: false,
          headers: new Headers(),
          body: null,
        }),
      }),
    ).rejects.toThrow(/redirect/i);
  });

  it("retries GET on 503 and transient network errors", async () => {
    let attempts = 0;
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxRetries: 2,
      baseDelayMs: 10,
      fetch: async () => {
        attempts += 1;
        if (attempts === 1) {
          return jsonResponse({ detail: "Unavailable" }, 503);
        }
        if (attempts === 2) {
          throw new Error("Temporary socket reset");
        }
        return jsonResponse({
          invoice_id: "inv_retry_ok",
          status: "confirming",
        });
      },
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });

    const inv = await client.getInvoice("inv_retry_ok");
    expect(inv.status).toBe("confirming");
    expect(attempts).toBe(3);
  });

  it("retries POST on 429 honoring Retry-After and never retries POST on 500 while redacting secrets", async () => {
    let postAttempts = 0;
    const sleeps = [];
    const clientRetry = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxRetries: 2,
      baseDelayMs: 50,
      fetch: async () => {
        postAttempts += 1;
        if (postAttempts === 1) {
          return jsonResponse({ detail: "Slow down" }, 429, { "Retry-After": "1" });
        }
        return jsonResponse({
          invoice_id: "inv_after_429",
          status: "awaiting_client",
          payment_url: "https://pay.paymos.io/i/inv_after_429",
        });
      },
      clock: () => 1700000000 * 1000,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    const created = await clientRetry.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "ord-429",
    });
    expect(created.invoice_id).toBe("inv_after_429");
    expect(postAttempts).toBe(2);
    expect(sleeps).toEqual([1000]);

    let post500Attempts = 0;
    const clientNoRetry500 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxRetries: 2,
      fetch: async () => {
        post500Attempts += 1;
        return jsonResponse(
          {
            title: "Internal Error",
            status: 500,
            detail: "Failed using sk_test_secret",
            code: "server",
          },
          500,
        );
      },
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });

    try {
      await clientNoRetry500.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-500",
      });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      expect(err.status).toBe(500);
      expect(err.code).toBe("server");
      expect(post500Attempts).toBe(1);
      expect(err.message).not.toContain("sk_test_secret");
      expect(err.message).toContain("[REDACTED]");
    }
  });

  it("enforces streaming maxResponseBytes cap on both Content-Length and chunked streams", async () => {
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxResponseBytes: 100,
      fetch: async () =>
        new Response("{}", {
          status: 200,
          headers: { "Content-Length": "500" },
        }),
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });
    await expect(client.getInvoice("inv_cl_big")).rejects.toThrow(/maximum allowed size/i);

    const oversized = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(64).fill(0x61));
        controller.enqueue(new Uint8Array(64).fill(0x62));
        controller.close();
      },
    });
    const streamClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxResponseBytes: 100,
      fetch: async () => new Response(oversized, { status: 200 }),
      clock: () => 1700000000 * 1000,
      sleep: async () => undefined,
    });
    await expect(streamClient.getInvoice("inv_stream_big")).rejects.toThrow(/maximum allowed size/i);
  });

  it("avoids WebIDL Illegal invocation when globalThis.fetch is passed explicitly or used by default", async () => {
    const originalFetch = globalThis.fetch;
    try {
      const strictWebIdlFetch = function strictFetch(_url, _init) {
        if (this !== globalThis) {
          throw new TypeError("Illegal invocation");
        }
        return Promise.resolve(
          jsonResponse({
            server_time: 1700000000,
            invoice_id: "inv_webidl",
            status: "paid",
          }),
        );
      };
      globalThis.fetch = strictWebIdlFetch;

      // Explicit fetch: globalThis.fetch
      const explicitClient = new PaymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        fetch: globalThis.fetch,
        clock: () => 1700000000 * 1000,
      });
      const inv1 = await explicitClient.getInvoice("inv_webidl");
      expect(inv1.status).toBe("paid");

      // Default globalThis.fetch
      const defaultClient = new PaymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        clock: () => 1700000000 * 1000,
      });
      const inv2 = await defaultClient.getInvoice("inv_webidl");
      expect(inv2.status).toBe("paid");

      const timeRes = await fetchPaymosServerTime({
        fetch: globalThis.fetch,
        clock: () => 1700000000 * 1000,
      });
      expect(timeRes.serverTime).toBe(1700000000);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
