import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const dir = mkdtempSync(join(tmpdir(), "x402-payments-"));
process.env.METRICS_DB_PATH = join(dir, "metrics.db");

const m = await import("./metrics");

afterAll(() => {
  try {
    m.db.close();
  } catch {}
  rmSync(dir, { recursive: true, force: true });
});

test("atomicToUsdc converts 6-decimal USDC atomic units", () => {
  expect(m.atomicToUsdc("10000")).toBe("0.010000");
  expect(m.atomicToUsdc("1")).toBe("0.000001");
  expect(m.atomicToUsdc("1000000")).toBe("1.000000");
  expect(m.atomicToUsdc("0")).toBe("0.000000");
  expect(m.atomicToUsdc(null)).toBeNull();
  expect(m.atomicToUsdc("12.3")).toBeNull();
});

test("toolFromPayUrl extracts the tool name from a /pay path", () => {
  expect(m.toolFromPayUrl("https://papacasper.com/mcp/pay/ssl_cert_check")).toBe("ssl_cert_check");
  expect(m.toolFromPayUrl("/pay/email_deliverability_check")).toBe("email_deliverability_check");
  expect(m.toolFromPayUrl("https://example.com/other")).toBeNull();
});

test("x402_payments table, indexes, and view exist", () => {
  const objects = m.db
    .query<{ name: string; type: string }, []>("SELECT name, type FROM sqlite_master WHERE name LIKE '%x402_payments%'")
    .all();
  const names = new Set(objects.map((r) => r.name));
  expect(names.has("x402_payments")).toBe(true);
  expect(names.has("idx_x402_payments_ts")).toBe(true);
  expect(names.has("idx_x402_payments_tool")).toBe(true);
  expect(names.has("idx_x402_payments_payer")).toBe(true);
  expect(names.has("idx_x402_payments_amount")).toBe(true);
  expect(names.has("idx_x402_payments_status")).toBe(true);
  expect(names.has("v_x402_payments")).toBe(true);
});

test("logX402Payment writes settled, failed, and challenge-only rows", () => {
  const a = m.logX402Payment({
    tool: "ssl_cert_check",
    endpoint: "/pay/ssl_cert_check",
    payer: "0x84997667e15cff4a5581209853519cf038e14395",
    amountAtomic: "10000",
    network: "eip155:8453",
    txHash: "0xabc123",
    status: "settled",
    method: "POST",
  });
  const b = m.logX402Payment({
    tool: "ssl_cert_check",
    endpoint: "/pay/ssl_cert_check",
    payer: "0x84997667e15cff4a5581209853519cf038e14395",
    amountAtomic: "10000",
    status: "failed",
    reason: "facilitator_gas_low",
    method: "POST",
  });
  const c = m.logX402Payment({
    tool: "ssl_cert_check",
    endpoint: "https://papacasper.com/mcp/pay/ssl_cert_check",
    amountAtomic: "10000",
    status: "challenge-only",
    reason: "payment required",
    method: "GET",
  });
  expect(a).toBeGreaterThan(0);
  expect(b).toBeGreaterThan(a);
  expect(c).toBeGreaterThan(b);
  const rows = m.db
    .query<any, []>("SELECT tool, payer, amount_usdc, chain, network, tx_hash, status, reason FROM x402_payments ORDER BY id")
    .all();
  expect(rows).toHaveLength(3);
  expect(rows[0].amount_usdc).toBe("0.010000");
  expect(rows[0].chain).toBe("Base");
  expect(rows[0].network).toBe("eip155:8453");
  expect(rows[0].status).toBe("settled");
  expect(rows[1].status).toBe("failed");
  expect(rows[1].reason).toBe("facilitator_gas_low");
  expect(rows[2].status).toBe("challenge-only");
  expect(rows[2].payer).toBeNull();
});

test("backfill copies pay rows from calls without altering them", () => {
  const before = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls").get()!.n;
  const callId = m.logCall({
    tool: "check_robots_sitemap",
    transport: "pay",
    success: true,
    durationMs: 10,
    payer: "0x84997667e15cff4a5581209853519cf038e14395",
    txHash: "0x93c89254d8a36f6182346402cba53c46699303a912078032e1d7ecf8dcb9a675",
    network: "eip155:8453",
  });
  const unpaid = m.logCall({
    tool: "ssl_cert_check",
    transport: "pay",
    success: false,
    durationMs: 2,
    error: "payment required",
  });
  m.logCall({ tool: "ssl_cert_check", transport: "rpc", success: true, durationMs: 5 });
  // First process import already ran backfill on an empty calls table (0 rows).
  // Clear the idempotency marker by deleting backfill rows (none expected), then run again.
  m.db.query("DELETE FROM x402_payments WHERE source = 'backfill'").run();
  const inserted = m.backfillX402PaymentsFromCalls();
  expect(inserted).toBe(2);
  expect(m.backfillX402PaymentsFromCalls()).toBe(0);
  const after = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls").get()!.n;
  expect(after).toBe(before + 3);
  const original = m.db
    .query<any, [number]>("SELECT id, tool, transport, success, payer, tx_hash FROM calls WHERE id = ?")
    .get(callId);
  expect(original.tx_hash).toBe("0x93c89254d8a36f6182346402cba53c46699303a912078032e1d7ecf8dcb9a675");
  const copied = m.db
    .query<any, [number]>("SELECT status, payer, tx_hash, calls_id, source, amount_usdc FROM x402_payments WHERE calls_id = ?")
    .get(callId);
  expect(copied.status).toBe("settled");
  expect(copied.payer).toBe("0x84997667e15cff4a5581209853519cf038e14395");
  expect(copied.source).toBe("backfill");
  expect(copied.amount_usdc).toBeNull();
  const challenge = m.db
    .query<any, [number]>("SELECT status, reason FROM x402_payments WHERE calls_id = ?")
    .get(unpaid);
  expect(challenge.status).toBe("challenge-only");
  expect(challenge.reason).toBe("payment required");
});

test("settlementMetricsMiddleware logs GET and POST 402s as challenge-only", async () => {
  const required = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      error: "Payment required",
      resource: { url: "https://papacasper.com/mcp/pay/ssl_cert_check" },
      accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: "0xusdc", payTo: "0xpayto" }],
    }),
    "utf8"
  ).toString("base64");

  const beforePayments = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM x402_payments").get()!.n;
  const beforeCalls = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls").get()!.n;

  function fakeCtx(method: string, hasPaymentHeader = false) {
    const reqHeaders = new Headers();
    if (hasPaymentHeader) reqHeaders.set("PAYMENT-SIGNATURE", "payload");
    const resHeaders = new Headers({ "PAYMENT-REQUIRED": required });
    return {
      req: { method, path: "/pay/ssl_cert_check", raw: { headers: reqHeaders }, headers: reqHeaders },
      res: { status: 402, headers: resHeaders },
      get: () => undefined,
    };
  }

  await m.settlementMetricsMiddleware(fakeCtx("GET"), async () => {});
  await m.settlementMetricsMiddleware(fakeCtx("POST"), async () => {});
  await m.settlementMetricsMiddleware(fakeCtx("POST", true), async () => {});

  const afterPayments = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM x402_payments").get()!.n;
  const afterCalls = m.db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls").get()!.n;
  expect(afterPayments).toBe(beforePayments + 2);
  expect(afterCalls).toBe(beforeCalls + 1); // POST 402 only, same as before

  const last = m.db
    .query<any, []>("SELECT tool, method, status, amount_usdc, reason, chain FROM x402_payments ORDER BY id DESC LIMIT 2")
    .all();
  expect(last[0].method).toBe("POST");
  expect(last[1].method).toBe("GET");
  for (const row of last) {
    expect(row.tool).toBe("ssl_cert_check");
    expect(row.status).toBe("challenge-only");
    expect(row.amount_usdc).toBe("0.010000");
    expect(row.chain).toBe("Base");
  }
});

test("attachX402PaymentHooks logs settle success and verify failure", async () => {
  const hooks: Record<string, (ctx: any) => Promise<any>> = {};
  const server = {
    onAfterSettle(hook: any) {
      hooks.afterSettle = hook;
      return server;
    },
    onSettleFailure(hook: any) {
      hooks.settleFailure = hook;
      return server;
    },
    onVerifyFailure(hook: any) {
      hooks.verifyFailure = hook;
      return server;
    },
    onVerifiedPaymentCanceled(hook: any) {
      hooks.canceled = hook;
      return server;
    },
  };
  m.attachX402PaymentHooks(server);
  await hooks.afterSettle({
    requirements: { amount: "10000", network: "eip155:8453" },
    paymentPayload: { resource: { url: "https://papacasper.com/mcp/pay/ssl_cert_check" } },
    result: {
      payer: "0x84997667e15cff4a5581209853519cf038e14395",
      transaction: "0xdeadbeef",
      network: "eip155:8453",
    },
  });
  const err: any = new Error("invalid signature");
  err.invalidReason = "invalid_exact_evm_payload_signature";
  await hooks.verifyFailure({
    requirements: { amount: "10000", network: "eip155:8453" },
    paymentPayload: { resource: { url: "https://papacasper.com/mcp/pay/ssl_cert_check" } },
    error: err,
  });
  const settled = m.db
    .query<any, []>("SELECT status, payer, tx_hash, amount_usdc, tool FROM x402_payments WHERE tx_hash = '0xdeadbeef'")
    .get();
  expect(settled.status).toBe("settled");
  expect(settled.payer).toBe("0x84997667e15cff4a5581209853519cf038e14395");
  expect(settled.amount_usdc).toBe("0.010000");
  expect(settled.tool).toBe("ssl_cert_check");
  const failed = m.db
    .query<any, []>("SELECT status, reason, tool FROM x402_payments ORDER BY id DESC LIMIT 1")
    .get();
  expect(failed.status).toBe("failed");
  expect(failed.reason).toBe("invalid_exact_evm_payload_signature");
  expect(failed.tool).toBe("ssl_cert_check");
});
