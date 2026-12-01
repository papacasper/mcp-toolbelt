import { Database } from "bun:sqlite";
import { dirname, resolve } from "path";
import { mkdirSync } from "fs";

const DB_PATH = process.env.METRICS_DB_PATH || resolve(process.cwd(), "metrics.db");
mkdirSync(dirname(DB_PATH), { recursive: true });

export const db = new Database(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    tool TEXT NOT NULL,
    transport TEXT NOT NULL,
    success INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    error TEXT,
    payer TEXT,
    tx_hash TEXT,
    network TEXT
  );
`);
db.exec("CREATE INDEX IF NOT EXISTS idx_calls_ts ON calls (ts)");

// Additive payment-attempt log. Never alters the existing calls table or its rows.
db.exec(`
  CREATE TABLE IF NOT EXISTS x402_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    tool TEXT NOT NULL,
    endpoint TEXT,
    payer TEXT,
    amount_atomic TEXT,
    amount_usdc TEXT,
    network TEXT NOT NULL DEFAULT 'eip155:8453',
    chain TEXT NOT NULL DEFAULT 'Base',
    tx_hash TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    method TEXT,
    calls_id INTEGER,
    source TEXT NOT NULL DEFAULT 'live'
  );
`);
db.exec("CREATE INDEX IF NOT EXISTS idx_x402_payments_ts ON x402_payments (ts)");
db.exec("CREATE INDEX IF NOT EXISTS idx_x402_payments_tool ON x402_payments (tool)");
db.exec("CREATE INDEX IF NOT EXISTS idx_x402_payments_payer ON x402_payments (payer)");
db.exec("CREATE INDEX IF NOT EXISTS idx_x402_payments_amount ON x402_payments (amount_usdc)");
db.exec("CREATE INDEX IF NOT EXISTS idx_x402_payments_status ON x402_payments (status)");
db.exec(`
  CREATE VIEW IF NOT EXISTS v_x402_payments AS
  SELECT
    id,
    ts,
    datetime(ts / 1000, 'unixepoch') AS ts_utc,
    tool,
    endpoint,
    method,
    payer,
    amount_usdc,
    amount_atomic,
    chain,
    network,
    tx_hash,
    status,
    reason,
    calls_id,
    source
  FROM x402_payments
`);

export const START_TIME = Date.now();

const USDC_DECIMALS = 6;
const PAYMENT_SUBMITTED_HEADERS = [
  "payment-signature",
  "payment",
  "x-payment",
];

export type X402PaymentStatus = "settled" | "failed" | "challenge-only";

export interface LogCallInput {
  tool: string;
  transport: "pay" | "rpc";
  success: boolean;
  durationMs: number;
  error?: string;
  payer?: string;
  txHash?: string;
  network?: string;
}

export interface LogX402PaymentInput {
  ts?: number;
  tool: string;
  endpoint?: string | null;
  payer?: string | null;
  amountAtomic?: string | null;
  amountUsdc?: string | null;
  network?: string | null;
  txHash?: string | null;
  status: X402PaymentStatus;
  reason?: string | null;
  method?: string | null;
  callsId?: number | null;
  source?: "live" | "backfill";
}

export function chainName(network: string | null | undefined): string {
  return network === "eip155:8453" || !network ? "Base" : network;
}

/** Convert USDC atomic units (6 decimals) to a fixed 6-decimal string, e.g. "0.010000". */
export function atomicToUsdc(atomic: string | null | undefined): string | null {
  if (atomic == null || atomic === "") return null;
  if (!/^\d+$/.test(atomic)) return null;
  const padded = atomic.padStart(USDC_DECIMALS + 1, "0");
  const whole = padded.slice(0, -USDC_DECIMALS).replace(/^0+(?=\d)/, "") || "0";
  const frac = padded.slice(-USDC_DECIMALS);
  return `${whole}.${frac}`;
}

export function toolFromPayUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const path = new URL(url, "https://papacasper.com").pathname;
    const m = path.match(/\/pay\/([A-Za-z0-9_]+)\/?$/);
    return m ? m[1] : null;
  } catch {
    const m = String(url).match(/\/pay\/([A-Za-z0-9_]+)\/?$/);
    return m ? m[1] : null;
  }
}

export function paymentHeaderSubmitted(headers: { get(name: string): string | null }): boolean {
  return PAYMENT_SUBMITTED_HEADERS.some((name) => {
    try {
      return Boolean(headers.get(name) || headers.get(name.toUpperCase()));
    } catch {
      return false;
    }
  });
}

export function decodePaymentRequiredHeader(header: string | null | undefined): any | null {
  if (!header) return null;
  const raw = header.trim();
  const tryJson = (s: string) => {
    try {
      return JSON.parse(s);
    } catch {
      return null;
    }
  };
  const direct = tryJson(raw);
  if (direct) return direct;
  if (raw.startsWith('"') && raw.endsWith('"')) {
    const inner = tryJson(raw);
    if (typeof inner === "string") {
      const parsed = tryJson(inner);
      if (parsed) return parsed;
    }
  }
  for (const decode of [
    (s: string) => Buffer.from(s, "base64").toString("utf8"),
    (s: string) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"),
  ]) {
    try {
      const pad = raw + "=".repeat((4 - (raw.length % 4)) % 4);
      const parsed = tryJson(decode(pad));
      if (parsed) return parsed;
    } catch {
      // continue
    }
  }
  return null;
}

export function amountFromPaymentRequired(body: any): { atomic: string | null; usdc: string | null; network: string | null } {
  const accepts = body?.accepts;
  const first = Array.isArray(accepts) ? accepts[0] : null;
  const atomic = first?.amount != null ? String(first.amount) : first?.maxAmountRequired != null ? String(first.maxAmountRequired) : null;
  return {
    atomic,
    usdc: atomicToUsdc(atomic),
    network: first?.network ? String(first.network) : body?.network ? String(body.network) : null,
  };
}

export function logCall(input: LogCallInput): number {
  const result = db.query(
    `INSERT INTO calls (ts, tool, transport, success, duration_ms, error, payer, tx_hash, network)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    Date.now(),
    input.tool,
    input.transport,
    input.success ? 1 : 0,
    input.durationMs,
    input.error ?? null,
    input.payer ?? null,
    input.txHash ?? null,
    input.network ?? null
  );
  return Number(result.lastInsertRowid);
}

export function logX402Payment(input: LogX402PaymentInput): number {
  const network = input.network || "eip155:8453";
  const amountUsdc = input.amountUsdc ?? atomicToUsdc(input.amountAtomic ?? null);
  const result = db.query(
    `INSERT INTO x402_payments
      (ts, tool, endpoint, payer, amount_atomic, amount_usdc, network, chain, tx_hash, status, reason, method, calls_id, source)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    input.ts ?? Date.now(),
    input.tool,
    input.endpoint ?? null,
    input.payer ?? null,
    input.amountAtomic ?? null,
    amountUsdc,
    network,
    chainName(network),
    input.txHash ?? null,
    input.status,
    input.reason ?? null,
    input.method ?? null,
    input.callsId ?? null,
    input.source ?? "live"
  );
  return Number(result.lastInsertRowid);
}

function safeMessage(err: any): string {
  if (!err) return "unknown error";
  const parts = [err.invalidReason, err.invalidMessage, err.errorReason, err.errorMessage, err.message, err.reason]
    .map((x: any) => (x == null ? "" : String(x).trim()))
    .filter(Boolean);
  return parts[0] || String(err);
}

function fieldsFromHookContext(ctx: any): Omit<LogX402PaymentInput, "status" | "reason"> {
  const requirements = ctx?.requirements ?? {};
  const payload = ctx?.paymentPayload ?? {};
  const result = ctx?.result ?? {};
  const atomic = result.amount != null ? String(result.amount) : requirements.amount != null ? String(requirements.amount) : null;
  const url = payload.resource?.url ?? null;
  const tool = toolFromPayUrl(url) || "unknown";
  return {
    tool,
    endpoint: url || (tool !== "unknown" ? `/pay/${tool}` : null),
    payer: result.payer ?? ctx?.error?.payer ?? null,
    amountAtomic: atomic,
    network: result.network ?? requirements.network ?? "eip155:8453",
    txHash: result.transaction ?? null,
    source: "live",
  };
}

/**
 * Attach verify/settle lifecycle hooks to an x402ResourceServer.
 * Hooks never abort or recover; they only write to x402_payments.
 */
export function attachX402PaymentHooks(server: {
  onAfterSettle(hook: (ctx: any) => Promise<void>): unknown;
  onSettleFailure(hook: (ctx: any) => Promise<void>): unknown;
  onVerifyFailure(hook: (ctx: any) => Promise<void>): unknown;
  onVerifiedPaymentCanceled(hook: (ctx: any) => Promise<void>): unknown;
}): void {
  server.onAfterSettle(async (ctx) => {
    try {
      logX402Payment({ ...fieldsFromHookContext(ctx), status: "settled", reason: null });
    } catch (err: any) {
      console.error("x402 payment log (settle) failed:", err?.message ?? err);
    }
  });
  server.onSettleFailure(async (ctx) => {
    try {
      logX402Payment({
        ...fieldsFromHookContext(ctx),
        status: "failed",
        reason: safeMessage(ctx?.error) || "settlement failed",
      });
    } catch (err: any) {
      console.error("x402 payment log (settle failure) failed:", err?.message ?? err);
    }
  });
  server.onVerifyFailure(async (ctx) => {
    try {
      logX402Payment({
        ...fieldsFromHookContext(ctx),
        status: "failed",
        reason: safeMessage(ctx?.error) || "verification failed",
      });
    } catch (err: any) {
      console.error("x402 payment log (verify failure) failed:", err?.message ?? err);
    }
  });
  server.onVerifiedPaymentCanceled(async (ctx) => {
    try {
      const why = ctx?.reason ? `canceled: ${ctx.reason}` : "verified payment canceled";
      const extra = ctx?.error ? `: ${safeMessage(ctx.error)}` : "";
      logX402Payment({ ...fieldsFromHookContext(ctx), status: "failed", reason: why + extra });
    } catch (err: any) {
      console.error("x402 payment log (canceled) failed:", err?.message ?? err);
    }
  });
}

/** Copy historical pay rows from calls into x402_payments. Existing calls rows are not changed. Idempotent. */
export function backfillX402PaymentsFromCalls(): number {
  const already = db.query("SELECT 1 AS n FROM x402_payments WHERE source = 'backfill' LIMIT 1").get();
  if (already) return 0;
  const result = db.query(
    `INSERT INTO x402_payments
      (ts, tool, endpoint, payer, amount_atomic, amount_usdc, network, chain, tx_hash, status, reason, method, calls_id, source)
     SELECT
       ts,
       tool,
       '/pay/' || tool,
       payer,
       NULL,
       NULL,
       COALESCE(network, 'eip155:8453'),
       CASE WHEN COALESCE(network, 'eip155:8453') = 'eip155:8453' THEN 'Base' ELSE COALESCE(network, 'unknown') END,
       tx_hash,
       CASE
         WHEN success = 1 THEN 'settled'
         WHEN error = 'payment required' THEN 'challenge-only'
         ELSE 'failed'
       END,
       CASE
         WHEN success = 1 THEN NULL
         WHEN error = 'payment required' THEN 'payment required'
         ELSE error
       END,
       NULL,
       id,
       'backfill'
     FROM calls
     WHERE transport = 'pay'`
  ).run();
  return Number(result.changes ?? 0);
}

// Run once per process start. Safe if already backfilled.
backfillX402PaymentsFromCalls();

// x402 settlement happens in the payment middleware AFTER the route handler has returned,
// so paid calls are logged first and their settlement details are filled in afterwards.
export function updateCallPayment(id: number, p: { payer?: string; txHash?: string; network?: string; settled: boolean; error?: string }) {
  if (p.settled) {
    db.query("UPDATE calls SET payer = ?, tx_hash = ?, network = ? WHERE id = ?")
      .run(p.payer ?? null, p.txHash ?? null, p.network ?? null, id);
  } else {
    db.query("UPDATE calls SET success = 0, error = ? WHERE id = ?").run(p.error ?? "settlement failed", id);
  }
}

/** Reads the settlement header from a response: x402 v2 uses PAYMENT-RESPONSE, v1 used X-PAYMENT-RESPONSE. */
export function paymentResponseHeaderFrom(headers: Headers): string | null {
  return headers.get("PAYMENT-RESPONSE") ?? headers.get("X-PAYMENT-RESPONSE");
}

function paymentRequiredHeaderFrom(headers: Headers): string | null {
  return headers.get("PAYMENT-REQUIRED") ?? headers.get("payment-required") ?? headers.get("X-PAYMENT-REQUIRED");
}

// Best-effort decode of the x402 PAYMENT-RESPONSE / X-PAYMENT-RESPONSE header (base64 JSON
// settlement payload: { success, transaction, network, payer }).
export function decodePaymentResponseHeader(header: string | null | undefined) {
  if (!header) return null;
  try {
    const json = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
    return {
      txHash: json.transaction as string | undefined,
      network: json.network as string | undefined,
      payer: json.payer as string | undefined,
    };
  } catch {
    return null;
  }
}

export function getStats() {
  const totalCalls = db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls").get()?.n ?? 0;
  const totalErrors =
    db.query<{ n: number }, []>("SELECT COUNT(*) as n FROM calls WHERE success = 0").get()?.n ?? 0;

  const callsByTool = db
    .query<{ tool: string; n: number; errors: number; avg_ms: number }, []>(
      `SELECT tool, COUNT(*) as n, SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) as errors, AVG(duration_ms) as avg_ms
       FROM calls GROUP BY tool ORDER BY n DESC`
    )
    .all();

  const callsByTransport = db
    .query<{ transport: string; n: number }, []>(
      "SELECT transport, COUNT(*) as n FROM calls GROUP BY transport"
    )
    .all();

  const last24h =
    db
      .query<{ n: number }, [number]>("SELECT COUNT(*) as n FROM calls WHERE ts > ?")
      .get(Date.now() - 24 * 60 * 60 * 1000)?.n ?? 0;

  const payments = db
    .query<{ n: number; last_ts: number | null }, []>(
      "SELECT COUNT(*) as n, MAX(ts) as last_ts FROM calls WHERE transport = 'pay' AND success = 1"
    )
    .get();

  const recentCalls = db
    .query<
      {
        ts: number;
        tool: string;
        transport: string;
        success: number;
        duration_ms: number;
        error: string | null;
        payer: string | null;
        tx_hash: string | null;
        network: string | null;
      },
      []
    >("SELECT ts, tool, transport, success, duration_ms, error, payer, tx_hash, network FROM calls ORDER BY ts DESC LIMIT 50")
    .all();

  const recentPayments = db
    .query<
      { ts: number; tool: string; payer: string | null; tx_hash: string | null; network: string | null },
      []
    >(
      `SELECT ts, tool, payer, tx_hash, network FROM calls
       WHERE transport = 'pay' AND success = 1 ORDER BY ts DESC LIMIT 50`
    )
    .all();

  return {
    uptimeMs: Date.now() - START_TIME,
    startedAt: START_TIME,
    totalCalls,
    totalErrors,
    last24h,
    callsByTool,
    callsByTransport,
    payments: { count: payments?.n ?? 0, lastTs: payments?.last_ts ?? null },
    recentCalls,
    recentPayments,
  };
}

function toolFromPayPath(path: string): string | null {
  const name = String(path || "").replace(/^.*\/pay\//, "").replace(/\/$/, "");
  return /^[A-Za-z0-9_]+$/.test(name) ? name : null;
}

function logChallengeOnly(c: any, started: number) {
  const name = toolFromPayPath(c.req.path || "");
  if (!name) return;
  const required = decodePaymentRequiredHeader(paymentRequiredHeaderFrom(c.res.headers));
  const amount = amountFromPaymentRequired(required);
  const endpoint = required?.resource?.url || `/pay/${name}`;
  logX402Payment({
    tool: name,
    endpoint,
    payer: null,
    amountAtomic: amount.atomic,
    amountUsdc: amount.usdc,
    network: amount.network || "eip155:8453",
    status: "challenge-only",
    reason: required?.error || "payment required",
    method: c.req.method,
    source: "live",
  });
  // Existing calls table: keep previous behavior (POST 402s only, no GET probes).
  if (c.req.method === "POST") {
    logCall({
      tool: name,
      transport: "pay",
      success: false,
      durationMs: Date.now() - started,
      error: "payment required",
    });
  }
}

/**
 * Hono middleware for /pay/*, registered OUTSIDE (before) the x402 payment middleware.
 * After the whole chain finishes (handler ran, payment settled or failed), it fills the
 * settlement details into the metrics row the route handler stored as "metricsRowId".
 *
 * Bare 402 challenges (no payment payload submitted) are written to x402_payments as
 * challenge-only. Submitted payments are logged by attachX402PaymentHooks instead.
 */
export async function settlementMetricsMiddleware(c: any, next: () => Promise<void>) {
  const started = Date.now();
  await next();
  const rowId = c.get("metricsRowId") as number | undefined;
  if (!rowId) {
    if (c.res.status === 402 && !paymentHeaderSubmitted(c.req.raw?.headers ?? c.req.headers ?? { get: () => null })) {
      const name = toolFromPayPath(c.req.path || "");
      if (name) {
        try {
          logChallengeOnly(c, started);
        } catch (err: any) {
          console.error("metrics payment-required log failed:", err?.message ?? err);
        }
      }
    }
    return;
  }
  try {
    const payment = decodePaymentResponseHeader(paymentResponseHeaderFrom(c.res.headers));
    if (c.res.status < 400 && payment) {
      updateCallPayment(rowId, { settled: true, payer: payment.payer, txHash: payment.txHash, network: payment.network });
    } else if (c.res.status >= 400) {
      updateCallPayment(rowId, { settled: false, error: `x402 settlement failed (HTTP ${c.res.status})` });
    }
  } catch (err: any) {
    console.error("metrics settlement update failed:", err?.message ?? err);
  }
}
