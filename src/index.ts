import { Hono } from "hono";
import { paymentMiddleware, x402ResourceServer } from "@x402/hono";
import { HTTPFacilitatorClient } from "@x402/core/http";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { declareDiscoveryExtension } from "@x402/extensions/bazaar";
import { tools } from "./tools";
import { toolMeta, assertToolMeta } from "./tools/annotations";
import { logCall, decodePaymentResponseHeader, getStats, paymentResponseHeaderFrom, settlementMetricsMiddleware, attachX402PaymentHooks } from "./metrics";
import { dashboardHtml } from "./dashboard";
import { installFetchGuard } from "./tools/ssrf-guard";
import { readStoredFile } from "./tools/files";
import { chargeKey, chargeRow, refundKey, creditsForPrice, periodResetsAt, CHECKOUT_LINKS, type KeyRow } from "./apikeys";
import { oauthRoutes, authenticate, wwwAuthenticate } from "./oauth";

// SSRF guard (src/tools/ssrf-guard.ts): refuse loopback, RFC1918, link-local,
// and IPv6 equivalents before any tool can fetch, including redirect hops.
installFetchGuard();
assertToolMeta(tools);

const PORT = Number(process.env.PORT ?? 3457);
const API_KEY = process.env.MCP_API_KEY ?? "";
const X402_PAY_TO = process.env.X402_PAY_TO ?? "";
const X402_PRICE = process.env.X402_PRICE ?? "$0.01";
const X402_NETWORK = process.env.X402_NETWORK ?? "eip155:8453";
const X402_FACILITATOR_URL = process.env.X402_FACILITATOR_URL ?? "https://facilitator.xpay.sh";
const X402_PUBLIC_BASE_URL = process.env.X402_PUBLIC_BASE_URL ?? "https://papacasper.com/mcp";

const app = new Hono();

app.get("/health", (c) => c.json({ ok: true, service: "mcp-toolbelt" }));

app.get("/", (c) => c.html("<!doctype html><html><head><title>MCP Toolbelt</title></head><body><h1>MCP Toolbelt</h1><p>This is an MCP server endpoint. It speaks MCP over Streamable HTTP, so connect an MCP client to https://papacasper.com/mcp. Opening this URL in a browser does not show a tool list.</p><p>Tools available: " + Object.keys(tools).length + ". Calls are pay-per-call via x402 (USDC on Base), or use a card-paid API key (Authorization: Bearer &lt;key&gt;) from https://papacasper.com/mcp-docs#api-key. tools/list is open for discovery.</p></body></html>"));

function requireApiKey(c: any): Response | null {
  if (!API_KEY) return null;
  const provided = c.req.header("x-api-key") ?? c.req.query("key") ?? "";
  if (provided !== API_KEY) return c.json({ error: "unauthorized" }, 401);
  return null;
}

app.get("/dashboard", (c) => c.html(dashboardHtml));

// Short-lived binary outputs (screenshots, PDFs, resized images). Unguessable names, 1-hour TTL.
app.get("/files/:name", (c) => {
  const file = readStoredFile(c.req.param("name"));
  if (!file) return c.json({ error: "not found or expired" }, 404);
  return new Response(file.body, {
    headers: {
      "content-type": file.contentType,
      "cache-control": "private, max-age=3600",
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src none; img-src self; style-src unsafe-inline; sandbox",
      "content-disposition": "inline",
    },
  });
});

function toolPricing() {
  return Object.fromEntries(
    Object.entries(tools).map(([name, def]) => [name, (def as any).price ?? X402_PRICE])
  );
}

app.get("/dashboard-data", (c) => {
  const unauthorized = requireApiKey(c);
  if (unauthorized) return unauthorized;
  return c.json({ ...getStats(), pricing: toolPricing() });
});

// Payment-gated REST entrypoint — one route per tool, priced via x402.
// Separate from the JSON-RPC endpoint below since the x402 middleware gates by HTTP path,
// and MCP's tools/list vs tools/call distinction lives inside a single JSON-RPC body.
// Example argument values for x402 Bazaar discovery metadata: each /pay/* route
// declares how to call it (a real, minimal example built from the tool's schema),
// so facilitators that run a discovery index can catalog the tool after settlement.
function exampleValue(prop: string, schema: any): unknown {
  if (Array.isArray(schema?.enum) && schema.enum.length) return schema.enum[0];
  const byName: Record<string, unknown> = {
    domain: "example.com", hostname: "example.com", host: "example.com",
    url: "https://example.com", email: "user@example.com",
    ip: "192.0.2.1", address: "192.0.2.1",
    package: "express", repo: "papacasper/mcp-toolbelt", repository: "papacasper/mcp-toolbelt",
    username: "example", query: "example.com", target: "example.com", server: "example.com",
  };
  if (prop in byName) return byName[prop];
  switch (schema?.type) {
    case "number": case "integer": return 1;
    case "boolean": return true;
    case "array": return [exampleValue(prop, schema?.items ?? {})];
    case "object": return {};
    default: return "example.com";
  }
}
// Object spread of a JSON value. null and undefined copy nothing; objects
// (including arrays) copy their own enumerable properties; other primitives
// go through ToObject, matching `{...value}`.
function spreadable(value: unknown): object {
  if (value == null) return {};
  if (typeof value === "object") return value;
  return Object(value);
}

function jsonError(value: unknown): unknown {
  if (value !== null && typeof value === "object" && "error" in value) return value.error;
  return undefined;
}

function exampleInput(def: any): Record<string, unknown> {
  const schema = def?.inputSchema ?? {};
  const props = schema.properties ?? {};
  const required: string[] = schema.required ?? [];
  const out: Record<string, unknown> = {};
  for (const key of required) out[key] = exampleValue(key, props[key] ?? {});
  if (Object.keys(out).length === 0) {
    const first = Object.keys(props)[0];
    if (first) out[first] = exampleValue(first, props[first]);
  }
  return out;
}

// ---- Card-paid API keys (Polar subscription) ------------------------------------------
// A customer key (mcptb_…) sent as `Authorization: Bearer <key>` or `x-api-key: <key>`
// bypasses x402 while it has monthly credits left. No key -> x402 exactly as before.
// Invalid / disabled / over-quota key -> the normal x402 402 response plus an `apiKey` note.
function customerKeyFrom(c: any): string | null {
  const auth = c.req.header("authorization") ?? "";
  const m = auth.match(/^Bearer\s+(mcptb_[A-Za-z0-9_-]+)\s*$/i);
  if (m) return m[1];
  const x = c.req.header("x-api-key") ?? "";
  return x.startsWith("mcptb_") ? x.trim() : null;
}

function keyFailureNote(reason: string, row?: any, needed?: number) {
  const upgrade = CHECKOUT_LINKS.p30;
  const messages: Record<string, string> = {
    invalid: "API key not recognised. Falling back to x402 pay-per-call.",
    disabled: "API key is disabled (subscription ended). Falling back to x402 pay-per-call. Resubscribe: https://papacasper.com/mcp-docs#api-key",
    over_quota: `Not enough monthly API credits left for this call (needs ${needed ?? "?"}, ${row ? Math.max(0, row.monthly_credits - row.used_credits) : "?"} of ${row?.monthly_credits ?? "?"} left); credits reset ${row ? new Date(periodResetsAt(row)).toISOString() : "next period"}. Falling back to x402 pay-per-call. Upgrade for more credits (up to $30/mo, 10,000 credits): ${upgrade}`,
  };
  return { error: reason, message: messages[reason] ?? reason, plans: CHECKOUT_LINKS, docs: "https://papacasper.com/mcp-docs#api-key" };
}

async function runWithKey(c: any, key: string | KeyRow, name: string, args: any) {
  const credits = creditsForPrice((tools as any)[name]?.price ?? X402_PRICE);
  const charge = typeof key === "string" ? chargeKey(key, credits) : chargeRow(key, credits);
  if (!charge.ok) return { ok: false as const, note: keyFailureNote(charge.reason, charge.row, credits) };
  const started = Date.now();
  c.header("X-API-Credits-Remaining", String(charge.remaining));
  c.header("X-API-Credits-Charged", String(credits));
  try {
    const output = await (tools as any)[name].run(args);
    logCall({ tool: name, transport: "key" as any, success: true, durationMs: Date.now() - started });
    return { ok: true as const, output };
  } catch (err: any) {
    refundKey(charge.row.id, credits);
    c.header("X-API-Credits-Remaining", String(charge.remaining + credits));
    c.header("X-API-Credits-Charged", "0");
    logCall({ tool: name, transport: "key" as any, success: false, durationMs: Date.now() - started, error: err?.message ?? String(err) });
    return { ok: true as const, error: err?.message ?? String(err) };
  }
}

if (X402_PAY_TO) {
  const perToolRoutes = Object.fromEntries(
    Object.entries(tools).map(([name, def]) => {
      // DeclareDiscoveryExtensionInput omits `method` (enrichDeclaration fills it
      // later), but createBodyDiscoveryExtension copies a provided method into
      // info.input.method. A variable keeps POST in the served bazaar document;
      // a fresh object literal is rejected as an excess property.
      const discovery = {
        method: "POST" as const,
        bodyType: "json" as const,
        input: exampleInput(def),
        inputSchema: (def as { inputSchema?: Record<string, unknown> }).inputSchema,
      };
      return [
        `/pay/${name}`,
        {
          accepts: {
            scheme: "exact",
            payTo: X402_PAY_TO,
            price: (def as any).price ?? X402_PRICE,
            network: X402_NETWORK as any,
          },
          resource: `${X402_PUBLIC_BASE_URL}/pay/${name}`,
          description: (def as any).description ?? "",
          mimeType: "application/json",
          extensions: declareDiscoveryExtension(discovery),
        },
      ];
    })
  );

  // Outermost /pay/* middleware: runs after the x402 middleware below has settled the payment,
  // then fills the settlement details (payer, tx hash, network) into the metrics row that the
  // route handler wrote. Reading the header inside the handler is too early, since settlement
  // only happens after the handler returns.
  app.use("/pay/*", settlementMetricsMiddleware);

  // Customer API key on the REST routes: serve directly (no x402) when the key has credits.
  app.use("/pay/*", async (c, next) => {
    const key = customerKeyFrom(c);
    if (!key || c.req.method !== "POST") return next();
    const name = c.req.path.replace(/^.*\/pay\//, "");
    if (!name || !(name in tools)) return next();
    let args: any = {};
    try { args = await c.req.raw.clone().json(); } catch {}
    const r = await runWithKey(c, key, name, args);
    if (!r.ok) {
      c.header("X-API-Key-Status", r.note.error);
      await next();
      if (c.res.status === 402) {
        try {
          const body = await c.res.clone().json();
          const headers = new Headers(c.res.headers);
          c.res = new Response(JSON.stringify({ ...spreadable(body), apiKey: r.note }), { status: 402, headers });
        } catch {}
      }
      return;
    }
    if ("error" in r && r.error) return c.json({ error: r.error }, 502);
    return c.json(r.output);
  });

  const x402Server = new x402ResourceServer(new HTTPFacilitatorClient({ url: X402_FACILITATOR_URL }));
  x402Server.register(X402_NETWORK as any, new ExactEvmScheme());
  attachX402PaymentHooks(x402Server);

  app.use(
    "/pay/*",
    paymentMiddleware(
      {
        ...perToolRoutes,
        "/pay/*": {
          accepts: {
            scheme: "exact",
            payTo: X402_PAY_TO,
            price: X402_PRICE,
            network: X402_NETWORK as any,
          },
        },
      },
      x402Server
    )
  );

  app.post("/pay/:tool", async (c) => {
    const name = c.req.param("tool");
    if (!name || !(name in tools)) {
      return c.json({ error: `Unknown tool: ${name}` }, 404);
    }
    let args: any = {};
    try {
      args = await c.req.json();
    } catch {
      // no body is fine for tools with no required args
    }
    const started = Date.now();
    try {
      const output = await (tools as any)[name].run(args);
      // Payer / tx hash / network are filled in after settlement by the outer /pay/* middleware.
      const rowId = logCall({ tool: name, transport: "pay", success: true, durationMs: Date.now() - started });
      (c as any).set("metricsRowId", rowId);
      return c.json(output);
    } catch (err: any) {
      logCall({
        tool: name,
        transport: "pay",
        success: false,
        durationMs: Date.now() - started,
        error: err?.message ?? String(err),
      });
      return c.json({ error: err?.message ?? String(err) }, 502);
    }
  });
}

function toolList() {
  return Object.entries(tools).map(([name, def]) => {
    const meta = toolMeta[name];
    return {
      name,
      title: meta.title,
      description: def.description,
      inputSchema: def.inputSchema,
      annotations: meta.annotations,
    };
  });
}

function rpcError(id: unknown, code: number, message: string) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function rpcResult(id: unknown, result: unknown) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

app.post("/", async (c) => {
  let body: any;
  try {
    body = await c.req.json();
  } catch {
    return c.json(rpcError(null, -32700, "Parse error"), 400);
  }

  const { id, method, params } = body ?? {};

  // API-key gate only on tools/call — initialize/tools/list stay open so directories
  // and agents can discover tools without a key before deciding to pay per call.
  if (method === "tools/call") {
    const provided = c.req.header("x-api-key") ?? "";
    let apiKeyNote: any = null;
    const customerKey = API_KEY && provided === API_KEY ? null : customerKeyFrom(c);
    if (customerKey) {
      const name = params?.name as string | undefined;
      if (!name || !(name in tools)) {
        return c.json(rpcError(id, -32602, `Unknown tool: ${name}`), 400);
      }
      const r = await runWithKey(c, customerKey, name, params?.arguments ?? {});
      if (r.ok) {
        if ("error" in r && r.error) {
          return c.json(rpcResult(id, { content: [{ type: "text", text: `Error: ${r.error}` }], isError: true }));
        }
        return c.json(rpcResult(id, { content: [{ type: "text", text: JSON.stringify((r as any).output, null, 2) }], isError: false }));
      }
      apiKeyNote = r.note; // fall through to x402 below
      c.header("X-API-Key-Status", r.note.error);
    }
    if (!(API_KEY && provided === API_KEY)) {
      // No valid free-access key — fall through to x402 pay-per-call instead of a flat 401,
      // so standard MCP clients (Smithery, Glama, Claude Desktop) can actually pay for tools/call.
      const name = params?.name as string | undefined;
      if (!name || !(name in tools)) {
        return c.json(rpcError(id, -32602, `Unknown tool: ${name}`), 400);
      }
      if (!X402_PAY_TO) {
        return c.json({ error: "unauthorized" }, 401);
      }
      const payHeaders = new Headers(c.req.raw.headers);
      payHeaders.set("content-type", "application/json");
      if (customerKey) { payHeaders.delete("authorization"); payHeaders.delete("x-api-key"); } // already tried above
      const payResponse = await app.request(`/pay/${name}`, {
        method: "POST",
        headers: payHeaders,
        body: JSON.stringify(params?.arguments ?? {}),
      });
      // Settlement header from the inner /pay route (x402 v2 name PAYMENT-RESPONSE; v1 X-PAYMENT-RESPONSE).
      // The metrics row for this call is written and settled inside that inner request.
      const paymentResponseHeader = paymentResponseHeaderFrom(payResponse.headers);
      if (paymentResponseHeader) {
        c.header("PAYMENT-RESPONSE", paymentResponseHeader);
        c.header("X-PAYMENT-RESPONSE", paymentResponseHeader);
      }
      if (payResponse.status === 402) {
        const paymentRequiredHeader = payResponse.headers.get("payment-required");
        if (paymentRequiredHeader) c.header("payment-required", paymentRequiredHeader);
        const challenge = await payResponse.json().catch(() => ({}));
        return c.json(apiKeyNote ? { ...spreadable(challenge), apiKey: apiKeyNote } : challenge, 402);
      }
      const output = await payResponse.json();
      if (!payResponse.ok) {
        return c.json(rpcResult(id, { content: [{ type: "text", text: `Error: ${jsonError(output) ?? "payment failed"}` }], isError: true }));
      }
      return c.json(rpcResult(id, { content: [{ type: "text", text: JSON.stringify(output, null, 2) }], isError: false }));
    }
  }

  try {
    switch (method) {
      case "initialize":
        return c.json(
          rpcResult(id, {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: {
              name: "mcp-toolbelt",
              title: "PapaCasper MCP Toolbelt",
              version: "1.4.0",
              description: "39 website, SEO, DNS, SSL, mail, and validation tools for agents. Card API key from $5/mo (Polar) or x402 per call.",
              websiteUrl: "https://papacasper.com/mcp-docs",
              icons: [{ src: "https://papacasper.com/avatar.jpg", mimeType: "image/jpeg", sizes: ["176x176"] }],
            },
            instructions: `${Object.keys(tools).length} DNS, SEO, SSL, security, WHOIS, mail, screenshot/PDF, validation, conversion, and archive tools.`+" tools/list is free. tools/call is paid with a card-paid API key sent as `Authorization: Bearer mcptb_...` or `x-api-key` (Polar monthly plans: $5/mo 1,000 credits https://buy.polar.sh/polar_cl_nunCVJluXu1grv4h2pt5NB1Derzkdiw6s3qYU3iS1Ae ; $10/mo 2,200 https://buy.polar.sh/polar_cl_oyA1KU8zYS8atnmoKtZTbhUZbuAt4zcauOmUc07NXBZ ; $15/mo 3,500 https://buy.polar.sh/polar_cl_uJQLZgUQxMloe4NbK5UqgGAdGkF7pEN4JRxKZ0WYAOl ; $20/mo 5,000 https://buy.polar.sh/polar_cl_R3x91fcShKWDRdbqMii4ojJjap8ANfRZG3xIw38poeh ; $25/mo 7,000 https://buy.polar.sh/polar_cl_G388deH07nYgqR78jdNgh9wEVm74xNf5VgaQI05abPc ; $30/mo 10,000 credits https://buy.polar.sh/polar_cl_K7EQzxExXXKxuiG8vKs3sHMeEXBVMtIaKqRUj2l622q) or per call via x402 (USDC on Base, no account). Docs: https://papacasper.com/mcp-docs#api-key",
          })
        );

      case "notifications/initialized":
        return c.body(null, 204);

      case "tools/list":
        return c.json(rpcResult(id, { tools: toolList() }));

      case "tools/call": {
        const name = params?.name as string | undefined;
        const args = params?.arguments ?? {};
        if (!name || !(name in tools)) {
          return c.json(rpcError(id, -32602, `Unknown tool: ${name}`), 400);
        }
        const started = Date.now();
        try {
          const output = await (tools as any)[name].run(args);
          logCall({ tool: name, transport: "rpc", success: true, durationMs: Date.now() - started });
          return c.json(
            rpcResult(id, {
              content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
              isError: false,
            })
          );
        } catch (err: any) {
          logCall({
            tool: name,
            transport: "rpc",
            success: false,
            durationMs: Date.now() - started,
            error: err?.message ?? String(err),
          });
          return c.json(
            rpcResult(id, {
              content: [{ type: "text", text: `Error: ${err?.message ?? String(err)}` }],
              isError: true,
            })
          );
        }
      }

      default:
        return c.json(rpcError(id, -32601, `Method not found: ${method}`), 404);
    }
  } catch (err: any) {
    return c.json(rpcError(id, -32603, `Internal error: ${err?.message ?? String(err)}`), 500);
  }
});

// ---- OAuth sign-in for header-less clients (claude.ai, Claude mobile) -----------------
// Public URL https://papacasper.com/mcp/connect (nginx strips /mcp). Every request needs a
// Bearer token: an OAuth access token from src/oauth.ts, or a raw mcptb_ key. Without one
// the server answers 401 + WWW-Authenticate, which starts the client's OAuth flow.
// tools/call is billed to the signed-in key; there is no x402 fallback here because these
// clients can't pay per call.
app.route("/", oauthRoutes);

const CONNECT_PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

function connectKeyProblem(reason: string, row?: KeyRow, needed?: number): string {
  if (reason === "disabled") return "Your MCP Toolbelt subscription has ended, so this connection can't run tools. Resubscribe at https://papacasper.com/mcp-docs#api-key, then reconnect.";
  if (reason === "over_quota") {
    const left = row ? Math.max(0, row.monthly_credits - row.used_credits) : "?";
    const reset = row ? new Date(periodResetsAt(row)).toISOString().slice(0, 10) : "next period";
    return `Not enough monthly credits for this call (needs ${needed ?? "?"}, ${left} of ${row?.monthly_credits ?? "?"} left; resets ${reset}). Upgrade for more credits: ${CHECKOUT_LINKS.p30}`;
  }
  return "API key not recognised. Reconnect MCP Toolbelt to sign in again.";
}

app.on(["GET", "DELETE"], "/connect", (c) => {
  c.header("Allow", "POST");
  return c.json({ error: "method not allowed; send JSON-RPC with POST" }, 405);
});

app.post("/connect", async (c) => {
  const auth = authenticate(c);
  if (!auth.row) {
    c.header("WWW-Authenticate", wwwAuthenticate(auth.presented));
    return c.json({ error: auth.presented ? "invalid_token" : "unauthorized", message: "Sign in to MCP Toolbelt to use this endpoint." }, 401);
  }
  const row = auth.row;
  let body: any;
  try { body = await c.req.json(); } catch { return c.json(rpcError(null, -32700, "Parse error"), 400); }
  const { id, method, params } = body ?? {};

  if (typeof method === "string" && method.startsWith("notifications/")) return c.body(null, 202);

  switch (method) {
    case "initialize": {
      const asked = params?.protocolVersion;
      const protocolVersion = CONNECT_PROTOCOLS.includes(asked) ? asked : CONNECT_PROTOCOLS[0];
      return c.json(rpcResult(id, {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: {
          name: "mcp-toolbelt",
          title: "PapaCasper MCP Toolbelt",
          version: "1.5.0",
          description: "39 website, SEO, DNS, SSL, mail, and validation tools for agents, billed to your MCP Toolbelt subscription.",
          websiteUrl: "https://papacasper.com/mcp-docs",
          icons: [{ src: "https://papacasper.com/avatar.jpg", mimeType: "image/jpeg", sizes: ["176x176"] }],
        },
        instructions: `${Object.keys(tools).length} DNS, SEO, SSL, security, WHOIS, mail, screenshot/PDF, validation, conversion, and archive tools. Calls are billed to the signed-in MCP Toolbelt subscription (credits per call vary by tool).`,
      }));
    }
    case "ping":
      return c.json(rpcResult(id, {}));
    case "tools/list":
      return c.json(rpcResult(id, { tools: toolList() }));
    case "tools/call": {
      const name = params?.name as string | undefined;
      if (!name || !(name in tools)) return c.json(rpcError(id, -32602, `Unknown tool: ${name}`));
      const r = await runWithKey(c, row, name, params?.arguments ?? {});
      if (!r.ok) {
        const credits = creditsForPrice((tools as any)[name]?.price ?? X402_PRICE);
        c.header("X-API-Key-Status", r.note.error);
        return c.json(rpcResult(id, { content: [{ type: "text", text: connectKeyProblem(r.note.error, row, credits) }], isError: true }));
      }
      if ("error" in r && r.error) return c.json(rpcResult(id, { content: [{ type: "text", text: `Error: ${r.error}` }], isError: true }));
      return c.json(rpcResult(id, { content: [{ type: "text", text: JSON.stringify((r as any).output, null, 2) }], isError: false }));
    }
    default:
      return c.json(rpcError(id, -32601, `Method not found: ${method}`));
  }
});

console.log(`mcp-toolbelt listening on 127.0.0.1:${PORT}`);

export default {
  port: PORT,
  hostname: "127.0.0.1",
  fetch: app.fetch,
};
