// OAuth 2.1 sign-in for MCP clients that cannot send custom headers (claude.ai, the Claude
// mobile apps, other hosted connectors). The user pastes their card-paid API key (mcptb_…)
// once on our page; the client then gets short-lived tokens that map to that key's row.
//
// Specs: MCP authorization (2025-06-18 / 2025-11-25), RFC 9728 (protected resource
// metadata), RFC 8414 (authorization server metadata), RFC 7591 (dynamic client
// registration), RFC 7636 (PKCE, S256 only), RFC 8707 (resource indicators), RFC 7009
// (revocation), and client ID metadata documents (URL client_ids).
//
// Nothing here changes the open /mcp endpoint. Only hashes of codes, tokens and client
// secrets are stored (tables live in apikeys.db next to api_keys).
import { Hono } from "hono";
import { createHash, randomBytes, timingSafeEqual } from "crypto";
import { db, lookupKey, lookupKeyById, CHECKOUT_LINKS, type KeyRow } from "./apikeys";

export const PUBLIC_ORIGIN = (process.env.OAUTH_PUBLIC_ORIGIN ?? "https://papacasper.com").replace(/\/$/, "");
export const ISSUER = `${PUBLIC_ORIGIN}/mcp`;
export const RESOURCE = `${PUBLIC_ORIGIN}/mcp/connect`;
export const PRM_URL = `${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/connect`;
const AUTH_BASE = `${PUBLIC_ORIGIN}/mcp/auth`;
const SCOPE = "tools";

const ACCESS_TTL_S = 3600;
const REFRESH_TTL_MS = 90 * 86400_000;
const CODE_TTL_MS = 10 * 60_000;
const PENDING_TTL_MS = 15 * 60_000;

// ---------------------------------------------------------------- storage
let ready = false;
function odb() {
  const d = db();
  if (!ready) {
    d.exec(`
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        secret_hash TEXT,
        client_name TEXT,
        redirect_uris TEXT NOT NULL,
        auth_method TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        key_id INTEGER NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        scope TEXT,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_tokens (
        token_hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        client_id TEXT NOT NULL,
        key_id INTEGER NOT NULL,
        scope TEXT,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_key ON oauth_tokens (key_id);
    `);
    ready = true;
  }
  return d;
}

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const b64url = (buf: Buffer) => buf.toString("base64url");
const rand = (prefix: string, bytes = 32) => prefix + b64url(randomBytes(bytes));

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function purge() {
  const now = Date.now();
  odb().query("DELETE FROM oauth_codes WHERE expires_at < ?").run(now);
  odb().query("DELETE FROM oauth_tokens WHERE expires_at < ?").run(now);
}

// ---------------------------------------------------------------- clients
interface Client { client_id: string; secret_hash: string | null; client_name: string | null; redirect_uris: string[]; auth_method: string; }

function validRedirect(u: string): boolean {
  let url: URL;
  try { url = new URL(u); } catch { return false; }
  if (url.hash) return false;
  if (url.protocol === "https:") return true;
  // Native/desktop clients (Claude Desktop, Claude Code) use loopback callbacks.
  return url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
}

const cimdCache = new Map<string, { client: Client; at: number }>();

async function fetchMetadataClient(clientId: string): Promise<Client | null> {
  const hit = cimdCache.get(clientId);
  if (hit && Date.now() - hit.at < 10 * 60_000) return hit.client;
  let url: URL;
  try { url = new URL(clientId); } catch { return null; }
  if (url.protocol !== "https:" || url.pathname === "/" || url.hash) return null;
  try {
    const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(5000), headers: { accept: "application/json" } });
    if (!res.ok) return null;
    const text = await res.text();
    if (text.length > 20_000) return null;
    const doc = JSON.parse(text);
    if (doc?.client_id !== clientId || !Array.isArray(doc.redirect_uris)) return null;
    const uris = doc.redirect_uris.filter((x: unknown) => typeof x === "string" && validRedirect(x));
    if (!uris.length) return null;
    const client: Client = { client_id: clientId, secret_hash: null, client_name: String(doc.client_name ?? url.hostname).slice(0, 100), redirect_uris: uris, auth_method: "none" };
    cimdCache.set(clientId, { client, at: Date.now() });
    return client;
  } catch {
    return null;
  }
}

async function getClient(clientId: string | undefined | null): Promise<Client | null> {
  if (!clientId || clientId.length > 500) return null;
  if (clientId.startsWith("https://")) return fetchMetadataClient(clientId);
  const row = odb().query<any, [string]>("SELECT * FROM oauth_clients WHERE client_id = ?").get(clientId);
  if (!row) return null;
  return { ...row, redirect_uris: JSON.parse(row.redirect_uris) };
}

// ---------------------------------------------------------------- rate limits (in memory)
const hits = new Map<string, number[]>();
function allow(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const list = (hits.get(key) ?? []).filter((t) => now - t < windowMs);
  if (list.length >= max) { hits.set(key, list); return false; }
  list.push(now); hits.set(key, list);
  if (hits.size > 10_000) hits.clear();
  return true;
}
const ipOf = (c: any) => c.req.header("x-real-ip") ?? c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";

// ---------------------------------------------------------------- tokens
function issueTokens(clientId: string, keyId: number, scope: string | null) {
  purge();
  const access = rand("mcpat_"), refresh = rand("mcprt_");
  const now = Date.now();
  const ins = odb().query("INSERT INTO oauth_tokens (token_hash, kind, client_id, key_id, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
  ins.run(sha256(access), "access", clientId, keyId, scope, now + ACCESS_TTL_S * 1000, now);
  ins.run(sha256(refresh), "refresh", clientId, keyId, scope, now + REFRESH_TTL_MS, now);
  return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_S, refresh_token: refresh, scope: scope ?? SCOPE };
}

/** Resolve an access token to its API key row (null if unknown or expired). */
export function rowForAccessToken(token: string): KeyRow | null {
  if (!token.startsWith("mcpat_") || token.length > 200) return null;
  const t = odb().query<any, [string]>("SELECT key_id, expires_at FROM oauth_tokens WHERE token_hash = ? AND kind = 'access'").get(sha256(token));
  if (!t || t.expires_at < Date.now()) return null;
  return lookupKeyById(t.key_id);
}

/** Authenticate a request to /connect: OAuth access token, or a raw API key for convenience. */
export function authenticate(c: any): { row: KeyRow | null; presented: boolean } {
  const m = (c.req.header("authorization") ?? "").match(/^Bearer\s+(\S+)\s*$/i);
  if (!m) return { row: null, presented: false };
  const tok = m[1];
  if (tok.startsWith("mcptb_")) return { row: lookupKey(tok), presented: true };
  return { row: rowForAccessToken(tok), presented: true };
}

export function wwwAuthenticate(invalid: boolean): string {
  return `Bearer resource_metadata="${PRM_URL}", scope="${SCOPE}"` + (invalid ? `, error="invalid_token", error_description="The access token is missing, expired, or revoked"` : "");
}

// ---------------------------------------------------------------- pages
const esc = (s: string) => s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]!));

function page(c: any, title: string, body: string, status = 200) {
  c.header("X-Frame-Options", "DENY");
  c.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'");
  c.header("Cache-Control", "no-store");
  c.header("Referrer-Policy", "no-referrer");
  return c.html(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · MCP Toolbelt</title>
<style>body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#0b0b0f;color:#e8e8ee;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:460px;width:100%;margin:24px;padding:28px;background:#15151c;border:1px solid #2a2a35;border-radius:14px}
h1{font-size:20px;margin:0 0 8px}p{color:#b8b8c6;margin:8px 0}.who{color:#fff;font-weight:600}
label{display:block;margin:18px 0 6px;font-size:14px;color:#cfcfda}input{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:9px;border:1px solid #3a3a48;background:#0f0f15;color:#fff;font:15px ui-monospace,monospace}
button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:9px;background:#7c5cff;color:#fff;font-weight:600;font-size:15px;cursor:pointer}
.err{background:#3a1820;border:1px solid #6b2a3a;color:#ffc9d3;padding:10px 12px;border-radius:9px;margin:12px 0}.small{font-size:13px;color:#8d8d9c}a{color:#a99bff}</style></head>
<body><main>${body}</main></body></html>`, status);
}

// ---------------------------------------------------------------- routes
interface Pending { client: Client; redirectUri: string; state: string | null; challenge: string; scope: string | null; expires: number; }
const pending = new Map<string, Pending>();

function redirectWith(uri: string, params: Record<string, string | null | undefined>) {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v);
  u.searchParams.set("iss", ISSUER); // RFC 9207
  return u.toString();
}

function resourceOk(r: string | undefined | null): boolean {
  if (!r) return true;
  const norm = r.replace(/\/+$/, "");
  return norm === RESOURCE || norm === ISSUER;
}

async function formOrJson(c: any): Promise<Record<string, string>> {
  const ct = c.req.header("content-type") ?? "";
  try {
    if (ct.includes("application/json")) return await c.req.json();
    const b = await c.req.parseBody();
    return Object.fromEntries(Object.entries(b).map(([k, v]) => [k, String(v)]));
  } catch { return {}; }
}

function oauthError(c: any, status: number, error: string, description?: string) {
  c.header("Cache-Control", "no-store");
  return c.json({ error, ...(description ? { error_description: description } : {}) }, status);
}

export const oauthRoutes = new Hono();

const prm = () => ({
  resource: RESOURCE,
  authorization_servers: [ISSUER],
  scopes_supported: [SCOPE],
  bearer_methods_supported: ["header"],
  resource_name: "PapaCasper MCP Toolbelt",
  resource_documentation: `${PUBLIC_ORIGIN}/mcp-docs`,
});
oauthRoutes.get("/.well-known/oauth-protected-resource/mcp/connect", (c) => c.json(prm()));
oauthRoutes.get("/.well-known/oauth-protected-resource", (c) => c.json(prm()));

const asMeta = () => ({
  issuer: ISSUER,
  authorization_endpoint: `${AUTH_BASE}/authorize`,
  token_endpoint: `${AUTH_BASE}/token`,
  registration_endpoint: `${AUTH_BASE}/register`,
  revocation_endpoint: `${AUTH_BASE}/revoke`,
  response_types_supported: ["code"],
  response_modes_supported: ["query"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
  revocation_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
  scopes_supported: [SCOPE],
  client_id_metadata_document_supported: true,
  authorization_response_iss_parameter_supported: true,
  service_documentation: `${PUBLIC_ORIGIN}/mcp-docs`,
});
oauthRoutes.get("/.well-known/oauth-authorization-server/mcp", (c) => c.json(asMeta()));
oauthRoutes.get("/.well-known/openid-configuration/mcp", (c) => c.json(asMeta()));

// RFC 7591 dynamic client registration (open, rate limited).
oauthRoutes.post("/auth/register", async (c) => {
  if (!allow(`reg:${ipOf(c)}`, 20, 3600_000)) return oauthError(c, 429, "temporarily_unavailable", "Too many registrations; try later");
  let body: any;
  try { body = await c.req.json(); } catch { return oauthError(c, 400, "invalid_client_metadata", "JSON body required"); }
  const uris = body?.redirect_uris;
  if (!Array.isArray(uris) || uris.length < 1 || uris.length > 10 || !uris.every((u: unknown) => typeof u === "string" && validRedirect(u))) {
    return oauthError(c, 400, "invalid_redirect_uri", "redirect_uris must be https URLs or http loopback URLs");
  }
  const method = body?.token_endpoint_auth_method ?? "none";
  if (!["none", "client_secret_post", "client_secret_basic"].includes(method)) {
    return oauthError(c, 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method");
  }
  const grants: string[] = body?.grant_types ?? ["authorization_code", "refresh_token"];
  if (!Array.isArray(grants) || grants.some((g) => !["authorization_code", "refresh_token"].includes(g))) {
    return oauthError(c, 400, "invalid_client_metadata", "unsupported grant_types");
  }
  const clientId = rand("mcpc_", 18);
  const secret = method === "none" ? null : rand("mcpcs_");
  const name = typeof body?.client_name === "string" ? body.client_name.slice(0, 100) : null;
  const now = Date.now();
  odb().query("INSERT INTO oauth_clients (client_id, secret_hash, client_name, redirect_uris, auth_method, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run(clientId, secret ? sha256(secret) : null, name, JSON.stringify(uris), method, now);
  c.header("Cache-Control", "no-store");
  return c.json({
    client_id: clientId,
    client_id_issued_at: Math.floor(now / 1000),
    ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
    client_name: name ?? undefined,
    redirect_uris: uris,
    token_endpoint_auth_method: method,
    grant_types: grants,
    response_types: ["code"],
  }, 201);
});

oauthRoutes.get("/auth/authorize", async (c) => {
  const q = c.req.query();
  const client = await getClient(q.client_id);
  if (!client) return page(c, "Unknown app", `<h1>Unknown app</h1><p>This sign-in link isn't from a registered app. Start the connection again from your MCP client.</p>`, 400);
  let redirectUri = q.redirect_uri;
  if (!redirectUri && client.redirect_uris.length === 1) redirectUri = client.redirect_uris[0];
  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return page(c, "Invalid redirect", `<h1>Invalid redirect</h1><p>The app sent a return address it didn't register. Start the connection again from your MCP client.</p>`, 400);
  }
  // From here errors go back to the client.
  const back = (error: string, description: string) => c.redirect(redirectWith(redirectUri!, { error, error_description: description, state: q.state }), 302);
  if (q.response_type !== "code") return back("unsupported_response_type", "response_type must be code");
  if (!q.code_challenge || q.code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(q.code_challenge)) return back("invalid_request", "PKCE with S256 is required");
  if (!resourceOk(q.resource)) return back("invalid_target", `resource must be ${RESOURCE}`);
  for (const [k, v] of pending) if (v.expires < Date.now()) pending.delete(k);
  const reqId = rand("", 24);
  pending.set(reqId, { client, redirectUri, state: q.state ?? null, challenge: q.code_challenge, scope: q.scope ?? null, expires: Date.now() + PENDING_TTL_MS });
  return page(c, "Connect", consentBody(client, redirectUri, reqId));
});

function consentBody(client: Client, redirectUri: string, reqId: string, error?: string) {
  const host = new URL(redirectUri).host;
  return `<h1>Connect MCP Toolbelt</h1>
<p><span class="who">${esc(client.client_name ?? host)}</span> wants to use your MCP Toolbelt credits. You'll return to <span class="who">${esc(host)}</span>.</p>
${error ? `<div class="err">${esc(error)}</div>` : ""}
<form method="post" action="${esc(AUTH_BASE)}/authorize" autocomplete="off">
<input type="hidden" name="request_id" value="${esc(reqId)}">
<label for="k">Your API key</label>
<input id="k" name="api_key" placeholder="mcptb_…" required spellcheck="false" autofocus>
<button type="submit">Connect</button>
</form>
<p class="small">The key is in the email you got after checkout. The app never sees it: it gets a separate token that you can revoke by disconnecting it. Don't have a key? <a href="${esc(CHECKOUT_LINKS.p5)}" rel="noopener">Plans start at $5/month</a> · <a href="${esc(PUBLIC_ORIGIN)}/mcp-docs#api-key" rel="noopener">Docs</a></p>`;
}

oauthRoutes.post("/auth/authorize", async (c) => {
  const b = await formOrJson(c);
  const p = pending.get(b.request_id ?? "");
  if (!p || p.expires < Date.now()) {
    return page(c, "Expired", `<h1>This sign-in expired</h1><p>Start the connection again from your MCP client.</p>`, 400);
  }
  if (!allow(`authz:${ipOf(c)}`, 10, 15 * 60_000)) {
    return page(c, "Connect", consentBody(p.client, p.redirectUri, b.request_id, "Too many attempts. Wait a few minutes and try again."), 429);
  }
  const row = lookupKey(String(b.api_key ?? "").trim());
  if (!row) return page(c, "Connect", consentBody(p.client, p.redirectUri, b.request_id, "That key wasn't recognised. Check for missing characters."), 400);
  if (row.status !== "active") return page(c, "Connect", consentBody(p.client, p.redirectUri, b.request_id, "That key's subscription has ended. Resubscribe to use it."), 400);
  pending.delete(b.request_id);
  purge();
  const code = rand("mcpac_");
  odb().query("INSERT INTO oauth_codes (code_hash, client_id, key_id, redirect_uri, code_challenge, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(sha256(code), p.client.client_id, row.id, p.redirectUri, p.challenge, p.scope, Date.now() + CODE_TTL_MS);
  return c.redirect(redirectWith(p.redirectUri, { code, state: p.state }), 303);
});

// Client authentication at the token/revocation endpoints.
async function authClient(c: any, b: Record<string, string>): Promise<Client | null> {
  let id = b.client_id, secret = b.client_secret;
  const basic = (c.req.header("authorization") ?? "").match(/^Basic\s+(\S+)$/i);
  if (basic) {
    const [u, s] = Buffer.from(basic[1], "base64").toString().split(":");
    id = decodeURIComponent(u ?? ""); secret = decodeURIComponent(s ?? "");
  }
  const client = await getClient(id);
  if (!client) return null;
  if (client.auth_method === "none") return client;
  if (!secret || !client.secret_hash || !safeEqual(sha256(secret), client.secret_hash)) return null;
  return client;
}

oauthRoutes.post("/auth/token", async (c) => {
  const b = await formOrJson(c);
  const client = await authClient(c, b);
  if (!client) return oauthError(c, 401, "invalid_client");
  if (!resourceOk(b.resource)) return oauthError(c, 400, "invalid_target");

  if (b.grant_type === "authorization_code") {
    const hash = sha256(String(b.code ?? ""));
    const code = odb().query<any, [string]>("SELECT * FROM oauth_codes WHERE code_hash = ?").get(hash);
    if (!code || odb().query("DELETE FROM oauth_codes WHERE code_hash = ?").run(hash).changes !== 1) return oauthError(c, 400, "invalid_grant", "unknown or used code");
    if (code.expires_at < Date.now()) return oauthError(c, 400, "invalid_grant", "code expired");
    if (code.client_id !== client.client_id) return oauthError(c, 400, "invalid_grant", "code was issued to another client");
    if (b.redirect_uri && b.redirect_uri !== code.redirect_uri) return oauthError(c, 400, "invalid_grant", "redirect_uri mismatch");
    const verifier = String(b.code_verifier ?? "");
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || b64url(createHash("sha256").update(verifier).digest()) !== code.code_challenge) {
      return oauthError(c, 400, "invalid_grant", "PKCE verification failed");
    }
    const row = lookupKeyById(code.key_id);
    if (!row || row.status !== "active") return oauthError(c, 400, "invalid_grant", "subscription is not active");
    c.header("Cache-Control", "no-store"); c.header("Pragma", "no-cache");
    return c.json(issueTokens(client.client_id, row.id, code.scope));
  }

  if (b.grant_type === "refresh_token") {
    const hash = sha256(String(b.refresh_token ?? ""));
    const t = odb().query<any, [string]>("SELECT * FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'").get(hash);
    if (!t || t.client_id !== client.client_id || t.expires_at < Date.now()) return oauthError(c, 400, "invalid_grant", "unknown or expired refresh token");
    if (odb().query("DELETE FROM oauth_tokens WHERE token_hash = ?").run(hash).changes !== 1) return oauthError(c, 400, "invalid_grant", "refresh token already used");
    const row = lookupKeyById(t.key_id);
    if (!row || row.status !== "active") return oauthError(c, 400, "invalid_grant", "subscription is not active");
    c.header("Cache-Control", "no-store"); c.header("Pragma", "no-cache");
    return c.json(issueTokens(client.client_id, row.id, t.scope));
  }

  return oauthError(c, 400, "unsupported_grant_type");
});

oauthRoutes.post("/auth/revoke", async (c) => {
  const b = await formOrJson(c);
  const client = await authClient(c, b);
  if (!client) return oauthError(c, 401, "invalid_client");
  odb().query("DELETE FROM oauth_tokens WHERE token_hash = ? AND client_id = ?").run(sha256(String(b.token ?? "")), client.client_id);
  return c.body(null, 200);
});
