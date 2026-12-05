// SSRF guard.
//
// This module is the single check that stops a public tool call from reaching
// the server's own network or a cloud metadata endpoint. Every outbound path
// uses it:
//
//   * global fetch() — installFetchGuard() wraps fetch, checks each redirect
//     hop, and sends the request through the local pinning proxy below
//   * raw TCP / TLS (port scan, WHOIS, SMTP, certificate check) — pinnedLookup()
//   * WebSocket handshake — pinnedProxyUrl()
//   * headless Chrome (website_screenshot, html_to_pdf) — chromeLaunchSecurityArgs()
//     points Chromium at the same proxy, including subresources and navigations
//
// A hostname is resolved once. The socket connects to that address and never
// looks the name up again (resolve-then-connect pinning), so a DNS server that
// changes its answer between the check and the connect cannot steer the
// request onto a private address. Redirects are checked hop by hop. DNS
// failures are refused; they are not treated as "try the connection anyway".
import { lookup as nodeLookup } from "node:dns/promises";
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { connect as netConnect, BlockList, isIP } from "node:net";
import { randomBytes } from "node:crypto";

const MAX_REDIRECTS = 10;
const PIN_TTL_MS = 30_000;

// Ranges that must never be dialed. IPv4-mapped IPv6 (::ffff:a.b.c.d and the
// hex form ::ffff:hhhh:hhhh) is checked against the IPv4 rules by BlockList.
const blocked = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8], // "this network", includes 0.0.0.0
  ["10.0.0.0", 8], // RFC1918
  ["100.64.0.0", 10], // CGNAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, includes 169.254.169.254 metadata
  ["172.16.0.0", 12], // RFC1918
  ["192.168.0.0", 16], // RFC1918
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved (includes broadcast)
] as const) {
  blocked.addSubnet(network, prefix, "ipv4");
}
blocked.addAddress("::", "ipv6"); // unspecified
blocked.addAddress("::1", "ipv6"); // loopback
blocked.addSubnet("fc00::", 7, "ipv6"); // unique local (ULA)
blocked.addSubnet("fe80::", 10, "ipv6"); // link-local
blocked.addSubnet("fec0::", 10, "ipv6"); // deprecated site-local
blocked.addSubnet("ff00::", 8, "ipv6"); // multicast
blocked.addSubnet("2001:0::", 32, "ipv6"); // Teredo tunnel (can embed a private IPv4)

type Lookup = (hostname: string, options?: { all?: boolean; verbatim?: boolean }) => Promise<unknown>;

// node:dns lookup rejects a missing options argument in its types. Passing
// `undefined` through is the same call the production path never makes
// (assertPublicHost always passes { all: true, verbatim: true }); omit it
// only so the default resolver matches the no-options overload.
function defaultLookup(hostname: string, options?: { all?: boolean; verbatim?: boolean }) {
  if (options === undefined) return nodeLookup(hostname);
  return nodeLookup(hostname, options);
}

let resolveHost: Lookup = defaultLookup;

/**
 * Test-only. Production always uses node:dns. Pass null to restore it.
 * Not called by any tool.
 */
export function _setHostResolverForTests(fn: Lookup | null): void {
  resolveHost = fn ?? defaultLookup;
}

function v4FromHextets(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/** Expand an IPv6 address to 8 hextets. Dotted IPv4 tails are accepted. */
function expandIpv6(ip: string): number[] | null {
  let s = ip.toLowerCase().split("%")[0];
  if (s.includes(".")) {
    const last = s.lastIndexOf(":");
    const parts = s.slice(last + 1).split(".").map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((parts[0] << 8) | parts[1]).toString(16);
    const lo = ((parts[2] << 8) | parts[3]).toString(16);
    s = `${s.slice(0, last + 1)}${hi}:${lo}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part ? part.split(":").map((h) => Number.parseInt(h, 16)) : []);
  const head = parse(halves[0]);
  const tail = halves.length === 2 ? parse(halves[1]) : [];
  const all = [...head, ...tail];
  if (all.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const missing = 8 - head.length - tail.length;
  if (missing < 0) return null;
  return [...head, ...Array(missing).fill(0), ...tail];
}

function embeddedPrivateV4(parts: number[]): boolean {
  const v4blocked = (hi: number, lo: number) => blocked.check(v4FromHextets(hi, lo), "ipv4");
  // 6to4 (2002::/16) embeds an IPv4 in the next 32 bits.
  if (parts[0] === 0x2002 && v4blocked(parts[1], parts[2])) return true;
  // Well-known NAT64 (64:ff9b::/96) embeds an IPv4 in the last 32 bits.
  if (
    parts[0] === 0x64 && parts[1] === 0xff9b && parts[2] === 0 && parts[3] === 0 && parts[4] === 0 && parts[5] === 0 &&
    v4blocked(parts[6], parts[7])
  ) return true;
  // Local-use NAT64 (64:ff9b:1::/48) is not a global unicast prefix.
  if (parts[0] === 0x64 && parts[1] === 0xff9b && parts[2] === 1) return true;
  // IPv4-compatible (::/96) and IPv4-mapped (::ffff:0:0/96). BlockList already
  // applies IPv4 rules to the mapped form; this covers the deprecated compatible form.
  const mappedOrCompat = parts.slice(0, 5).every((n) => n === 0) && (parts[5] === 0 || parts[5] === 0xffff);
  if (mappedOrCompat && v4blocked(parts[6], parts[7])) return true;
  return false;
}

/** True when `ip` is loopback, private, link-local, multicast, reserved, or an embedded form of those. */
export function isBlockedAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return blocked.check(ip, "ipv4");
  if (family !== 6) return true;
  if (blocked.check(ip, "ipv6")) return true;
  const parts = expandIpv6(ip);
  if (!parts) return true;
  return embeddedPrivateV4(parts);
}

function isBlockedName(host: string): boolean {
  return host === "localhost"
    || host.endsWith(".localhost")
    || host.endsWith(".local")
    || host.endsWith(".localdomain")
    || host.endsWith(".internal");
}

/**
 * Normalize a host so decimal, octal, hex, and shortened IPv4 literals
 * (2130706433, 0177.0.0.1, 0x7f000001, 127.1) become the dotted address the
 * URL parser and Chromium would actually dial. Strips brackets and a trailing dot.
 */
export function canonicalHost(input: string): string {
  let raw = String(input ?? "").trim().toLowerCase().replace(/[\u3002\uff0e\uff61]/g, ".");
  if (!raw) throw new Error("Empty hostname");
  if (raw.includes("%")) throw new Error(`Refusing to connect to private/internal address: ${raw}`);
  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    if (end > 0) raw = raw.slice(1, end);
  } else if ((raw.match(/:/g) || []).length === 1) {
    const idx = raw.lastIndexOf(":");
    if (/^\d+$/.test(raw.slice(idx + 1))) raw = raw.slice(0, idx);
  }
  raw = raw.replace(/\.$/, "");
  if (!raw || /[\s@\\/#\0]/.test(raw)) throw new Error(`Refusing to connect to invalid host: ${input}`);
  try {
    const wrapped = raw.includes(":") ? `[${raw}]` : raw;
    return new URL(`http://${wrapped}`).hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  } catch {
    return raw;
  }
}

function recordsFrom(result: unknown): Array<{ address: string }> {
  const list = Array.isArray(result) ? result : result == null ? [] : [result];
  const out: Array<{ address: string }> = [];
  for (const item of list) {
    if (typeof item === "string") out.push({ address: item });
    else if (item && typeof item === "object" && typeof (item as { address?: unknown }).address === "string") {
      out.push({ address: (item as { address: string }).address });
    }
  }
  return out;
}

/**
 * Resolve `hostname` (or parse it as an address) and return the public
 * addresses the caller must connect to. Throws for loopback, RFC1918,
 * link-local (including 169.254.169.254), IPv6 ULA / link-local / mapped
 * private addresses, and names that resolve to any of those.
 */
export async function assertPublicHost(hostname: string): Promise<string[]> {
  const host = canonicalHost(hostname);
  if (isBlockedName(host)) throw new Error(`Refusing to connect to internal host: ${host}`);

  if (isIP(host)) {
    if (isBlockedAddress(host)) throw new Error(`Refusing to connect to private/internal address: ${host}`);
    return [host];
  }

  let resolved: unknown;
  try {
    resolved = await resolveHost(host, { all: true, verbatim: true });
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("Refusing to connect")) throw err;
    throw new Error(`Refusing to connect to ${host}: could not resolve`);
  }
  const records = recordsFrom(resolved);
  if (!records.length) throw new Error(`Refusing to connect to ${host}: could not resolve`);
  const addresses: string[] = [];
  for (const { address } of records) {
    if (isBlockedAddress(address)) {
      throw new Error(`Refusing to connect to ${host}: resolves to private/internal address ${address}`);
    }
    addresses.push(address);
  }
  return addresses;
}

/** dns.lookup callback that returns `addresses` and never resolves the name again. */
export function pinnedLookup(addresses: string[]) {
  const records = addresses.map((address) => {
    const family = isIP(address);
    if ((family !== 4 && family !== 6) || isBlockedAddress(address)) {
      throw new Error(`Refusing to connect to private/internal address: ${address}`);
    }
    return { address, family: family as 4 | 6 };
  });
  if (!records.length) throw new Error("Refusing to connect: no public address to pin");
  return (hostname: string, options: unknown, callback?: unknown) => {
    let opts = options as { all?: boolean } | undefined;
    let cb = callback as ((err: null, address: string | typeof records, family?: number) => void);
    if (typeof options === "function") {
      cb = options as typeof cb;
      opts = {};
    }
    if (opts?.all) cb(null, records);
    else cb(null, records[0].address, records[0].family);
  };
}

type Pin = { host: string; addresses: string[]; exp: number };
const pins = new Map<string, Pin>();

let proxyPromise: Promise<string> | null = null;

function consumePin(req: IncomingMessage): Pin | null {
  const header = req.headers["proxy-authorization"];
  if (!header || Array.isArray(header)) return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header.trim());
  if (!match) return null;
  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const sep = decoded.indexOf(":");
  if (sep < 0 || decoded.slice(0, sep) !== "pin") return null;
  const pin = pins.get(decoded.slice(sep + 1));
  if (!pin) return null;
  pins.delete(decoded.slice(sep + 1));
  if (pin.exp < Date.now()) return null;
  return pin;
}

async function addressesFor(requestHost: string, pin: Pin | null): Promise<string[]> {
  const host = canonicalHost(requestHost);
  if (!pin) return assertPublicHost(host);
  if (pin.host !== host) throw new Error(`Refusing to connect to ${host}`);
  if (!pin.addresses.length || pin.addresses.some((address) => isBlockedAddress(address))) {
    throw new Error(`Refusing to connect to private/internal address: ${host}`);
  }
  return pin.addresses;
}

const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
]);

function forwardHeaders(headers: IncomingMessage["headers"], host: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined || HOP_BY_HOP.has(key.toLowerCase())) continue;
    out[key] = value;
  }
  out.host = host;
  out.connection = "close";
  return out;
}

function connectPinned(addresses: string[], port: number, timeoutMs = 10_000): Promise<import("node:net").Socket> {
  return new Promise((resolve, reject) => {
    let index = 0;
    let last: Error = new Error("connection failed");
    const tryNext = () => {
      if (index >= addresses.length) {
        reject(last);
        return;
      }
      const address = addresses[index++];
      const socket = netConnect({ host: address, port });
      let settled = false;
      let timer: ReturnType<typeof setTimeout>;
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        last = err;
        tryNext();
      };
      timer = setTimeout(() => {
        fail(Object.assign(new Error(`Connection to ${address}:${port} timed out`), { code: "ETIMEDOUT" }));
      }, timeoutMs);
      socket.once("connect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.on("error", () => socket.destroy());
        resolve(socket);
      });
      socket.once("error", fail);
    };
    tryNext();
  });
}

function forwardHttp(address: string, port: number, req: IncomingMessage, res: ServerResponse, target: URL): Promise<void> {
  return new Promise((resolve, reject) => {
    const upstream = httpRequest({
      host: address,
      port,
      family: isIP(address) === 6 ? 6 : 4,
      method: req.method,
      path: `${target.pathname}${target.search}`,
      headers: forwardHeaders(req.headers, target.host),
    }, (up) => {
      const headers: Record<string, string | string[] | undefined> = { ...up.headers, connection: "close" };
      res.writeHead(up.statusCode ?? 502, headers);
      up.pipe(res);
      resolve();
    });
    upstream.on("error", reject);
    if (req.method === "GET" || req.method === "HEAD") upstream.end();
    else req.pipe(upstream);
  });
}

async function handleForward(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let target: URL;
  try {
    target = new URL(req.url || "");
  } catch {
    res.writeHead(400, { connection: "close" });
    res.end("Bad request");
    return;
  }
  if (target.protocol !== "http:") {
    res.writeHead(400, { connection: "close" });
    res.end("Use CONNECT for TLS");
    return;
  }
  let addresses: string[];
  try {
    addresses = await addressesFor(target.hostname, consumePin(req));
  } catch (err) {
    res.writeHead(403, { "content-type": "text/plain", connection: "close" });
    res.end((err as Error).message);
    return;
  }
  const port = Number(target.port || 80);
  let last: unknown;
  for (const address of addresses) {
    try {
      await forwardHttp(address, port, req, res, target);
      return;
    } catch (err) {
      last = err;
      if (res.headersSent) return;
      // A request body can only be forwarded once.
      if (req.method !== "GET" && req.method !== "HEAD") break;
    }
  }
  if (!res.headersSent) {
    res.writeHead(502, { connection: "close" });
    res.end((last as Error)?.message || "connection failed");
  }
}

function parseConnect(authority: string): { host: string; port: number } {
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0) throw new Error("Invalid CONNECT target");
    const host = authority.slice(1, end);
    const rest = authority.slice(end + 1);
    const port = rest.startsWith(":") ? Number(rest.slice(1)) : 443;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid CONNECT target");
    return { host, port };
  }
  const idx = authority.lastIndexOf(":");
  if (idx <= 0) throw new Error("Invalid CONNECT target");
  const host = authority.slice(0, idx);
  const port = Number(authority.slice(idx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid CONNECT target");
  return { host, port };
}

function ensureProxy(): Promise<string> {
  if (proxyPromise) return proxyPromise;
  proxyPromise = new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      handleForward(req, res).catch((err) => {
        if (!res.headersSent) res.writeHead(500, { connection: "close" });
        res.end((err as Error)?.message || "proxy error");
      });
    });
    server.on("connect", (req, clientSocket, head) => {
      (async () => {
        const { host, port } = parseConnect(req.url || "");
        const addresses = await addressesFor(host, consumePin(req));
        const upstream = await connectPinned(addresses, port);
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head?.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
        const close = () => { upstream.destroy(); clientSocket.destroy(); };
        upstream.on("error", close);
        clientSocket.on("error", close);
      })().catch((err) => {
        const message = String((err as Error)?.message || "blocked").replace(/[\r\n]/g, " ");
        if (clientSocket.writable) {
          clientSocket.write(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${message}`);
        }
        clientSocket.destroy();
      });
    });
    server.on("clientError", (_err, socket) => {
      if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.unref();
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("SSRF proxy failed to bind"));
        return;
      }
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
  return proxyPromise;
}

/** Base URL of the local pinning proxy (no credentials). Used by headless Chrome. */
export function ssrfProxyUrl(): Promise<string> {
  return ensureProxy();
}

/**
 * Proxy URL that dials `addresses` for `hostname` and does not resolve again.
 * The token is single-use, in-memory, and stripped before the request is forwarded.
 */
export async function pinnedProxyUrl(hostname: string, addresses: string[]): Promise<string> {
  const base = new URL(await ensureProxy());
  const token = randomBytes(16).toString("hex");
  const now = Date.now();
  for (const [key, pin] of pins) if (pin.exp < now) pins.delete(key);
  for (const address of addresses) {
    if (isBlockedAddress(address)) throw new Error(`Refusing to connect to private/internal address: ${address}`);
  }
  pins.set(token, { host: canonicalHost(hostname), addresses: [...addresses], exp: now + PIN_TTL_MS });
  base.username = "pin";
  base.password = token;
  return base.toString();
}

/**
 * Chromium flags that send every navigation and subresource through the SSRF
 * proxy. Loopback is not bypassed. QUIC is disabled because it would not use
 * the HTTP proxy. WebRTC is not allowed to open a non-proxied UDP socket.
 */
export async function chromeLaunchSecurityArgs(): Promise<string[]> {
  const proxy = await ssrfProxyUrl();
  return [
    `--proxy-server=${proxy}`,
    "--proxy-bypass-list=<-loopback>",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
  ];
}

function scrubError(err: unknown): Error {
  const message = String((err as { message?: string })?.message ?? err).replace(/pin:[^@\s/]+@/gi, "pin:***@");
  if (err instanceof Error && message === err.message) return err;
  return new Error(message);
}

/**
 * The only loopback origin the fetch guard may allow, and only when the
 * configured X402_FACILITATOR_URL origin is exactly this value. (Local-only
 * deployment change: our own x402 facilitator listens here.)
 */
export const ALLOWED_FACILITATOR_ORIGIN = "http://127.0.0.1:3459";

function originOf(urlStr: string): string | null {
  try {
    return new URL(urlStr).origin;
  } catch {
    return null;
  }
}

/**
 * Returns the allowed facilitator origin if and only if `facilitatorUrl`'s
 * origin is exactly http://127.0.0.1:3459. Any other configured URL
 * (including other loopback ports) yields null, so the guard stays closed.
 */
export function allowedFacilitatorOrigin(facilitatorUrl: string | undefined): string | null {
  const origin = facilitatorUrl ? originOf(facilitatorUrl) : null;
  return origin === ALLOWED_FACILITATOR_ORIGIN ? origin : null;
}

let fetchGuardInstalled = false;

/**
 * Wrap global fetch so every request, including each redirect hop, is checked
 * and then connected to the addresses from that check.
 */
export function installFetchGuard(
  facilitatorUrl: string | undefined = process.env.X402_FACILITATOR_URL,
): void {
  if (fetchGuardInstalled) return;
  fetchGuardInstalled = true;
  const allowedOrigin = allowedFacilitatorOrigin(facilitatorUrl);
  void ensureProxy();
  const originalFetch = globalThis.fetch.bind(globalThis);

  globalThis.fetch = (async (input: any, init?: any) => {
    const isRequestObj = typeof Request !== "undefined" && input instanceof Request;
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input?.url;
    if (!urlStr) return originalFetch(input, init);
    try {
      // Relative URLs are not outbound; let the runtime reject them.
      new URL(urlStr);
    } catch {
      return originalFetch(input, init);
    }

    const baseInit: any = { ...(init ?? {}) };
    if (isRequestObj) {
      baseInit.method ??= input.method;
      baseInit.headers ??= input.headers;
      if (baseInit.body === undefined && input.body != null) baseInit.body = input.body;
    }
    delete baseInit.dispatcher;
    const redirectMode = baseInit.redirect ?? "follow";

    // Exact-origin exception for our own x402 facilitator (http://127.0.0.1:3459 only).
    // Redirects are never followed for it, so it cannot be used to reach anything else.
    if (allowedOrigin && originOf(urlStr) === allowedOrigin) {
      return originalFetch(urlStr, { ...baseInit, redirect: redirectMode === "follow" ? "error" : redirectMode });
    }

    const once = async (url: string, reqInit: any) => {
      const target = new URL(url);
      if (target.protocol !== "http:" && target.protocol !== "https:") {
        throw new Error(`Refusing to fetch unsupported URL scheme: ${target.protocol}`);
      }
      const addresses = await assertPublicHost(target.hostname);
      const proxy = await pinnedProxyUrl(target.hostname, addresses);
      try {
        return await originalFetch(url, { ...reqInit, redirect: "manual", proxy });
      } catch (err) {
        throw scrubError(err);
      }
    };

    let currentUrl = new URL(urlStr).toString();
    let currentInit = baseInit;
    let res = await once(currentUrl, currentInit);
    if (redirectMode !== "follow") {
      if (redirectMode === "error" && res.status >= 300 && res.status < 400) {
        throw new Error(`Redirect from ${currentUrl} was not followed`);
      }
      return res;
    }

    let hops = 0;
    while (res.status >= 300 && res.status < 400 && res.headers.get("location") && hops < MAX_REDIRECTS) {
      const next = new URL(res.headers.get("location")!, currentUrl);
      if (next.protocol !== "http:" && next.protocol !== "https:") {
        throw new Error(`Refusing to fetch unsupported URL scheme: ${next.protocol}`);
      }
      try { await res.body?.cancel(); } catch { /* already consumed */ }
      const method = String(currentInit.method ?? "GET").toUpperCase();
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
        currentInit = { ...currentInit, method: "GET", body: undefined };
      }
      currentUrl = next.toString();
      hops++;
      res = await once(currentUrl, currentInit);
    }
    return res;
  }) as typeof fetch;
}
