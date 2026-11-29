import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

/**
 * The only loopback origin the fetch guard may allow, and only when the
 * configured X402_FACILITATOR_URL origin is exactly this value.
 */
export const ALLOWED_FACILITATOR_ORIGIN = "http://127.0.0.1:3459";

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true; // link-local + cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 (ULA)
  if (/^fe[89ab]/.test(lower)) return true; // fe80::/10 (link-local)
  if (lower.startsWith("::ffff:")) {
    const v4 = lower.split(":").pop()!;
    if (isIP(v4) === 4) return isPrivateIPv4(v4);
  }
  return false;
}

/**
 * Resolves `hostname` and throws if it (or any resolved address) is loopback,
 * link-local, private-range, or otherwise internal. Prevents public tool calls
 * from being used to reach the host's own network or cloud metadata endpoints.
 */
export async function assertPublicHost(hostname: string): Promise<void> {
  const clean = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!clean) throw new Error("Empty hostname");

  if (clean === "localhost" || clean.endsWith(".localhost")) {
    throw new Error(`Refusing to connect to internal host: ${clean}`);
  }

  const family = isIP(clean);
  if (family) {
    const blocked = family === 4 ? isPrivateIPv4(clean) : isPrivateIPv6(clean);
    if (blocked) throw new Error(`Refusing to connect to private/internal address: ${clean}`);
    return;
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await lookup(clean, { all: true, verbatim: true });
  } catch {
    return; // let the real connection attempt surface the DNS error naturally
  }
  for (const { address, family: fam } of addresses) {
    const blocked = fam === 4 ? isPrivateIPv4(address) : isPrivateIPv6(address);
    if (blocked) {
      throw new Error(`Refusing to connect to ${clean}: resolves to private/internal address ${address}`);
    }
  }
}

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

function isAllowedFacilitatorRequest(urlStr: string, allowedOrigin: string | null): boolean {
  if (!allowedOrigin) return false;
  return originOf(urlStr) === allowedOrigin;
}

const MAX_REDIRECTS = 10;

/**
 * Monkey-patches globalThis.fetch so every tool's fetch() call is checked
 * against assertPublicHost before the real network request is made.
 * Centralizing here means new tools get the guard for free.
 *
 * When the caller wants redirects followed (the default), redirects are
 * followed manually here, one hop at a time, validating the target host of
 * every hop before connecting — otherwise a public URL could 302 to an
 * internal address and bypass the initial-host check entirely.
 *
 * The only exception is requests whose origin exactly equals the origin of
 * X402_FACILITATOR_URL, and only when that origin is http://127.0.0.1:3459.
 * Redirect hops are checked the same way, so an allowed first hop cannot
 * follow a redirect to another private address.
 */
export function installFetchGuard(
  facilitatorUrl: string | undefined = process.env.X402_FACILITATOR_URL,
): void {
  const allowedOrigin = allowedFacilitatorOrigin(facilitatorUrl);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const isRequestObj = typeof Request !== "undefined" && input instanceof Request;
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input?.url;
    if (!urlStr) return originalFetch(input, init);

    const baseInit: any = { ...(init ?? {}) };
    if (isRequestObj) {
      baseInit.method ??= input.method;
      baseInit.headers ??= input.headers;
      baseInit.body ??= (input as Request).body ?? undefined;
    }
    const wantsFollow = (baseInit.redirect ?? "follow") === "follow";

    let currentUrl = urlStr;
    if (!isAllowedFacilitatorRequest(currentUrl, allowedOrigin)) {
      await assertPublicHost(new URL(currentUrl).hostname);
    }

    if (!wantsFollow) {
      return originalFetch(currentUrl, baseInit);
    }

    let currentInit: any = { ...baseInit, redirect: "manual" };
    let res = await originalFetch(currentUrl, currentInit);
    let hops = 0;
    while (res.status >= 300 && res.status < 400 && res.headers.get("location") && hops < MAX_REDIRECTS) {
      const location = res.headers.get("location")!;
      const nextUrl = new URL(location, currentUrl).toString();
      if (!isAllowedFacilitatorRequest(nextUrl, allowedOrigin)) {
        await assertPublicHost(new URL(nextUrl).hostname);
      }
      currentUrl = nextUrl;
      hops++;

      const method = String(currentInit.method ?? "GET").toUpperCase();
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
        currentInit = { ...currentInit, method: "GET", body: undefined, redirect: "manual" };
      }
      res = await originalFetch(currentUrl, currentInit);
    }
    return res;
  }) as typeof fetch;
}
