// Proves src/tools/ssrf-guard.ts refuses private targets and pins the connection
// to the address it checked. 203.0.113.10 is TEST-NET-3 (RFC 5737): it is not in
// any private range, so the guard allows it, and the test binds it locally to see
// which address was actually dialed.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createNetServer } from "node:net";
import { connect as tlsConnect, createServer as createTlsServer } from "node:tls";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import dns from "node:dns";
import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import {
  _setHostResolverForTests,
  assertPublicHost,
  installFetchGuard,
  isBlockedAddress,
  pinnedLookup,
} from "./ssrf-guard";
import { tools as netTools } from "./net";
import { guardPage, openGuardedBrowser } from "./render";

const PUBLIC = "203.0.113.10";
const SECRET_HOSTS = ["127.0.0.1", "::1", "169.254.169.254", "10.1.2.3", "192.168.0.5", "172.16.0.5", "fd00::1"];

type HitServer = { hits: number; close: () => Promise<void> };

const hits = new Map<string, HitServer>();
let port = 0;
let scanPort = 0;
let origLookup: typeof dns.lookup;
const closers: Array<() => Promise<void>> = [];

function strictResolver(): Promise<never> {
  return Promise.reject(new Error("unexpected DNS lookup"));
}

function answer(address: string, options?: { all?: boolean }) {
  const rec = { address, family: isIPFamily(address) };
  return options?.all ? [rec] : rec;
}

function isIPFamily(address: string): 4 | 6 {
  return address.includes(":") ? 6 : 4;
}

async function rejects(run: () => Promise<unknown>, pattern: RegExp): Promise<void> {
  try {
    await run();
  } catch (err) {
    expect(String((err as Error).message)).toMatch(pattern);
    return;
  }
  throw new Error("expected the call to throw");
}

async function canBind(host: string): Promise<boolean> {
  const server = createNetServer();
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, host, () => resolve());
    });
    return true;
  } catch {
    return false;
  } finally {
    if (server.listening) await new Promise((resolve) => server.close(() => resolve(null)));
  }
}

async function ensureHost(host: string): Promise<void> {
  if (await canBind(host)) return;
  const prefix = host.includes(":") ? "128" : "32";
  spawnSync("sudo", ["ip", "addr", "add", `${host}/${prefix}`, "dev", "lo"], { stdio: "ignore" });
  if (!(await canBind(host))) throw new Error(`could not bind ${host}`);
}

function shutdown(server: { close: (cb: () => void) => void; closeAllConnections?: () => void }): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, 250);
    server.closeAllConnections?.();
    server.close(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function listenHttp(host: string, wanted: number, handler: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createHttpServer(handler);
  return new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(wanted, host, () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("no port"));
        return;
      }
      closers.push(() => shutdown(server));
      resolve(addr.port);
    });
  });
}

beforeAll(async () => {
  origLookup = dns.lookup;
  // A second, system-level lookup of the rebind name returns loopback. The guard
  // must not consult this; it has to dial the address from its own check.
  dns.lookup = ((hostname: string, options: unknown, callback?: unknown) => {
    let opts = options as { all?: boolean };
    let cb = callback as (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void;
    if (typeof options === "function") {
      cb = options as typeof cb;
      opts = {};
    }
    const name = String(hostname).replace(/\.$/, "").toLowerCase();
    if (name === "rebind.test" || name === "loopback.test") {
      const address = "127.0.0.1";
      if (opts?.all) cb(null, [{ address, family: 4 }]);
      else cb(null, address, 4);
      return;
    }
    // dns.lookup is overloaded, so .call is typed from the 2-arg form. The
    // saved function still accepts (hostname, options, callback) at runtime.
    const passthrough = origLookup as (
      this: typeof dns,
      hostname: string,
      options: unknown,
      callback: unknown,
    ) => void;
    return passthrough.call(dns, hostname, options, callback);
  }) as typeof dns.lookup;

  for (const host of [PUBLIC, ...SECRET_HOSTS]) await ensureHost(host);

  const probe = createNetServer();
  port = await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const addr = probe.address();
      probe.close(() => resolve(typeof addr === "object" && addr ? addr.port : 0));
    });
  });

  const record = (host: string) => (req: IncomingMessage, res: ServerResponse) => {
    const row = hits.get(host);
    if (row) row.hits++;
    res.end("rebound");
  };
  for (const host of SECRET_HOSTS) {
    await listenHttp(host, port, record(host));
    hits.set(host, { hits: 0, close: async () => {} });
  }

  const publicServer = createHttpServer((req, res) => {
    if (req.url === "/redir") {
      res.writeHead(302, { location: `http://127.0.0.1:${port}/secret` });
      res.end();
      return;
    }
    if (req.url === "/redir-meta") {
      res.writeHead(302, { location: `http://169.254.169.254:${port}/latest/meta-data/` });
      res.end();
      return;
    }
    if (req.url === "/redir-v6") {
      res.writeHead(302, { location: `http://[::1]:${port}/` });
      res.end();
      return;
    }
    if (req.url === "/redir-dec") {
      res.writeHead(302, { location: `http://2130706433:${port}/x` });
      res.end();
      return;
    }
    if (req.url === "/redir-name") {
      res.writeHead(302, { location: `http://loopback.test:${port}/x` });
      res.end();
      return;
    }
    if (req.url === "/page") {
      const imgs = [
        `http://127.0.0.1:${port}/secret`,
        `http://169.254.169.254:${port}/latest/meta-data/`,
        `http://[::1]:${port}/v6`,
        `http://10.1.2.3:${port}/rfc`,
        `http://192.168.0.5:${port}/rfc`,
        `http://172.16.0.5:${port}/rfc`,
        `http://2130706433:${port}/dec`,
        `http://[fd00::1]:${port}/ula`,
        `http://[::ffff:7f00:1]:${port}/mapped`,
        `http://[::ffff:127.0.0.1]:${port}/mapped`,
      ];
      res.setHeader("content-type", "text/html");
      res.end(`<!doctype html><title>pinned</title>${imgs.map((src) => `<img src="${src}">`).join("")}`);
      return;
    }
    res.end("pinned");
  });
  publicServer.on("upgrade", (req, socket) => {
    const key = String(req.headers["sec-websocket-key"] ?? "");
    const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n");
  });
  await new Promise<void>((resolve, reject) => {
    publicServer.once("error", reject);
    publicServer.listen(port, PUBLIC, () => {
      closers.push(() => shutdown(publicServer));
      resolve();
    });
  });

  const scan = createHttpServer((_req, res) => res.end("scan"));
  await new Promise<void>((resolve, reject) => {
    scan.once("error", reject);
    scan.listen(0, PUBLIC, () => {
      const addr = scan.address();
      scanPort = typeof addr === "object" && addr ? addr.port : 0;
      closers.push(() => shutdown(scan));
      resolve();
    });
  });

  installFetchGuard();
  _setHostResolverForTests(strictResolver);
});

afterEach(() => {
  _setHostResolverForTests(strictResolver);
});

afterAll(async () => {
  dns.lookup = origLookup;
  _setHostResolverForTests(null);
  for (const close of closers) await close();
}, 10_000);

function totalHits(): number {
  let n = 0;
  for (const row of hits.values()) n += row.hits;
  return n;
}

function integrationResolver(hostname: string, options?: { all?: boolean }) {
  if (hostname === "rebind.test") return Promise.resolve(answer(PUBLIC, options));
  if (hostname === "loopback.test" || hostname === "127.0.0.1.nip.io") return Promise.resolve(answer("127.0.0.1", options));
  return strictResolver();
}

test("blocks loopback, RFC1918, link-local, and alternate IPv4 spellings", async () => {
  const blocked = [
    "127.0.0.1", "127.0.0.2", "127.255.255.254", "10.0.0.1", "10.255.255.255",
    "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "169.254.0.1",
    "0.0.0.0", "100.64.0.1", "100.127.255.255", "224.0.0.1", "240.0.0.1", "255.255.255.255",
    "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "0", "0x7f.0.0.1",
    "[127.0.0.1]",
  ];
  for (const host of blocked) {
    await rejects(() => assertPublicHost(host), /Refusing to connect/);
  }
  const allowed = ["8.8.8.8", "1.1.1.1", "172.15.5.5", "172.32.0.1", "100.63.255.255", "100.128.0.1", "11.0.0.1", "169.253.1.1", PUBLIC];
  for (const host of allowed) {
    expect(isBlockedAddress(host)).toBe(false);
    expect(await assertPublicHost(host)).toEqual([host]);
  }
});

test("blocks IPv6 loopback, ULA, link-local, and IPv4-mapped private addresses", async () => {
  const blocked = [
    "::1", "::", "fd00::1", "fc00::1", "fe80::1", "fec0::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:192.168.0.1", "::ffff:a9fe:a9fe",
    "::ffff:10.1.2.3", "0:0:0:0:0:ffff:127.0.0.1", "::7f00:1",
    "2002:7f00:1::", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2001:0::1",
    "[::1]", "[::ffff:127.0.0.1]",
  ];
  for (const host of blocked) {
    await rejects(() => assertPublicHost(host), /Refusing to connect/);
  }
  const allowed = ["2001:4860:4860::8888", "::ffff:8.8.8.8", "2002:0808:0808::", "64:ff9b::808:808"];
  for (const host of allowed) {
    expect(isBlockedAddress(host)).toBe(false);
    const got = await assertPublicHost(host);
    expect(got.length).toBe(1);
    expect(isBlockedAddress(got[0])).toBe(false);
  }
});

test("blocks local-only names without resolving them", async () => {
  for (const host of ["localhost", "LOCALHOST", "foo.localhost", "printer.local", "localhost.localdomain", "metadata.google.internal", "x.internal"]) {
    await rejects(() => assertPublicHost(host), /internal host/);
  }
});

test("refuses names that resolve to a private address, including a mixed answer", async () => {
  _setHostResolverForTests(async (hostname, options) => {
    if (hostname === "loopback.test") return answer("127.0.0.1", options);
    if (hostname === "split.test") {
      return [
        { address: PUBLIC, family: 4 },
        { address: "10.1.1.1", family: 4 },
      ];
    }
    throw new Error(`unexpected ${hostname}`);
  });
  await rejects(() => assertPublicHost("loopback.test"), /10\.|127\.0\.0\.1|private/);
  await rejects(() => assertPublicHost("127.0.0.1.nip.io"), /private|could not resolve|internal/);
  _setHostResolverForTests(async () => [{ address: PUBLIC, family: 4 }, { address: "192.168.0.9", family: 4 }]);
  await rejects(() => assertPublicHost("split.test"), /192\.168\.0\.9/);
});

test("fails closed when DNS lookup fails", async () => {
  _setHostResolverForTests(async () => {
    throw Object.assign(new Error("getaddrinfo ENOTFOUND missing.test"), { code: "ENOTFOUND" });
  });
  await rejects(() => assertPublicHost("missing.test"), /could not resolve/);
  _setHostResolverForTests(async () => []);
  await rejects(() => assertPublicHost("empty.test"), /could not resolve/);
});

test("fetch allows the pinned public address and blocks literals", async () => {
  const ok = await fetch(`http://${PUBLIC}:${port}/mark`);
  expect(await ok.text()).toBe("pinned");
  const before = totalHits();
  for (const url of [
    `http://127.0.0.1:${port}/secret`,
    `http://127.1:${port}/secret`,
    `http://2130706433:${port}/secret`,
    `http://0x7f000001:${port}/secret`,
    `http://[::1]:${port}/secret`,
    `http://[::ffff:127.0.0.1]:${port}/secret`,
    `http://[::ffff:7f00:1]:${port}/secret`,
    `http://169.254.169.254:${port}/latest/meta-data/`,
    `http://10.1.2.3:${port}/rfc`,
    `http://192.168.0.5:${port}/rfc`,
    `http://172.16.0.5:${port}/rfc`,
    `http://[fd00::1]:${port}/ula`,
    "http://localhost/secret",
    "file:///etc/passwd",
  ]) {
    await rejects(() => fetch(url), /Refusing to connect|unsupported URL scheme/);
  }
  expect(totalHits()).toBe(before);
});

test("fetch follows public redirects and refuses hops onto private addresses", async () => {
  _setHostResolverForTests(integrationResolver);
  const before = totalHits();
  await rejects(() => fetch(`http://${PUBLIC}:${port}/redir`), /127\.0\.0\.1/);
  await rejects(() => fetch(`http://${PUBLIC}:${port}/redir-meta`), /169\.254\.169\.254/);
  await rejects(() => fetch(`http://${PUBLIC}:${port}/redir-v6`), /::1/);
  await rejects(() => fetch(`http://${PUBLIC}:${port}/redir-dec`), /127\.0\.0\.1|2130706433/);
  await rejects(() => fetch(`http://${PUBLIC}:${port}/redir-name`), /127\.0\.0\.1|loopback\.test/);
  const manual = await fetch(`http://${PUBLIC}:${port}/redir`, { redirect: "manual" });
  expect(manual.status).toBe(302);
  expect(manual.headers.get("location")).toContain("127.0.0.1");
  expect(totalHits()).toBe(before);
});

test("pins the connection to the first resolved address when DNS rebinds", async () => {
  let calls = 0;
  _setHostResolverForTests(async (hostname, options) => {
    if (hostname !== "rebind.test") throw new Error(`unexpected ${hostname}`);
    calls++;
    // Later lookups are the rebind. The dial must keep the first answer.
    return answer(calls === 1 ? PUBLIC : "127.0.0.1", options);
  });
  const before = hits.get("127.0.0.1")!.hits;
  const res = await fetch(`http://rebind.test:${port}/mark`);
  expect(await res.text()).toBe("pinned");
  expect(hits.get("127.0.0.1")!.hits).toBe(before);
  expect(calls).toBe(1);
});

test("port scan and WebSocket dial the pinned address, not the rebound one", async () => {
  _setHostResolverForTests(integrationResolver);
  const scan = await netTools.check_open_ports.run({ host: "rebind.test", ports: [scanPort, port] });
  expect(scan.open).toContain(scanPort);
  const before = hits.get("127.0.0.1")!.hits;
  const ws = await netTools.websocket_endpoint_check.run({ url: `ws://rebind.test:${port}/socket` });
  expect(ws).toMatchObject({ connected: true });
  expect(hits.get("127.0.0.1")!.hits).toBe(before);
  await rejects(() => netTools.check_open_ports.run({ host: "127.0.0.1", ports: [port] }), /Refusing to connect/);
  await rejects(() => netTools.websocket_endpoint_check.run({ url: `ws://127.0.0.1:${port}/` }), /Refusing to connect/);
});

test("tls.connect lookup stays on the pinned address", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ssrf-"));
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  const generated = spawnSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", certPath,
    "-days", "1", "-nodes", "-subj", "/CN=rebind.test",
  ], { stdio: "ignore" });
  expect(generated.status).toBe(0);
  const server = createTlsServer({
    key: readFileSync(keyPath, "utf8"),
    cert: readFileSync(certPath, "utf8"),
  });
  const tlsPort = await new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, PUBLIC, () => {
      const addr = server.address();
      resolve(typeof addr === "object" && addr ? addr.port : 0);
    });
  });
  closers.push(() => shutdown(server));
  _setHostResolverForTests(integrationResolver);
  const addresses = await assertPublicHost("rebind.test");
  expect(addresses).toEqual([PUBLIC]);
  const remote = await new Promise<string>((resolve, reject) => {
    const socket = tlsConnect({
      host: "rebind.test",
      port: tlsPort,
      servername: "rebind.test",
      rejectUnauthorized: false,
      lookup: pinnedLookup(addresses),
    }, () => {
      const address = socket.remoteAddress ?? "";
      socket.end();
      resolve(address);
    });
    socket.once("error", reject);
  });
  expect(remote).toBe(PUBLIC);
});

test("headless Chrome blocks private navigations and subresources", async () => {
  _setHostResolverForTests(integrationResolver);
  const browser = await openGuardedBrowser();
  try {
    const plain = await browser.newPage();
    await plain.goto(`http://rebind.test:${port}/mark`, { waitUntil: "domcontentloaded", timeout: 15_000 });
    expect(await plain.evaluate(() => document.body.textContent)).toContain("pinned");

    const before = totalHits();
    await plain.goto(`http://127.0.0.1:${port}/secret`, { timeout: 8_000 }).catch(() => {});
    await plain.goto(`http://[::1]:${port}/v6`, { timeout: 8_000 }).catch(() => {});
    await plain.goto(`http://169.254.169.254:${port}/latest/meta-data/`, { timeout: 8_000 }).catch(() => {});
    await plain.goto(`http://${PUBLIC}:${port}/redir`, { timeout: 8_000 }).catch(() => {});
    expect(totalHits()).toBe(before);

    const guarded = await browser.newPage();
    const blocked: string[] = [];
    await guardPage(guarded, blocked);
    await guarded.goto(`http://${PUBLIC}:${port}/page`, { waitUntil: "domcontentloaded", timeout: 15_000 });
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(await guarded.title()).toBe("pinned");
    expect(totalHits()).toBe(before);
    expect(blocked.join("\n")).toMatch(/127\.0\.0\.1/);
    expect(blocked.join("\n")).toMatch(/169\.254\.169\.254/);
    expect(blocked.join("\n")).toMatch(/::1|\[::1\]/);
  } finally {
    await browser.close().catch(() => {});
  }
}, 60_000);
