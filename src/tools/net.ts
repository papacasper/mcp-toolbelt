import { connect as tlsConnect } from "node:tls";
import { connect as netConnect } from "node:net";
import { promises as dnsPromises } from "node:dns";
import { mapWithConcurrency } from "./shared";
import { assertPublicHost, pinnedLookup, pinnedProxyUrl } from "./ssrf-guard";
import { cymruAsnLookup } from "./dns";

function checkCertExpiry(hostname: string, port: number, lookup: ReturnType<typeof pinnedLookup>, timeoutMs = 8000): Promise<{
  // X.509 CN may repeat, so Node types it as string | string[]. The value is returned as read.
  subject: string | string[];
  issuer: string | string[];
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  expired: boolean;
}> {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect(
      { host: hostname, port, servername: hostname, timeout: timeoutMs, lookup },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || !cert.valid_to) {
            reject(new Error("No certificate presented"));
            return;
          }
          const validTo = new Date(cert.valid_to);
          const daysRemaining = Math.ceil((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
          resolve({
            subject: cert.subject?.CN ?? hostname,
            issuer: cert.issuer?.CN ?? "unknown",
            validFrom: new Date(cert.valid_from).toISOString(),
            validTo: validTo.toISOString(),
            daysRemaining,
            expired: daysRemaining < 0,
          });
        } catch (e) {
          reject(e);
        }
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error(`Connection to ${hostname}:${port} timed out`));
    });
    socket.on("error", reject);
  });
}

const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 27017];

function checkPort(host: string, port: number, lookup: ReturnType<typeof pinnedLookup>, timeoutMs = 2500): Promise<{ port: number; state: "open" | "closed" | "filtered" }> {
  return new Promise((resolve) => {
    const socket = netConnect({ host, port, timeout: timeoutMs, lookup });
    const finish = (state: "open" | "closed" | "filtered") => {
      socket.destroy();
      resolve({ port, state });
    };
    socket.on("connect", () => finish("open"));
    socket.on("timeout", () => finish("filtered"));
    socket.on("error", (err: any) => finish(err?.code === "ECONNREFUSED" ? "closed" : "filtered"));
  });
}

async function scanPorts(host: string, ports: number[], lookup: ReturnType<typeof pinnedLookup>, timeoutMs = 2500) {
  const results = await mapWithConcurrency(ports, 20, (port) => checkPort(host, port, lookup, timeoutMs));
  results.sort((a, b) => a.port - b.port);
  return {
    host,
    portsScanned: results.length,
    open: results.filter((r) => r.state === "open").map((r) => r.port),
    closed: results.filter((r) => r.state === "closed").map((r) => r.port),
    filtered: results.filter((r) => r.state === "filtered").map((r) => r.port),
    results,
  };
}

export const tools = {
  ssl_cert_check: {
    price: "$0.01",
    description: "Connect to a host over TLS and report its certificate's expiry date, days remaining, issuer, and subject. Fast facts only — for a full graded TLS assessment (protocols, ciphers, vulnerabilities) use ssl_labs_grade instead.",
    inputSchema: {
      type: "object",
      properties: {
        hostname: { type: "string", description: "Hostname to check, e.g. papacasper.com (no scheme/path)" },
        port: { type: "number", description: "TLS port to connect to (default 443)" },
      },
      required: ["hostname"],
    },
    async run({ hostname, port }: { hostname: string; port?: number }) {
      const cleanHost = hostname.replace(/^https?:\/\//, "").split("/")[0];
      const addresses = await assertPublicHost(cleanHost);
      const result = await checkCertExpiry(cleanHost, port ?? 443, pinnedLookup(addresses));
      return { hostname: cleanHost, port: port ?? 443, ...result };
    },
  },

  check_open_ports: {
    price: "$0.01",
    description:
      "TCP-connect scan a host for open ports, plus network intel on the host's resolved IPs (ASN, network owner, BGP prefix, country — via Team Cymru). Defaults to a list of ~20 common service ports (SSH, HTTP/S, mail, DBs, etc.) if none are given. For checking your own infrastructure's exposure — capped at 100 ports per call.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Hostname or IP to scan (no scheme)" },
        ports: {
          type: "array",
          items: { type: "number" },
          description: "Specific ports to check. Defaults to a common-ports list. Max 100 ports per call.",
        },
      },
      required: ["host"],
    },
    async run({ host, ports }: { host: string; ports?: number[] }) {
      const cleanHost = host.replace(/^https?:\/\//, "").split("/")[0];
      const addresses = await assertPublicHost(cleanHost);
      const lookup = pinnedLookup(addresses);
      const list = (ports?.length ? ports : COMMON_PORTS)
        .filter((p) => Number.isInteger(p) && p > 0 && p <= 65535)
        .slice(0, 100);
      const scan = await scanPorts(cleanHost, list, lookup);

      let ips: string[] = [];
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost)) ips = [cleanHost];
      else {
        try {
          ips = await dnsPromises.resolve4(cleanHost);
        } catch {
          ips = [];
        }
      }
      const network = await mapWithConcurrency(ips.slice(0, 4), 4, async (ip) => {
        const asn = await cymruAsnLookup(ip).catch(() => null);
        return { ip, ...(asn ?? { asn: null }) };
      });

      return { ...scan, network };
    },
  },

  websocket_endpoint_check: {
    price: "$0.01",
    description:
      "Test a WebSocket endpoint (ws:// or wss://): attempts the handshake, reports success/failure, time-to-open in ms, and close code/reason. Useful for verifying a WebSocket server is reachable and completes its upgrade handshake before you wire real traffic to it.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "WebSocket URL to test, e.g. wss://example.com/socket" },
      },
      required: ["url"],
    },
    async run({ url }: { url: string }) {
      if (!/^wss?:\/\//i.test(url)) {
        return { url, connected: false, error: "URL must start with ws:// or wss://" };
      }
      const wsHost = new URL(url).hostname;
      const addresses = await assertPublicHost(wsHost);
      // Bun's WebSocket accepts a proxy option. The proxy dials the pinned addresses.
      const proxy = await pinnedProxyUrl(wsHost, addresses);
      const start = Date.now();
      return new Promise((resolve) => {
        let settled = false;
        const ws = new (WebSocket as any)(url, { proxy });
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          try {
            ws.close();
          } catch {}
          resolve({ url, connected: false, error: "Handshake timed out after 8000ms" });
        }, 8000);

        ws.addEventListener("open", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          const timeToOpenMs = Date.now() - start;
          ws.close(1000, "check complete");
          resolve({ url, connected: true, timeToOpenMs });
        });

        ws.addEventListener("close", (event: any) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({
            url,
            connected: false,
            timeToOpenMs: Date.now() - start,
            closeCode: event?.code ?? null,
            closeReason: event?.reason || null,
          });
        });

        ws.addEventListener("error", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try {
            ws.close();
          } catch {}
          resolve({ url, connected: false, timeToOpenMs: Date.now() - start, error: "Connection error during handshake" });
        });
      });
    },
  },
};

export type ToolName = keyof typeof tools;
