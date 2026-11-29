import { afterEach, expect, test } from "bun:test";
import {
  ALLOWED_FACILITATOR_ORIGIN,
  allowedFacilitatorOrigin,
  assertPublicHost,
  installFetchGuard,
} from "./ssrf-guard";

const realFetch = globalThis.fetch;
let fetched: string[];

function stubFetch(handler?: (url: string) => Response) {
  fetched = [];
  globalThis.fetch = (async (input: any) => {
    const url = typeof input === "string" ? input : String(input);
    fetched.push(url);
    if (handler) return handler(url);
    return new Response("ok", { status: 200 });
  }) as typeof fetch;
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

test("allowedFacilitatorOrigin only accepts the exact loopback origin", () => {
  expect(ALLOWED_FACILITATOR_ORIGIN).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3459")).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3459/")).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3459/supported")).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3458")).toBeNull();
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3460")).toBeNull();
  expect(allowedFacilitatorOrigin("http://127.0.0.1")).toBeNull();
  expect(allowedFacilitatorOrigin("http://localhost:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("http://[::1]:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("https://127.0.0.1:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("https://facilitator.xpay.sh")).toBeNull();
  expect(allowedFacilitatorOrigin(undefined)).toBeNull();
});

test("fetch to the configured facilitator origin is allowed", async () => {
  stubFetch();
  installFetchGuard("http://127.0.0.1:3459");
  const res = await fetch("http://127.0.0.1:3459/supported");
  expect(res.status).toBe(200);
  expect(fetched).toEqual(["http://127.0.0.1:3459/supported"]);
});

test("fetch to 127.0.0.1 on another port is blocked", async () => {
  stubFetch();
  installFetchGuard("http://127.0.0.1:3459");
  await expect(fetch("http://127.0.0.1:3458/")).rejects.toThrow(/private\/internal address/);
  await expect(fetch("http://127.0.0.1:3460/")).rejects.toThrow(/private\/internal address/);
  await expect(fetch("http://127.0.0.1/")).rejects.toThrow(/private\/internal address/);
  expect(fetched).toEqual([]);
});

test("localhost and ::1 stay blocked even with the facilitator configured", async () => {
  stubFetch();
  installFetchGuard("http://127.0.0.1:3459");
  await expect(fetch("http://localhost:3459/")).rejects.toThrow(/internal host/);
  await expect(fetch("http://[::1]:3459/")).rejects.toThrow(/private\/internal address/);
  expect(fetched).toEqual([]);
});

test("when the facilitator URL is not the loopback origin, 127.0.0.1:3459 is blocked", async () => {
  stubFetch();
  installFetchGuard("https://facilitator.xpay.sh");
  await expect(fetch("http://127.0.0.1:3459/supported")).rejects.toThrow(/private\/internal address/);
  expect(fetched).toEqual([]);
});

test("redirect from the facilitator origin to another loopback port is blocked", async () => {
  stubFetch((url) => {
    if (url.startsWith("http://127.0.0.1:3459")) {
      return new Response(null, {
        status: 302,
        headers: { location: "http://127.0.0.1:3458/secret" },
      });
    }
    return new Response("leaked", { status: 200 });
  });
  installFetchGuard("http://127.0.0.1:3459");
  await expect(fetch("http://127.0.0.1:3459/redirect")).rejects.toThrow(/private\/internal address/);
  expect(fetched).toEqual(["http://127.0.0.1:3459/redirect"]);
});

test("assertPublicHost still rejects 127.0.0.1", async () => {
  await expect(assertPublicHost("127.0.0.1")).rejects.toThrow(/private\/internal address/);
});
