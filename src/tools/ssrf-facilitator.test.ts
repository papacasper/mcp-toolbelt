import { expect, test } from "bun:test";
import { ALLOWED_FACILITATOR_ORIGIN, allowedFacilitatorOrigin } from "./ssrf-guard";

// Local-only deployment allowance: our own x402 facilitator at exactly http://127.0.0.1:3459.
test("allowedFacilitatorOrigin only accepts the exact loopback origin", () => {
  expect(ALLOWED_FACILITATOR_ORIGIN).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3459")).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3459/supported")).toBe("http://127.0.0.1:3459");
  expect(allowedFacilitatorOrigin("http://127.0.0.1:3458")).toBeNull();
  expect(allowedFacilitatorOrigin("http://127.0.0.1")).toBeNull();
  expect(allowedFacilitatorOrigin("http://localhost:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("http://[::1]:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("https://127.0.0.1:3459")).toBeNull();
  expect(allowedFacilitatorOrigin("https://facilitator.xpay.sh")).toBeNull();
  expect(allowedFacilitatorOrigin(undefined)).toBeNull();
});
