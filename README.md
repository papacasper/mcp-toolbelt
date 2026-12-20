# mcp-toolbelt

Public MCP server behind `https://papacasper.com/mcp/` (Streamable HTTP). 39 DNS, SEO, SSL,
security, WHOIS, mail, AI-readiness, rendering, validation, and conversion tools for AI agents. `initialize` and `tools/list` are open; `tools/call`
is paid one of two ways:

[![MCP Toolbelt - Listed on Claude AI Directory](https://www.claudeai.directory/badge/mcp-toolbelt)](https://www.claudeai.directory/launches/mcp-toolbelt)
[![mcp-toolbelt MCP connector](https://glama.ai/mcp/connectors/com.papacasper/mcp-toolbelt/badges/score.svg)](https://glama.ai/mcp/connectors/com.papacasper/mcp-toolbelt)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-papacasper-mcp-toolbelt-112b69fa/badge.svg)](https://www.tensorblock.co/mcp/servers/github-papacasper-mcp-toolbelt-112b69fa)


## Payment options

1. **Card-paid API key** (via Polar) - for Claude, Cursor, and any MCP client that can send a header.
   Send `Authorization: Bearer mcptb_...` (or `x-api-key: mcptb_...`).
   Each call uses its normal price in credits (cheap tools 1 credit, `domain_report` 25).
   - $5/month, 1,000 credits - https://buy.polar.sh/polar_cl_nunCVJluXu1grv4h2pt5NB1Derzkdiw6s3qYU3iS1Ae
   - $10/month, 2,200 credits - https://buy.polar.sh/polar_cl_oyA1KU8zYS8atnmoKtZTbhUZbuAt4zcauOmUc07NXBZ
   - $15/month, 3,500 credits - https://buy.polar.sh/polar_cl_uJQLZgUQxMloe4NbK5UqgGAdGkF7pEN4JRxKZ0WYAOl
   - $20/month, 5,000 credits - https://buy.polar.sh/polar_cl_R3x91fcShKWDRdbqMii4ojJjap8ANfRZG3xIw38poeh
   - $25/month, 7,000 credits - https://buy.polar.sh/polar_cl_G388deH07nYgqR78jdNgh9wEVm74xNf5VgaQI05abPc
   - $30/month, 10,000 credits - https://buy.polar.sh/polar_cl_K7EQzxExXXKxuiG8vKs3sHMeEXBVMtIaKqRUj2l622q

   The key is emailed right after checkout. When a key runs out of credits or its subscription
   ends, calls fall back to x402. Docs: https://papacasper.com/mcp-docs#api-key
2. **x402 pay-per-call** - USDC on Base, no account or API key needed. An unpaid call returns
   HTTP 402 with the x402 payment requirements.

## Discovery documents

`scripts/gen-discovery.ts` generates `openapi.json` and `.well-known/x402` from the live tool
registry (`src/tools`) and writes them into `../site/public/`, since discovery crawlers probe the
domain root (`papacasper.com/openapi.json`), not `/mcp/`. Re-run it and redeploy the site
(`~/dev/papacasper/site`, `./scripts/deploy.sh`) whenever a tool is added, removed, or repriced:

```
bun run scripts/gen-discovery.ts
```

## x402 protocol

Payments run on x402 v2 via `@x402/hono`, facilitated by `https://facilitator.xpay.sh`
(zero fees, gas-sponsored, no API key) on Base mainnet (`eip155:8453`). Configured through
`X402_FACILITATOR_URL` and `X402_NETWORK` env vars.

## Binary outputs (screenshots, PDFs, images)

`website_screenshot`, `html_to_pdf`, and `image_resize` write their output to `.files/` (gitignored)
and return a short-lived URL, `https://papacasper.com/mcp/files/<random>.<ext>`, valid for 1 hour,
plus byte size and SHA-256. Pass `includeBase64: true` to get the bytes inline (capped at 3 MB).
Rendering uses `chrome-headless-shell` (installed with `bunx @puppeteer/browsers install
chrome-headless-shell@stable --path ~/.cache/puppeteer`, or set `CHROME_PATH`), max 2 concurrent
renders, and every browser request is checked by `src/tools/ssrf-guard.ts`, the same
private-address guard as `fetch`. See `SECURITY.md`.
