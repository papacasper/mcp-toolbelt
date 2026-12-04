# Security

Outbound requests are restricted by `src/tools/ssrf-guard.ts`. That module is the check for every URL fetch, raw TCP/TLS connection, SMTP probe, WHOIS query, WebSocket handshake, and headless Chrome navigation or subresource.

## Environment variables

The process reads these names. Values are supplied by the host environment and are not stored in this repository.

- `PORT`
- `HOME`
- `MCP_API_KEY`
- `APIKEYS_DB_PATH`
- `METRICS_DB_PATH`
- `TOOLBELT_FILES_DIR`
- `X402_PAY_TO`
- `X402_PRICE`
- `X402_NETWORK`
- `X402_FACILITATOR_URL`
- `X402_PUBLIC_BASE_URL`
- `GITHUB_TOKEN`
- `GOOGLE_PAGESPEED_API_KEY`
- `GOOGLE_SAFE_BROWSING_API_KEY`
- `CHROME_PATH`

## Process spawning

The only child process is headless Chrome (`chrome-headless-shell`), started by `puppeteer-core` for `website_screenshot` and `html_to_pdf`. The executable is `CHROME_PATH` when that file exists, otherwise the copy under the Puppeteer cache in `HOME`. The browser is closed, and the process killed, when the render finishes or times out. No other tool shells out.

## Short-lived files

`website_screenshot`, `html_to_pdf`, and `image_resize` write their bytes under `.files/` (gitignored), or under `TOOLBELT_FILES_DIR` when that is set. Names are unguessable. Files expire after one hour and are removed when the directory is cleaned up. `GET /files/:name` serves a matching unexpired file with `X-Content-Type-Options: nosniff` and a locked-down `Content-Security-Policy`.

## URL fetching

`installFetchGuard()` wraps `fetch`. Each request, and each redirect hop, has to pass `assertPublicHost` before a connection is opened.

The check refuses:

- loopback (`127.0.0.0/8`, `localhost`, `*.localhost`, `::1`, `::`)
- RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- link-local (`169.254.0.0/16`, including `169.254.169.254`, and IPv6 `fe80::/10`)
- IPv6 unique local (`fc00::/7`) and IPv4-mapped forms of the private IPv4 ranges (`::ffff:127.0.0.1`, `::ffff:7f00:1`, and the other mapped shapes)
- other non-global ranges (unspecified, CGNAT, multicast, reserved) and names that only exist on a local network (`*.local`, `*.internal`)
- alternate spellings of those addresses, such as decimal, octal, and hex IPv4 literals

A name is resolved once. The socket connects to the addresses from that lookup and does not look the name up again, so a DNS rebind cannot move the connection onto a private address after the check. If resolution fails, the connection is refused.

Headless Chrome uses a local proxy from the same module (`chromeLaunchSecurityArgs`). Navigations, redirects, and subresources, including ones started by the page, go through that proxy. Loopback is not excluded from the proxy, and QUIC is disabled so it cannot bypass the proxy. WebRTC is not allowed to open a non-proxied UDP socket. The page also aborts a request that fails the same host check.

## Reporting a vulnerability

Report security issues privately through GitHub Security Advisories:

https://github.com/papacasper/mcp-toolbelt/security/advisories/new

Do not open a public issue for a vulnerability.
