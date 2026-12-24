# Architecture — plzbot.me fingerprinting engine

## Repository state at start

Empty directory, no existing stack. This document records the stack chosen and why, so the
decision doesn't need to be re-litigated later.

## Stack decisions

| Concern | Choice | Why |
|---|---|---|
| Runtime | Node.js (>=20, developed on 25) | Needed for raw TCP/TLS socket access (JA3/JA4), native HTTP/2, and to share TypeScript types between server and browser collector. |
| Language | TypeScript, strict mode | Canonical schema is the spine of this project; a shared `.ts` types module imported by both the server and the client bundle keeps them from drifting apart. |
| HTTP layer | Node `http2` compat API (`createSecureServer({ allowHTTP1: true })`) wrapping Express 4 | Express gives routing/middleware ergonomics; the http2 compat server gives real ALPN negotiation and HTTP/2 framing for browsers and curl `--http2`, while still serving HTTP/1.1 clients (most `curl`, `requests`) over the same port. |
| TLS ClientHello capture | Hand-rolled raw-socket interceptor (`src/server/tls-capture/`) | Node's `tls` module terminates and parses the handshake internally and does not expose the raw ClientHello bytes through any public API. JA3/JA4 require the *raw, unparsed* cipher/extension list in wire order, so we peek the first TLS record off the raw `net.Socket` before Node's TLS engine consumes it, parse it ourselves, then hand the (rewound) socket to the real TLS server. See `docs/TLS_CAPTURE.md`. |
| Client bundle | esbuild, no framework, plain TS → single IIFE script | The collector must run automatically on load with no dependencies that could themselves become a fingerprinting confound (e.g. a framework's own feature probing). Kept dependency-free by design. |
| Tests | Vitest + Supertest | Vitest runs native TS/ESM without a separate build step; Supertest drives the Express app in-process for HTTP-level assertions. Non-Node clients (curl, Python `requests`) are exercised via real subprocess calls against a running server in integration tests, not mocked. |
| Persistence | Optional Postgres (`pg`) | Off unless `PLZBOT_DATABASE_URL` is set. Stores each distinct `Fingerprint` document once as jsonb, plus a small row per visit; see "Stored fingerprints" below. |

## Signal availability by environment

This matters because the spec requires never claiming to observe something we can't.

| Signal group | Available in local dev (this repo, self-signed TLS, direct connection) | Notes |
|---|---|---|
| HTTP method/target/version/headers | Yes | Directly from the request. |
| Header order | Yes (HTTP/1.1 and HTTP/2) | Node's `rawHeaders` preserves wire order for HTTP/1.1 and, verified empirically, HEADERS-frame order (pseudo-headers included) for HTTP/2 via the compat API. Reported as `http.header_order` plus `http2.pseudo_header_order`. |
| Client Hints (`Sec-CH-UA*`) | Yes, when the client (e.g. Chromium) sends them | We also proactively request additional high-entropy hints via `Accept-CH` / `Critical-CH` response headers, but the *first* request of a session will not yet reflect a hint the server just asked for — that's inherent to the Client Hints protocol, not a bug. |
| TCP/IP source address | Yes (loopback in dev) | `req.socket.remoteAddress`. |
| `X-Forwarded-For` / proxy headers | Structurally supported, untrusted by default | No reverse proxy sits in front of this app in dev, so these headers are parsed and reported but explicitly flagged as "untrusted, client-suppliable" unless a deployment enables a trusted-proxy allowlist (config hook provided, unset by default). |
| ASN / Geo IP | ASN: optional, offline (`PLZBOT_IP2ASN_PATH`, public-domain iptoasn.com table, no outbound calls). Geo: not available | Reported as `not_configured` when the table is absent. Reverse DNS (`network.reverse_dns`) is looked up for public client IPs with a 1.5 s bound. |
| TLS version/cipher/ALPN (post-handshake, negotiated) | Yes | Node's `tls.TLSSocket.getProtocol()`, `getCipher()`, `alpnProtocol`. |
| TLS ClientHello raw order (JA3/JA4) | Yes, self-collected | See TLS_CAPTURE.md. Only available because this app terminates TLS itself; if deployed behind a TLS-terminating load balancer/CDN, this becomes `unavailable` locally and must come from infrastructure (e.g. a header the LB injects) — the schema's `collection_method` field distinguishes `self_observed_clienthello` from `infrastructure_supplied` for exactly this reason. |
| HTTP/2 SETTINGS frame values | Yes | Node exposes negotiated settings via the http2 session (`session.remoteSettings`). |
| HTTP/2 pseudo-header order, PRIORITY, WINDOW_UPDATE | Pseudo-header order: yes. Stream weight: yes. SETTINGS frame *order*, WINDOW_UPDATE increments, stream dependency: no | Node exposes settings values and stream weight but not frame order or WINDOW_UPDATE, so the Akamai-style fingerprint (`http2.fingerprint_partial`) writes those components as `?` rather than guessing. |
| JavaScript/browser signals | Yes, once the page's collector runs | Everything under `client.*` in the schema. Not applicable to non-browser clients (curl, `requests`) — represented as `client: { status: "not_submitted" }`, not as an error. |

## Deployment modes

`src/server/runtime/config.ts` reads everything from the environment. `PLZBOT_MODE=tls`
(default) is the architecture described in this document: raw-socket front proxy, self-terminated
TLS, full ClientHello capture. `PLZBOT_MODE=http` starts a plain `http.createServer` instead,
for platforms that terminate TLS upstream: the TLS category is reported per-signal as
`unavailable` with `collectionMethod: "tls_terminated_upstream"`, and the client address comes
from `X-Forwarded-For` / a platform header **only** when `PLZBOT_TRUST_PROXY` /
`PLZBOT_CLIENT_IP_HEADER` say to (with `PLZBOT_TRUST_PROXY=N`, N trusted proxies each
append an entry, so the client is the Nth `X-Forwarded-For` entry from the right; with fewer
entries, the TCP peer; `network.client_ip` carries its provenance in
`collectionMethod`; `network.remote_ip` is always the real TCP peer). TLS mode can also run a
plain-HTTP helper (`PLZBOT_HTTP_PORT`) that serves ACME HTTP-01 challenges from a webroot and
redirects everything else to https, and it hot-reloads renewed certificate files. See
`deploy/README.md`.

## Request flow

```
TCP connection
     |
     v
net.Server 'connection'  --(peek first bytes)-->  raw ClientHello capture (JA3/JA4)
     |                                                     |
     v                                                     v
 socket rewound & handed to               TLS fingerprint observations
 http2.createSecureServer (allowHTTP1)
     |
     v
Express app
     |
     +--> server-side collectors run synchronously on every request
     |      (network, http, http2, tls, client-hints)
     |
     +--> GET /            -> serves page + <script src="/collector.js">
     +--> GET /api/v1/fingerprint          -> server-only fingerprint (works for curl, requests, etc.)
     +--> POST /api/v1/fingerprint/client  -> browser submits its collected observations,
                                               server merges with the server-side fingerprint
                                               for *that same underlying connection/session*
                                               and returns the unified document
```

**No session/cookie correlation is used.** An earlier draft of this design planned a short-lived
session cookie to stitch the initial page-load's server observations to the browser collector's
later POST. That turned out to be unnecessary complexity: server-observed signals (network,
HTTP, TLS, HTTP/2) are available on *every* request, not just the first, so
`POST /api/v1/fingerprint/client` simply runs the same server-side collectors again, fresh,
against that POST request itself, and merges the result with the client-submitted observations
in the body. Both requests come from the same browser moments apart, so the server-observed
half is effectively identical either way — collecting it twice is cheap and avoids stateful
correlation, cookies, and TTL bookkeeping entirely. The request path stays stateless: nothing
is carried between requests, and saving a fingerprint (below) is a side effect that never
affects the response.

## Module layout

```
src/
  shared/schema/          canonical types (Observation, DerivedAttribute, Assessment, Fingerprint)
                           imported by BOTH server and client bundle — the one place the schema
                           is defined.
  server/
    tls-capture/           raw ClientHello peek + JA3/JA4
    collectors/            network.ts, http.ts, http2.ts, tls.ts, clientHints.ts
                           each: (req, connectionMeta) -> Observation[]
    normalize/              raw -> normalized value helpers, kept separate from collectors
    derive/                 derived attributes computed from observation sets
                            (browserControl.ts: see docs/BROWSER_CONTROL.md)
    interpret/              signal catalog + rule engine -> Assessment[]
      catalog.ts            static per-signal educational metadata (id -> title/description/why/refs)
      rules/                 automation.ts, consistency.ts, identifiability.ts
    api/v1/                 route handlers
    mcp/                    public MCP endpoint (server.ts) and the declared-identity join
                            (declaredJoin.ts); see docs/MCP.md
    harvest/                read-only crawler harvest: verified crawler captures for the
                            public dataset; see docs/CRAWLER_HARVEST.md
    tools/                  one-off commands run by hand (redactStored.ts, harvestCrawlers.ts)
    app.ts / index.ts       Express wiring, http2 server bootstrap
  client/
    collectors/             one file per signal group, browser-side
    index.ts                 orchestrator, runs on DOMContentLoaded, POSTs to the API
public/                      static HTML/CSS shell (Phase 5); serves the built collector.js
docs/
  ARCHITECTURE.md            this file
  SCHEMA.md                  canonical schema documentation
  TLS_CAPTURE.md              JA3/JA4 raw-socket technique, tested against curl/openssl
  API.md                      endpoint reference (written alongside the API in Phase 2)
tests/
  server/                     unit tests per collector/normalizer/derive/rule
  integration/                 real HTTP requests (supertest + live server) incl. non-browser clients
```

## Security & privacy defaults (applies from Phase 2 onward)

- No session state and no cookies. Fingerprints are saved only when `PLZBOT_DATABASE_URL` is set;
  without it nothing is written anywhere (see "Stored fingerprints" below). When storage is on,
  it includes raw client IPs and nothing is ever deleted, which the public privacy line states.
- `X-Forwarded-For` and similar proxy headers are parsed and *shown*, but labeled untrusted
  unless the deployment explicitly configures a trusted proxy count/allowlist (unset by default,
  so in dev these headers — if present — are shown as "client-suppliable, unverified").
- No outbound calls to third-party IP-intelligence/geo services in the MVP; the schema reserves
  the field but the collection method is reported as `not_configured` rather than silently
  omitted, per the "never make it look like a signal was never tested" requirement.
- No credentials, auth secrets, or unrelated PII are ever collected. Secrets that arrive in a
  visitor's request are redacted at collection time; see "Secrets in visitors' requests" below.

## Secrets in visitors' requests

Code: `src/server/privacy/redact.ts`. A request can carry the visitor's own secrets: session
cookies, `Authorization` tokens, API keys, and tokens in the query string. plzbot never needs
them, so the collectors replace them with `[redacted]` before the fingerprint is built. Every
response, MCP result, stored record and admin export therefore only ever sees the redacted form.
The store redacts the whole document a second time just before saving, as a guard.
The MCP `Mcp-Session-Id` that plzbot issues is redacted the same way (its name says "session"),
and the declared-identity join keeps only its SHA-256 hash, in memory.

- **Credential headers.** `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, and
  any header whose name says it carries a key, token, secret, password, session, signature or
  HMAC (`X-Api-Key`, `X-Auth-Token`, `X-Amz-Security-Token`, `X-Csrf-Token`,
  `X-Shopify-Hmac-Sha256`, `X-Paypal-Transmission-Sig`, ...), in any casing.
  The header name and its position stay in `http.headers_raw`, so header order still counts.
  `Authorization` keeps its scheme (`Bearer [redacted]`), because the scheme says something
  about the client. `Cookie` keeps each cookie's name (`sid=[redacted]; theme=[redacted]`). A
  nameless cookie (a value sent with no `=`) is replaced whole, in `http.headers.cookie_names` too.
- **Query strings.** In `request.target`, `http.target`, the HTTP/2 `:path`, URL-valued
  headers such as `Referer`, and any other header whose value is a URL or a path with a query
  (`X-Envoy-Original-Path`, `X-Upload-Url`), every query value is replaced, except `utm_*`,
  `ref` and `source`. `;` separates parameters as `&` does. Parameter names and the path are
  kept. A bare parameter (no `=`) is kept only if it looks like a word (`?debug`); one that could
  be a token (`?7f3a9c1e...`) is replaced. Name=value pairs in a fragment (`#access_token=...`)
  are redacted the same way. `user:password@` in an absolute URL is redacted too.
- **What is not touched.** Everything else is recorded as before. The fingerprint hash does not
  change, because every redacted field is one the hash already ignores (`dedupe.ts`). Two
  exceptions, both rare: a request with a nameless cookie, and one whose `User-Agent` is a URL
  with a query, hash differently from before.
- **Data saved before this existed.** Older rows may still hold secrets. A one-off clean-up
  rewrites them in place: `fingerprint_docs.doc`, `visits.target`, and the old
  `fingerprints_legacy` table if it exists. It never deletes a row, keeps every hash, and is
  safe to run twice. It is a dry run unless you add `--apply`. Take a backup first (on Neon, a
  branch is enough), then, on the VM:

  ```sh
  docker compose exec plzbot node dist/src/server/tools/redactStored.js          # counts only
  docker compose exec plzbot node dist/src/server/tools/redactStored.js --apply  # rewrites rows
  ```

  From a checkout instead: `PLZBOT_DATABASE_URL=... npm run redact-stored -- --apply`. It uses
  the same `PLZBOT_DATABASE_URL` as the server. It is not run automatically.

## Stored fingerprints

Code: `src/server/storage/postgres.ts`. Enabled by `PLZBOT_DATABASE_URL` (or `DATABASE_URL`).

- **What is saved:** every fingerprint the server builds, tagged with a `kind`: `page_view`
  (a request for one of the public pages, `/robots.txt` or `/sitemap.xml`, listed in
  `RECORDED_PATHS` in `src/server/app.ts`, so crawlers and agents that never run JavaScript
  still leave a record; a well-behaved crawler fetches `robots.txt` first, sometimes only
  that), `api_get` (`GET /api/v1/fingerprint`) and `client_submit` (the browser's
  `POST /api/v1/fingerprint/client`). Static files and `/healthz` are not saved.
- **Identical fingerprints are stored once; every visit is kept** (`schema.ts`, `dedupe.ts`).
  Table `fingerprint_docs` holds one row per distinct fingerprint: `hash`, `first_seen`, `ja4` and
  `doc`, the full record (including `interpretation`) of the *first* visit that produced it, so its
  per-request values (that visit's Host header, IP, ports) are not meaningful for other visits.
  Table `visits` holds one small row (about 150 bytes) per request: `id` (the record's
  `fingerprintId`), `seen_at`, `kind`, `client_ip` (`inet`, raw), `hostname` (reverse DNS of the
  IP), `host` (the Host header the visitor sent; visitor-chosen, so unverified), `target`,
  `referrer` (the Referer, redacted; NULL on visits before December 2026) and `fingerprint` (the hash). Everything else is queryable through the jsonb, for example
  `doc->'request'->>'httpVersion'`. Tables are created automatically at startup.
- **What "the same fingerprint" means** (`fingerprintHash` in `dedupe.ts`): a SHA-256 over the
  JA4 and negotiated TLS protocol/cipher/ALPN, the HTTP headers and their order, the HTTP/2
  settings, Client Hints, the IP class and every browser-collected signal. It ignores what changes
  on every request without describing the client: ids and timestamps, client IP and port, the
  Host header and SNI, the request path, Referer, the HTTP/2 stream number, and the raw
  ClientHello bytes (random data, extension order). A hash that is too strict only keeps an extra
  copy; too loose would merge different clients, so the ignore list is short and explicit.
- **Migrating older data.** The first start after upgrading copies every row of the original
  one-document-per-visit `fingerprints` table into the two new tables, then renames it to
  `fingerprints_legacy`. Nothing is deleted, and the copy is repeatable if interrupted. Rolling
  back to an older release would create a new, empty `fingerprints` table; the data stays in
  `visits`, `fingerprint_docs` and `fingerprints_legacy`.
- **Writes never block a request, and are batched.** Visits wait in memory and are written together
  every 30 minutes (`PLZBOT_STORE_FLUSH_MINUTES`), or sooner once 250 are waiting. Each write keeps
  a serverless database (Neon) awake, and billed, for at least 5 minutes, so writing visits one by
  one could keep it awake all month. Every admin query and a normal shutdown write what is waiting
  first; a crash loses it. Anything that reads the database directly, such as the crawler harvest,
  can be up to 30 minutes behind.
- **When the database is unreachable,** up to 1,000 visits wait and are written once it is back;
  later ones are dropped, with a log line. Restarting the server during an outage loses the
  waiting ones. A visit the database rejects is logged and skipped. Records are kept forever.
- **Rate limits on saving** (`src/server/storage/rateLimit.ts`). Visitors always get their normal
  response; only the saving is limited. Per visitor (an IPv4 address, or an IPv6 /64), at most 10
  records per minute (*fast*), 30 per hour (*medium*) and 100 per day (*slow*) are saved, and a
  record must be under all three. Past a limit it is counted, not stored, in the table
  `suppressed_fingerprints` (per hour, IP and tier), which the admin page shows. A fifth tier,
  *size*, stops saving visits while `visits` plus `fingerprint_docs` are over 800 MB (checked at
  startup, then after a write, at most hourly), so a flood from many addresses cannot fill a small free database. Limits are kept in
  memory per process and reset on restart. Settings: `PLZBOT_STORE_LIMIT_PER_MINUTE`, `_PER_HOUR`,
  `_PER_DAY` (0 disables a tier) and `PLZBOT_STORE_MAX_TABLE_MB`.
- **Size:** a new distinct server-only fingerprint costs about 8 KB (compressed jsonb) once; each
  further visit with the same fingerprint costs about 150 bytes plus indexes. A full browser
  fingerprint is larger because it adds the browser signals, and browsers tend to be distinct, so
  the saving is mostly on bots and scrapers. On the first 131 real records, 57 were distinct.
- **Traffic sources** (`src/server/storage/trafficSource.ts`): `/admin` groups visits by
  `utm_source`, `utm_medium` and `utm_campaign`, or by referring site when there is no tag, next to
  how many look automated. See [TRAFFIC_SOURCES.md](TRAFFIC_SOURCES.md) for the links to post.
- **Export:** "Download all" on `/admin` (`GET /api/v1/admin/export?days=N`, same password, up to
  365 days) streams every stored visit in the time range as one JSON file: `rows` (the list fields,
  including `seen_at`, `ip` and `ua`) and `details` (each distinct fingerprint's document once, on
  its newest visit in the range; `fingerprint` joins a row to it). It holds visitors' raw IP
  addresses, so keep it private. agent-fingerprints' `tools/import_plzbot.py` reads it as it is.
  `agent-fingerprints-api audit` reads one JSON object per line, so give it the rows:
  `jq -c '.rows[]' export.json | agent-fingerprints-api audit --format json --time-field seen_at -`.
- **Visitors' secrets** (cookies, `Authorization`, API keys, query-string tokens) are redacted
  before saving; see "Secrets in visitors' requests" above. `target` is stored redacted.
- **Secrets:** the connection string lives only in the environment (`.env` on the VM, which is
  gitignored). It is never logged or returned by an endpoint.
- **Tests:** the database tests (`storage`, `dedupe`, `ratelimit`, `admin`) run only when
  `PLZBOT_TEST_DATABASE_URL` points at a throwaway Postgres (they truncate and drop the storage
  tables, in a database per test worker that the run creates there, so the user needs
  permission to create databases). The hashing rules are covered without a database in `tests/server/dedupe.test.ts`.
