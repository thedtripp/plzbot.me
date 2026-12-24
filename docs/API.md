# API reference — v1

Base path: `/api/v1`. The frontend (`public/`) consumes this API like any other client — no
fingerprinting logic is embedded in the presentation layer (spec §5).

## Schema version

Every response includes `schemaVersion` (currently `"1.0.0"`, exported as `SCHEMA_VERSION` from
`src/shared/schema/types.ts`). Saved fingerprints keep the `schemaVersion` they were created
with, so version bumps need to stay meaningful to API consumers and to anyone querying stored data: increment the minor
version for additive, backward-compatible changes (new observation ids, new signal categories)
and the major version for anything that changes the meaning or shape of an existing field. See
`docs/SCHEMA.md` for the full schema design.

## Endpoints

### `GET /api/v1/fingerprint`

Returns a fingerprint built entirely from server-observable signals for the current request:
network, TLS, HTTP, HTTP/2, and Client Hints. Works for every client, including ones that never
run JavaScript (curl, Python `requests`, …). `client` is always `null` on this endpoint, since
nothing has been submitted.

**Request:** no body.

**Response:** `200 application/json`, a full `Fingerprint` document (see `docs/SCHEMA.md`).

### `POST /api/v1/fingerprint/client`

Submits browser-collected observations and returns the combined fingerprint. The server also
(re-)collects its own server-observable signals fresh from *this* request — see
`docs/ARCHITECTURE.md`, "No session/cookie correlation is used," for why that's sufficient
rather than trying to stitch this request together with an earlier page load.

**Request:** `application/json` body, an object with zero or more of these keys, each an array
of `Observation` objects (see `docs/SCHEMA.md`): `navigator`, `screen`, `hardware`, `graphics`,
`audio`, `fonts`, `media`, `storage`, `apis`, `automation`. An empty object (or omitting the
body) is valid and produces the same result as `GET /api/v1/fingerprint` — `client` will be
`null` in the response, not an error. This is what the bundled browser collector
(`public/collector.js`, built from `src/client/`) sends automatically on page load.

**Response:** `200 application/json`, a full `Fingerprint` document with `client.status ===
"submitted"` and the arrays you sent echoed back inside it (merged alongside the server-observed
half and the interpretation layer's output, which is recomputed against the combined document).

**Errors:**
- `400` if the body is present but isn't a JSON object (e.g. a JSON array or a bare string).
- `400` if the body isn't valid JSON at all.
- `500` (with `{"error": "Internal server error"}`; the details are only in the server's log) if an unexpected server error occurs.
Malformed input never crashes the process — see `src/server/http/router.ts`'s per-route error
handling.

### `POST /api/v1/behavior`

Analyzes an interaction trace recorded by the behavior page (`public/behavior.html`, recorder in
`src/client/behavior/`) and returns a hedged human/automated verdict. Nothing is stored yet.

**Request:** `{"trace": {"events": [...], "dropped": 0, "danglingKeydowns": 0, "viewport": {"w": 1280, "h": 800}}}`.
Each event is `{t, k, tr, f?, x?, y?, b?, kc?, h?, it?, d?}` (see `src/shared/behavior.ts`): `t` ms since
start, `k` event type, `tr` 1 if `isTrusted`, `f` field id, `kc` key *class* (never the key), `h` key hold
time, `it` `inputType`, `d` scroll position. At most 5,000 events; unknown fields are dropped.

**Response:** `200` with `{verdict, automatedWeight, humanWeight, evidence[], features}`. `verdict` is one of
`likely_automated | likely_human | inconclusive | not_enough_interaction`; each `evidence` item cites the
`features` ids (documented in `GET /api/v1/signals`) it was computed from. `400` for a malformed trace.

### `GET /whoami` ("Who are you?")

What the client claims to be and whether the claim holds up, for any client: browsers, AI agents, crawlers and
scripts. Server-rendered HTML that works without JavaScript; JSON with `?format=json` or `Accept: application/json`
(without `text/html`). The claim is the `User-Agent` (and the `Signature-Agent` of a Web Bot Auth signature). The
evidence is the client address, the JA4 (TLS mode only) and the signature. Each visit sends them to the Agent
Fingerprints API (`POST /v1/check`, configured by `PLZBOT_CHECK_API_URL`, see `deploy/README.md`), whose verdict is
one of `verified | contradicted | inconsistent | consistent | claimed | unknown`. The page explains each verdict and
what it does not prove.

**JSON response:** `200` with `claim` (`user_agent`, `recognized_agent`, `signature_agent`, `signed`), `evidence`
(`ip`, `ip_source`, `ip_scope`, `ja4`, and a note when either is limited), `check` and `about`. `check.status` is
`ok` (with `verdict`, `means`, `does_not_prove`, the API's `explanation`, `checks[]`, the claimed `agent` and
`operator`, and `dataset_commit`), or `not_configured`, `rate_limited` or `unavailable` (with a `reason`). The page
always answers `200`: a slow or failing API (timeout `PLZBOT_CHECK_API_TIMEOUT_MS`, default 2.5 s) only makes the
check unavailable.

**What is sent to the API:** the user agent, the client address, the JA4, and for a signed request
(`Signature` and `Signature-Input` present) the method, URL and the headers the signature covers. `Cookie`,
`Authorization`, `Proxy-Authorization` and API-key headers are never sent or shown, even when a signature covers
them. Checks are limited per visitor (`PLZBOT_CHECK_LIMIT_PER_MINUTE` / `_PER_HOUR`), so reloading the page
cannot run up the API's usage, and for all visitors together (`PLZBOT_CHECK_GLOBAL_PER_MINUTE` / `_PER_DAY`,
20 and 500 by default), so many addresses cannot either. Past a global cap the page still loads and says the
check is busy right now (`"status": "unavailable"`); no API call is made. The visit is recorded like any other page view.

### `POST /mcp` (Model Context Protocol)

A public, read-only MCP server (Streamable HTTP, stateless) for AI applications: tools `fingerprint_me` (this
request's fingerprint) and `explain_signal` (catalog lookup), and resources `plzbot://about`, `plzbot://signals` and
`plzbot://signals/{id}`. It serves protocol 2026-07-28 and the 2025 versions. `GET /mcp` returns `405`. A request
whose `Origin` isn't allowed gets `403`; more than 120 requests a minute gets `429`. See `docs/MCP.md`.

### `GET /api/v1/signals`

Returns the static educational signal catalog (`src/server/interpret/catalog.ts`): a map from
observation/derived-attribute id to `{ title, description, whyItMatters, caveats?, references? }`.
Not every id that can appear in a fingerprint has a catalog entry yet (see `docs/SCHEMA.md`,
"Extensibility rules") — the frontend renders whatever is available and doesn't treat a missing
entry as an error.

### `GET /api/v1`

Returns a small self-description of the available endpoints, for discoverability.

## Availability semantics

Every individual signal in a fingerprint carries its own `status`
(`observed` / `unsupported` / `unavailable` / `not_applicable` / `error`) rather than the API
call failing when some signal can't be collected. The only things that produce an HTTP-level
error are malformed requests (see above) — a client that's missing every browser signal (curl),
every TLS signal (deployed behind a TLS-terminating proxy, hypothetically), or every HTTP/2
signal (an HTTP/1.1 client) still gets a `200` with a complete, honestly-partial `Fingerprint`
document. See `docs/SCHEMA.md` for why this project treats "collected nothing here" as data, not
failure.

## CORS

No CORS headers are sent, so only same-origin requests (this app's own frontend) can read
responses from a browser context; a script on another origin cannot fetch this API cross-origin
from a user's browser. Non-browser clients (curl, `requests`, server-to-server calls) are
unaffected by CORS, since it's a browser-enforced mechanism. This is a deliberate default for an
educational fingerprinting tool: enabling cross-origin reads would make it trivially embeddable
by third-party pages to fingerprint *their* visitors through this service, which is a materially
different (and more sensitive) use case than someone visiting this app directly to see their own
fingerprint. Revisit deliberately if a future use case needs it — don't flip it on as a quick fix
for a CORS error.

## Security considerations

- **No cookies; fingerprints are saved when a database is configured.** Every response is computed
  fresh from the current request. If `PLZBOT_DATABASE_URL` is set, the same fingerprint, including
  the raw client IP, is also saved indefinitely. See "Stored fingerprints" in `docs/ARCHITECTURE.md`.
- **Reflected data is the requester's own.** Raw headers, TLS handshake fields, etc. returned by
  this API describe the request that asked for them — this is not a service that returns
  information about other users or other requests.
- **Secrets are redacted, in responses and in storage.** Credential header values (`Cookie`,
  `Authorization`, `X-Api-Key`, `X-Auth-Token` and similar) are replaced with `[redacted]` in
  `http.headers_raw`; the header name and position stay, `Authorization` keeps its scheme
  (`Bearer [redacted]`) and `Cookie` keeps cookie names. Query-string values in
  `request.target`, `http.target`, the HTTP/2 `:path`, `Referer` and any other header whose value
  is a URL are redacted too, except `utm_*`, `ref` and `source`. There's no fingerprinting value in a session token, so it is
  never echoed back or saved. See `src/server/privacy/redact.ts` and "Secrets in visitors'
  requests" in `docs/ARCHITECTURE.md`.
- **Untrusted proxy headers.** `X-Forwarded-For`, `Forwarded`, and `X-Real-IP` are parsed and
  shown but never used to override the directly-observed TCP peer address — see
  `src/server/collectors/network.ts` and `docs/ARCHITECTURE.md`.
- **Request body size limit.** `POST /api/v1/fingerprint/client` rejects bodies over 512KB (see
  `readJsonBody` in `src/server/http/router.ts`) to bound memory use from a malformed or
  adversarial client; the real payload the bundled collector sends is a few KB.
