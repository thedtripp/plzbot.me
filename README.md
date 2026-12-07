# plzbot.me

An educational client fingerprinting engine — demonstrates what a server and a browser can
observe about *any* HTTP client (real browsers, headless/automated browsers, curl, Python
`requests`, …), combined into one versioned, evidence-based fingerprint. Not a bot/not-bot
classifier — see `docs/SCHEMA.md` and `public/docs.html` for the design philosophy.

## Quickstart

```sh
npm install
npm run certs   # one-time: generates a local self-signed TLS cert into certs/
npm run dev     # starts the server on https://127.0.0.1:8443
```

Then open `https://127.0.0.1:8443/` in a browser (you'll need to click through the self-signed
certificate warning — this is a local dev cert, see `docs/ARCHITECTURE.md`), or:

```sh
curl -sk https://127.0.0.1:8443/api/v1/fingerprint | python3 -m json.tool
```

`npm run dev` uses `tsx watch`, so server-side changes reload automatically. Browser-side changes
(`src/client/`) need a rebuild: `npm run build:client` (also runs automatically before `npm test`).

## Testing

```sh
npm test
```

Runs unit tests (ClientHello/JA3/JA4 parsing, derive/interpret logic) and integration tests that
spin up the real server and exercise it with real clients: Node's `https`/`http2` modules, the
actual `curl` binary (skipped if not on `PATH`), and a real headless Chromium instance via
Playwright (downloaded automatically on `npm install`).

## Deploying

`deploy/README.md` covers both deployment modes: self-terminated TLS on a free VM (Oracle
Cloud / Google Cloud always-free tiers, Let's Encrypt via the included `docker-compose.yml`),
which keeps JA3/JA4, and plain-HTTP mode for any PaaS (Render, Fly, Cloud Run) where the
platform terminates TLS. Configuration is entirely via environment variables (`PLZBOT_MODE`,
`PLZBOT_TRUST_PROXY`, …).

```sh
npm run build && npm start                         # compiled production start (TLS mode)
PLZBOT_MODE=http PORT=8080 npm start               # behind a TLS-terminating proxy
docker build -t plzbot . && docker compose up -d   # VM deployment with certbot sidecar
```

## Who are you?

`/whoami` shows what the visiting client claims to be (its user agent, and any Web Bot Auth `Signature-Agent`)
and whether the claim holds up, checked live by the Agent Fingerprints API. It works without JavaScript and
answers JSON for `?format=json`. Set `PLZBOT_CHECK_API_URL` and `PLZBOT_CHECK_API_KEY` to turn the check on;
without them the page says the check is unavailable. See `docs/API.md`. Locally:

```sh
# in agent-fingerprints-api
API_KEYS=dev-key PORT=18080 go run .
# here
PLZBOT_CHECK_API_URL=http://127.0.0.1:18080 PLZBOT_CHECK_API_KEY=dev-key npm run dev
curl -sk -A "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" "https://127.0.0.1:8443/whoami?format=json"
```

## Crawler harvest

A read-only command that finds the visits of genuine crawlers in the stored data (Googlebot, GPTBot,
ClaudeBot, ...), verifies each one by its operator's IP feed or reverse DNS, never by its user agent,
and writes their JA4, HTTP/2 fingerprint and header order as candidate captures for the public
dataset. Its output holds no addresses, paths or secrets. See `docs/CRAWLER_HARVEST.md`.

```sh
docker compose exec plzbot node dist/src/server/tools/harvestCrawlers.js --dry-run
```

## Documentation

- `docs/ARCHITECTURE.md` — stack decisions, request flow, signal availability by environment.
- `docs/SCHEMA.md` — the canonical fingerprint schema and its design rationale.
- `docs/TLS_CAPTURE.md` — how raw TLS ClientHello bytes are captured for JA3/JA4 (and why the
  obvious approach doesn't work).
- `docs/API.md` — endpoint reference, error handling, CORS, security considerations.
- `docs/CRAWLER_HARVEST.md` — harvesting verified crawler captures for the public dataset.
- `deploy/README.md` — deployment modes, environment variables, free-tier VM and PaaS recipes.
- `public/docs.html` — the in-app educational write-up (served at `/docs.html`), covering HTTP,
  TLS, HTTP/2, and browser fingerprinting concepts for a general audience.

## Project status

Implements the full MVP scope: server-side collection (network/HTTP/HTTP/2/TLS/Client Hints),
browser-side collection (navigator/screen/hardware/canvas/WebGL/audio/fonts/media/storage/
APIs/automation indicators), the combined API, an evidence-based interpretation layer
(automation indicators, cross-signal consistency, identifiability notes), and a frontend that
presents raw/normalized/derived/interpreted data separately with explanations.

Every fingerprint the server builds is saved to Postgres when `PLZBOT_DATABASE_URL` is set (see
"Stored fingerprints" in `docs/ARCHITECTURE.md`). Visitors' secrets are never recorded: cookie
values, `Authorization` credentials, API-key and token headers, and query-string values are
replaced with `[redacted]` before anything is returned or saved (see "Secrets in visitors'
requests" in `docs/ARCHITECTURE.md`, which also explains the one-off clean-up for older rows). Deliberately out of scope for this MVP (see the
spec this was built against): population-level rarity/uniqueness scoring, and behavioral (mouse/keystroke/scroll)
fingerprinting — the schema and architecture were designed to accommodate all three later
without a redesign; see `docs/SCHEMA.md` "Extensibility rules."
