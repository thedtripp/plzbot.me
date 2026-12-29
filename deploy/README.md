# Deploying plzbot.me

The same build runs in two modes. Pick based on how much of the fingerprint you want:

| | `PLZBOT_MODE=tls` (default) | `PLZBOT_MODE=http` |
|---|---|---|
| Who terminates TLS | **This process** (raw-socket front proxy, see `docs/TLS_CAPTURE.md`) | The platform's load balancer / CDN |
| TLS ClientHello, JA3, JA4 | ✅ | ❌ reported as `unavailable: tls_terminated_upstream` |
| HTTP/2 SETTINGS, header order | ✅ as sent by the client | Whatever the proxy re-emits (often HTTP/1.1, re-ordered headers) |
| Real client IP | Direct TCP peer | From `X-Forwarded-For` / platform header, **only if** you set `PLZBOT_TRUST_PROXY` |
| Browser-side signals (JS) | ✅ | ✅ |
| Needs | A VM with ports 80/443 and a hostname | Any Node/Docker PaaS |

For the educational purpose of this project, TLS mode on a cheap/free VM is the one worth
running — it's the only way to show visitors (and AI agents you point at it) their TLS
fingerprint. HTTP mode is the fallback for zero-ops hosting.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `PLZBOT_MODE` | `tls` | `tls` or `http` |
| `PLZBOT_HOST` | `127.0.0.1` (tls) / `0.0.0.0` (http) | Bind address. Containers need `0.0.0.0`. |
| `PLZBOT_PORT` | `8443` (tls) / `8080` (http) | Public port. `PORT` (PaaS convention) is honored too. |
| `PLZBOT_HTTP_PORT` | `0` (off) | TLS mode only: plain-HTTP helper for ACME HTTP-01 challenges + redirect to https. Set `80` in production. |
| `PLZBOT_TLS_CERT` / `PLZBOT_TLS_KEY` | `certs/dev-*.pem` | PEM paths. Renewed files are hot-reloaded (polled every 60 s). |
| `PLZBOT_ACME_WEBROOT` | `acme-webroot/` | Directory certbot writes challenge files into. |
| `PLZBOT_TRUST_PROXY` | unset | `N` = the number of trusted proxies in front of the server (`true` = `1`). Each one appends the address it received the request from to `X-Forwarded-For`, so the client is the Nth entry from the right (see [Trusted proxies](#trusted-proxies-plzbot_trust_proxy)). Also trusts `X-Forwarded-Proto`. Leave unset unless a proxy you control is in front. |
| `PLZBOT_CLIENT_IP_HEADER` | unset | A header your proxy guarantees to set to the client IP (`cf-connecting-ip`, `fly-client-ip`, `true-client-ip`). Preferred over XFF. If it holds a list (the client sent the header too), the last entry is used. |
| `PLZBOT_PUBLIC_ORIGIN` | unset | `https://your.host` — used for redirects and the text report. |
| `PLZBOT_IP2ASN_PATH` | unset | Optional path to an iptoasn.com TSV for offline ASN/org lookups (free, no account). |
| `PLZBOT_DATABASE_URL` (or `DATABASE_URL`) | unset | Postgres connection string. Set = every fingerprint is saved (kept forever); unset = nothing is stored. A secret: keep it in `.env` only. |
| `PLZBOT_ADMIN_PASSWORD` | unset | 12+ characters. Enables the private analysis page at `/admin` (HTTP Basic auth, any username) over the stored fingerprints. Unset = `/admin` returns 404. Ten wrong attempts lock an IP out for 5 minutes. |
| `PLZBOT_ADMIN_PASSWORD_2` | unset | Also accepted, for replacing the password without a lockout: put the new one in the empty line of `.env`, run `docker compose up -d`, sign in with it, then empty the old one's line and run it again (`docker compose restart` does not read a changed `.env`). Either line may be the empty one. If one is under 12 characters it is ignored with a warning, as long as the other works. |
| `PLZBOT_STORE_LIMIT_PER_MINUTE` / `_PER_HOUR` / `_PER_DAY` | `10` / `30` / `100` | Max fingerprints **saved** per visitor (IPv4 address or IPv6 /64) in each window; visitors still get their response. Over a limit the record is counted, not stored (shown on the admin page). `0` disables a tier. |
| `PLZBOT_CHECK_API_URL` | unset | Base URL of the Agent Fingerprints API (e.g. `https://api.example`), used by the "Who are you?" page (`/whoami`) to check each visitor's claim with `POST /v1/check`. Unset = the page still works and says the check is unavailable. Use https outside local development. |
| `PLZBOT_CHECK_API_KEY` | unset | Sent as `X-API-Key`. Required by the API unless it runs with `DEV_OPEN=1` (local only). A secret: keep it in `.env` only. |
| `PLZBOT_CHECK_API_ID_TOKEN` | `auto` | `metadata`: also send `Authorization: Bearer <Google ID token>`, fetched from the Google Cloud VM's metadata server for the API's origin, cached and renewed before its hour runs out. Needed when the API is a private Cloud Run service (see "Connecting `/whoami` to the private API" below). `off`: send only the key. `auto`: `metadata` for a `*.run.app` URL, else `off`. If no token can be had, the page says the check is unavailable, and plzbot does not ask the metadata server again for a minute (each request waits at most 1 s per metadata address, apart from the API's own timeout); the token is never logged or shown. |
| `PLZBOT_CHECK_API_METADATA_URL` | unset | Metadata server to ask for the token. Unset = `http://metadata.google.internal`, then `http://169.254.169.254` if the name does not resolve inside the container. For tests. |
| `PLZBOT_CHECK_API_TIMEOUT_MS` | `2500` | Give up on the check after this long; the page then says the check is unavailable. |
| `PLZBOT_CHECK_LIMIT_PER_MINUTE` / `_PER_HOUR` | `10` / `60` | Max API checks per visitor (IPv4 address or IPv6 /64). Over a limit the page still loads and says the check was skipped. `0` disables a tier. |
| `PLZBOT_CHECK_GLOBAL_PER_MINUTE` / `_PER_DAY` | `20` / `500` | Max API calls from this server, all visitors together, per minute and per day (a day starts at the first call). The retry after a malformed signature counts as a call. Over a cap the page still loads and says the check is busy right now. `0` disables a tier. In memory: resets when the server restarts. |
| `PLZBOT_STORE_MAX_TABLE_MB` | `800` | Stop saving visits while the stored data (`visits` + `fingerprint_docs`) is over this size (protects a 1 GB free database). `0` = no cap. |
| `PLZBOT_STORE_FLUSH_MINUTES` | `30` | How long visits wait in memory before they are written together, so a serverless database (Neon) can sleep in between. Opening `/admin` or stopping the server writes them at once; a crash loses them. `0` = write each visit at once. |

## Option A — free VM, full TLS fingerprinting (recommended)

Any always-free VM works: **Oracle Cloud Always Free** (`VM.Standard.A1.Flex`, up to 4 OCPU /
24 GB, or `VM.Standard.E2.1.Micro`) or **Google Cloud** (`e2-micro` in `us-west1`/`us-central1`/
`us-east1`). Both are free indefinitely for one small instance; both need a card on file.

1. Create the VM (Ubuntu 22.04+/Debian 12), open **TCP 80 and 443** in the cloud firewall
   (OCI: VCN security list ingress rules; GCP: `--tags http-server,https-server`), and note
   its public IP.
2. Point a hostname at it. No domain? Use **sslip.io**: the hostname `A-B-C-D.sslip.io`
   resolves to `A.B.C.D` with zero setup, and Let's Encrypt issues for it.
3. On the VM:
   ```sh
   # Docker (Ubuntu/Debian)
   curl -fsSL https://get.docker.com | sudo sh && sudo usermod -aG docker $USER && newgrp docker
   # On Ubuntu images, also open the OS firewall (OCI images ship with iptables rules):
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 80 -j ACCEPT
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 443 -j ACCEPT
   sudo netfilter-persistent save 2>/dev/null || true

   git clone https://github.com/thedtripp/plzbot.me.git && cd plzbot.me
   cp deploy/env.example .env && $EDITOR .env      # PLZBOT_DOMAIN, ACME_EMAIL
   ./deploy/bootstrap-certs.sh                       # first certificate (standalone on :80)
   docker compose up -d --build
   ```
4. Visit `https://<your hostname>/`. Renewal is automatic (certbot sidecar every 12 h; the
   app reloads the files without a restart).

`deploy/oci-create-vm.sh` scripts step 1 for Oracle Cloud with the `oci` CLI.

### Redeploying after a change

The app, including `public/` (HTML, CSS, JS), is baked into the Docker image, so every change
ships the same way: pull, rebuild, recreate. On the VM, from the repo folder:

```sh
git pull --ff-only
docker compose build plzbot
docker compose up -d
docker compose ps        # plzbot should report "healthy" within ~15 s
curl -sI https://<your hostname>/ | head -1
```

- Only the `plzbot` container is recreated. Certificates live in a volume and renewal keeps
  running, so the only downtime is the few seconds the container restarts.
- A host-specific `docker-compose.override.yml` (see below) is untracked, so `git pull` leaves it alone.
- The first build on a 1 GB VM takes a couple of minutes and needs swap (2 GB is plenty).
- **Roll back:** `git checkout <previous-commit>`, then `docker compose build plzbot && docker compose up -d`.
  Run `git checkout main` before the next `git pull`.
- From a laptop with the Google Cloud CLI, the same thing in one line:
  `gcloud compute ssh <vm> --zone <zone> --project <project> --command 'cd ~/plzbot.me && git pull --ff-only && docker compose build plzbot && docker compose up -d'`

### Automatic deploys (GitHub Actions)

`.github/workflows/deploy.yml` redeploys the VM whenever `main` changes (a merged PR), and can be
run by hand from the Actions tab (**Deploy → Run workflow**) or with `gh workflow run deploy.yml`.
It never runs for pull requests or forks.

**How it works.** The workflow SSHes into the VM with a dedicated key. That key is *restricted*: in
`authorized_keys` it is bound to a single forced command, `~/plzbot-deploy`, so it can pull the
latest `main` and run `deploy/deploy.sh` and nothing else (no shell, no forwarding, whatever the
client asks for is ignored). `deploy/deploy.sh` rebuilds, restarts, waits up to ~3 minutes for the
container to report healthy, prunes old images, and **rolls back to the previous commit if the
build, the restart or the health check fails** (the run then fails, so you see it). This
repository is public, so its Actions logs are too: `deploy.sh` prints only a short status line,
never the app's logs. Read those on the VM (`docker compose logs --tail 100 plzbot`). The app
redacts passwords from URLs (`postgresql://...`, `https://user:pass@...`) in what it logs, and
its startup errors do not repeat the URL settings. The workflow ends by
checking `/healthz` on the public URL. Deploys are serialized: a second merge waits for the first.

**One-time setup** (replace `<user>` and `<host>`; the key pair is generated locally):

```sh
# 1. A dedicated key, with no passphrase because CI uses it unattended
ssh-keygen -t ed25519 -N '' -C plzbot-github-deploy -f ./deploy_key

# 2. On the VM: the wrapper the key is allowed to run (it lives outside the repo on purpose)
cat > ~/plzbot-deploy <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd ~/plzbot.me
export PLZBOT_PREV_COMMIT=$(git rev-parse HEAD)
git fetch -q origin main
git merge --ff-only origin/main
exec bash deploy/deploy.sh
EOF
chmod 700 ~/plzbot-deploy

# 3. On the VM: authorize the public key for that one command only
echo "command=\"/home/<user>/plzbot-deploy\",restrict $(cat deploy_key.pub)" >> ~/.ssh/authorized_keys

# 4. GitHub secrets (repo Settings > Secrets and variables > Actions, or with gh)
gh secret set DEPLOY_SSH_KEY < deploy_key
gh secret set DEPLOY_USER --body '<user>'
gh secret set DEPLOY_HOST --body '<host>'
# Pin the VM's SSH host key so the runner cannot be tricked into deploying to another machine:
echo "<host> $(ssh <user>@<host> cat /etc/ssh/ssh_host_ed25519_key.pub)" | gh secret set DEPLOY_KNOWN_HOSTS

# 5. Delete the private key from your machine
rm deploy_key deploy_key.pub
```

**Revoking access:** delete the `plzbot-github-deploy` line from `~/.ssh/authorized_keys` on the VM
and remove the four secrets. **Rolling back by hand:** `git reset --hard <good commit>` in
`~/plzbot.me`, then `docker compose build plzbot && docker compose up -d`; the next merge to
`main` fast-forwards from there. The workflow deploys whatever lands on `main` without running the
test suite first, so merge only what you have reviewed (the health check and rollback are the
safety net, not a substitute for review).

### Host-specific compose settings (`docker-compose.override.yml`)

Anything specific to one machine goes in `docker-compose.override.yml`, which is git-ignored.
The one you are most likely to need: **if something else already listens on :443 on the VM**,
Docker fails with `failed to bind host port 0.0.0.0:443/tcp: address already in use`. Tailscale
does this when it serves a page with `tailscale serve` (it binds :443 on the VM's Tailscale
address). Bind plzbot to the VM's primary address instead; a public visitor still reaches it:

```sh
IP=$(ip -4 -o addr show ens4 | awk '{print $4}' | cut -d/ -f1)   # primary interface; may not be ens4
cat > docker-compose.override.yml <<EOF
services:
  plzbot:
    ports: !override
      - "$IP:80:80"
      - "$IP:443:443"
EOF
docker compose up -d
```

On Google Cloud the VM's public IP is ephemeral (it survives a reboot, but not a stop/start), and
the firewall needs a rule allowing TCP 80 and 443 plus a matching network tag on the instance. If
you point DNS at the IP, reserve it as a static address first.

### Optional: ASN / network-owner lookups

Download the public-domain table from iptoasn.com (~40 MB) and point the app at it — no API key:
```sh
mkdir -p data && curl -L https://iptoasn.com/data/ip2asn-combined.tsv.gz | gunzip > data/ip2asn-combined.tsv
echo PLZBOT_IP2ASN_PATH=/data/ip2asn-combined.tsv >> .env && docker compose up -d
```

### Connecting `/whoami` to the private API

The Agent Fingerprints API runs as a private Cloud Run service. Google refuses a call with 403
unless it carries a Google ID token from an account with `roles/run.invoker` on the service, and
the API itself also needs an `X-API-Key`. plzbot gets the ID token from the VM's metadata server,
as the VM's service account (`PLZBOT_CHECK_API_ID_TOKEN`, on by default for `*.run.app` URLs).

Setting this up takes four steps, all outside this repository: make sure the VM has a service
account that can get ID tokens from the metadata server; grant that account `roles/run.invoker`
on the API's Cloud Run service; give plzbot its own API key (added to the API's key secret, then
loaded by a redeploy of the API); and put `PLZBOT_CHECK_API_URL`, `PLZBOT_CHECK_API_KEY` and
`PLZBOT_CHECK_API_ID_TOKEN=metadata` in the VM's `.env`, then `docker compose up -d`. The exact
commands for this deployment are kept with the API, not in this public repository, because they
name its project and service.

**Turning it off:** set `PLZBOT_CHECK_API_URL=` (empty) in the VM's `.env` and run
`docker compose up -d`; the page then says the check is not connected.

## Option B — PaaS, HTTP mode (no TLS fingerprint)

Build with the included `Dockerfile` (or `npm ci && npm run build && npm start`) and set:

```
PLZBOT_MODE=http
PLZBOT_TRUST_PROXY=1            # one trusted proxy in front (check yours, below)
PLZBOT_PUBLIC_ORIGIN=https://<your-app-host>
```

### Trusted proxies (`PLZBOT_TRUST_PROXY`)

`N` is the number of proxies in front of the server that you trust. Each proxy appends the
address it received the request from to `X-Forwarded-For`. Anything before those entries was
written by the client and can be anything. So the client is the Nth entry from the right:

```
X-Forwarded-For: 74.7.230.29, 203.0.113.50
                 ^ the client wrote this     ^ the platform's proxy appended this
PLZBOT_TRUST_PROXY=1  ->  client 203.0.113.50 (the last entry)
```

With `N=2` (say a CDN, then the platform's load balancer) and
`X-Forwarded-For: 74.7.230.29, 198.51.100.4, 10.0.0.2`, the client is `198.51.100.4`.
If the header has fewer than N entries, the request did not come through all your proxies, so
no entry is trusted and the client address is the TCP peer.

Set N too low and the client address is one of your proxies (every visitor shares one
address, so they share the per-visitor limits). Set it too high and a client can choose its
own address: it is shown as the client, sent to the `/whoami` check (a forged bot address can
come out "Verified"), and used for the per-visitor limits. Check, don't guess: send a request
with `X-Forwarded-For: 192.0.2.1`, open `/api/v1/fingerprint`, and count the entries the
platform added after `192.0.2.1` in `network.x_forwarded_for`. Some platforms add two (Google
Cloud load balancers append the client and then their own address: there, N=2). If the platform
sets its own client-address header, prefer `PLZBOT_CLIENT_IP_HEADER`.

- **Render** (free web service): Docker runtime, health check path `/healthz`. Uses `PORT`.
- **Fly.io**: `fly launch --no-deploy`, set `internal_port = 8080`, env as above plus
  `PLZBOT_CLIENT_IP_HEADER=fly-client-ip`. (Fly can also do raw TCP passthrough, which lets
  TLS mode work — see Fly's `services` config with no `tls` handler — but Fly has no free tier.)
- **Koyeb** / **Railway** / **Google Cloud Run**: same env; Cloud Run sets `PORT`.
- **Behind Cloudflare**: `PLZBOT_CLIENT_IP_HEADER=cf-connecting-ip`.

Visitors in HTTP mode see the TLS section honestly marked unavailable, with the reason.

## Local

```sh
npm run dev          # TLS mode, https://127.0.0.1:8443, self-signed cert
npm run dev:http     # HTTP mode, http://0.0.0.0:8080
docker build -t plzbot . && docker run --rm -p 8080:8080 -e PLZBOT_MODE=http -e PLZBOT_PORT=8080 plzbot
```
