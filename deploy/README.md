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
| `PLZBOT_STORE_LIMIT_PER_MINUTE` / `_PER_HOUR` / `_PER_DAY` | `10` / `30` / `100` | Max fingerprints **saved** per visitor (IPv4 address or IPv6 /64) in each window; visitors still get their response. Over a limit the record is counted, not stored (shown on the admin page). `0` disables a tier. |
| `PLZBOT_CHECK_API_URL` | unset | Base URL of the Agent Fingerprints API (e.g. `https://api.example`), used by the "Who are you?" page (`/whoami`) to check each visitor's claim with `POST /v1/check`. Unset = the page still works and says the check is unavailable. Use https outside local development. |
| `PLZBOT_CHECK_API_KEY` | unset | Sent as `X-API-Key`. Required by the API unless it runs with `DEV_OPEN=1` (local only). A secret: keep it in `.env` only. |
| `PLZBOT_CHECK_API_ID_TOKEN` | `auto` | `metadata`: also send `Authorization: Bearer <Google ID token>`, fetched from the Google Cloud VM's metadata server for the API's origin, cached and renewed before its hour runs out. Needed when the API is a private Cloud Run service (see "Connecting `/whoami` to the private API" below). `off`: send only the key. `auto`: `metadata` for a `*.run.app` URL, else `off`. If no token can be had, the page says the check is unavailable; the token is never logged or shown. |
| `PLZBOT_CHECK_API_METADATA_URL` | unset | Metadata server to ask for the token. Unset = `http://metadata.google.internal`, then `http://169.254.169.254` if the name does not resolve inside the container. For tests. |
| `PLZBOT_CHECK_API_TIMEOUT_MS` | `2500` | Give up on the check after this long; the page then says the check is unavailable. |
| `PLZBOT_CHECK_LIMIT_PER_MINUTE` / `_PER_HOUR` | `10` / `60` | Max API checks per visitor (IPv4 address or IPv6 /64). Over a limit the page still loads and says the check was skipped. `0` disables a tier. |
| `PLZBOT_CHECK_GLOBAL_PER_MINUTE` / `_PER_DAY` | `20` / `500` | Max API calls from this server, all visitors together, per minute and per day (a day starts at the first call). The retry after a malformed signature counts as a call. Over a cap the page still loads and says the check is busy right now. `0` disables a tier. In memory: resets when the server restarts. |
| `PLZBOT_STORE_MAX_TABLE_MB` | `800` | Stop saving visits while the stored data (`visits` + `fingerprint_docs`) is over this size (protects a 1 GB free database). `0` = no cap. |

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
container to report healthy, prunes old images, and **rolls back to the previous commit if the new
version does not become healthy** (the run then fails, so you see it). The workflow ends by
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

Run these blocks in zsh on your Mac, in order, after the pull request that added the ID token has
merged and its deploy has finished. Each block stands alone. They need `gcloud` and `gh` signed in
as the owner of both projects. The new key is kept in `~/plzbot-check-api-key` (mode 600) until
the last block deletes it; no block prints it.

**1. Find the VM and check that it can get ID tokens** (reads only).

```sh
export PLZ_IP=34.41.83.57 API_URL=https://agent-fingerprints-api-xpe3glb3da-uc.a.run.app
read PLZ_PROJECT PLZ_VM PLZ_ZONE <<< "$(for p in $(gcloud projects list --format='value(projectId)'); do gcloud compute instances list --project $p --quiet --filter="networkInterfaces[0].accessConfigs[0].natIP=$PLZ_IP" --format='value(name,zone.basename())' 2>/dev/null | sed "s/^/$p /"; done | head -1)"
echo "VM: ${PLZ_VM:-NOT FOUND} zone ${PLZ_ZONE} project ${PLZ_PROJECT}"
gcloud compute instances describe $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --format='value(serviceAccounts[0].email)'
gcloud compute instances describe $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --format='value(serviceAccounts[0].scopes)' | tr ';' '\n'
gcloud compute ssh $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --command "curl -s -o /dev/null -w 'ID token from the metadata server: HTTP %{http_code}\n' -H 'Metadata-Flavor: Google' 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=$API_URL&format=full'"
```

Expect a VM name, a service account email, its scopes, and `HTTP 200`. Anything else (no email,
or `HTTP 404`) means the VM has no usable service account: run block 1b, then block 1 again.
The scopes do not need to include `cloud-platform` for ID tokens; the `HTTP 200` is what counts.

**1b. Only if block 1 did not show an email and `HTTP 200`.** Changing a VM's service account
needs it stopped for about a minute, and stopping it would lose its ephemeral public IP (and so
plzbot.me.ddtripp.com). So this first keeps the IP as a static address (an in-use static IP costs
the same as an ephemeral one), then gives the VM a new service account that has no roles in the
project, so the `cloud-platform` scope gives it nothing beyond invoking the API (block 2).
**[APPROVAL: plzbot.me is down for about a minute]**

```sh
export PLZ_IP=34.41.83.57
read PLZ_PROJECT PLZ_VM PLZ_ZONE <<< "$(for p in $(gcloud projects list --format='value(projectId)'); do gcloud compute instances list --project $p --quiet --filter="networkInterfaces[0].accessConfigs[0].natIP=$PLZ_IP" --format='value(name,zone.basename())' 2>/dev/null | sed "s/^/$p /"; done | head -1)"
export PLZ_REGION=${PLZ_ZONE%-*}
gcloud compute addresses create plzbot-ip --addresses $PLZ_IP --region $PLZ_REGION --project $PLZ_PROJECT
gcloud iam service-accounts create plzbot-vm --display-name "plzbot.me VM" --project $PLZ_PROJECT
gcloud compute instances stop $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT
gcloud compute instances set-service-account $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --service-account plzbot-vm@$PLZ_PROJECT.iam.gserviceaccount.com --scopes cloud-platform
gcloud compute instances start $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT
sleep 60
curl -sS https://plzbot.me.ddtripp.com/healthz
```

**2. Let the VM call the API, add plzbot's key, and redeploy the API** (free; the redeploy re-runs
the API's "CI and deploy" workflow on the commit already on `main`). **[APPROVAL: deploys]**

```sh
cd ~/Projects/agent-fingerprints-api && git pull --ff-only
export PROJECT_ID=agent-fingerprints-api REGION=us-central1 SERVICE=agent-fingerprints-api SECRET=agent-fingerprints-api-keys PLZ_IP=34.41.83.57 API_URL=https://agent-fingerprints-api-xpe3glb3da-uc.a.run.app
read PLZ_PROJECT PLZ_VM PLZ_ZONE <<< "$(for p in $(gcloud projects list --format='value(projectId)'); do gcloud compute instances list --project $p --quiet --filter="networkInterfaces[0].accessConfigs[0].natIP=$PLZ_IP" --format='value(name,zone.basename())' 2>/dev/null | sed "s/^/$p /"; done | head -1)"
export PLZ_SA=$(gcloud compute instances describe $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --format='value(serviceAccounts[0].email)')
echo "Granting run.invoker to: ${PLZ_SA:?no service account: run block 1 and 1b first}"
gcloud run services add-iam-policy-binding $SERVICE --project $PROJECT_ID --region $REGION --member=serviceAccount:$PLZ_SA --role=roles/run.invoker --format=none
[ -s ~/plzbot-check-api-key ] || (umask 077 && openssl rand -hex 24 > ~/plzbot-check-api-key)
(umask 077 && gcloud secrets versions access latest --secret $SECRET --project $PROJECT_ID > ~/af-api-keys.tmp) && [ -s ~/af-api-keys.tmp ] && { tr ',' '\n' < ~/af-api-keys.tmp | grep -qxF "$(cat ~/plzbot-check-api-key)" && echo "plzbot's key is already in the secret" || printf '%s,%s' "$(cat ~/af-api-keys.tmp)" "$(cat ~/plzbot-check-api-key)" | gcloud secrets versions add $SECRET --project $PROJECT_ID --data-file=- ; } ; rm -f ~/af-api-keys.tmp
echo "Keys in the latest secret version: $(gcloud secrets versions access latest --secret $SECRET --project $PROJECT_ID | tr ',' '\n' | grep -c .)"
gh workflow run ci.yml --repo thedtripp/agent-fingerprints-api --ref main
sleep 15
gh run watch $(gh run list --repo thedtripp/agent-fingerprints-api --workflow ci.yml --event workflow_dispatch --limit 1 --json databaseId --jq '.[0].databaseId') --repo thedtripp/agent-fingerprints-api --exit-status
curl -sS -X POST $API_URL/v1/check -H "Authorization: Bearer $(gcloud auth print-identity-token)" -H "X-API-Key: $(cat ~/plzbot-check-api-key)" -H 'Content-Type: application/json' -d '{"ua":"GPTBot/1.4","ip":"203.0.113.9"}' | grep -o '"verdict":"[a-z]*"'
```

Expect the key count to be one more than before (2 if only the original key existed), the run to
pass, and `"verdict":"contradicted"`. A 401 there means the new revision did not load the new
secret version: check that the run's deploy job ran.

**3. Turn the check on in plzbot and verify it from outside.** **[APPROVAL: exposes]** sends each
`/whoami` visitor's user agent, address, JA4 and signature headers to the API.

```sh
gh run list --repo thedtripp/plzbot.me --workflow deploy.yml --branch main --limit 1
export PLZ_IP=34.41.83.57 API_URL=https://agent-fingerprints-api-xpe3glb3da-uc.a.run.app
read PLZ_PROJECT PLZ_VM PLZ_ZONE <<< "$(for p in $(gcloud projects list --format='value(projectId)'); do gcloud compute instances list --project $p --quiet --filter="networkInterfaces[0].accessConfigs[0].natIP=$PLZ_IP" --format='value(name,zone.basename())' 2>/dev/null | sed "s/^/$p /"; done | head -1)"
printf 'PLZBOT_CHECK_API_URL=%s\nPLZBOT_CHECK_API_KEY=%s\nPLZBOT_CHECK_API_ID_TOKEN=metadata\n' "$API_URL" "$(cat ~/plzbot-check-api-key)" | gcloud compute ssh $PLZ_VM --zone $PLZ_ZONE --project $PLZ_PROJECT --command 'D=$(sudo docker ps --filter label=com.docker.compose.service=plzbot --format "{{.Label \"com.docker.compose.project.working_dir\"}}" | head -1) && sudo test -f "$D/.env" && sudo sed -i "/^PLZBOT_CHECK_API_\(URL\|KEY\|ID_TOKEN\)=/d" "$D/.env" && { echo; cat; } | sudo tee -a "$D/.env" >/dev/null && sudo chmod 600 "$D/.env" && cd "$D" && sudo docker compose up -d && sleep 20 && sudo docker compose ps plzbot'
curl -sS -A 'Mozilla/5.0 (compatible; GPTBot/1.4; +https://openai.com/gptbot)' 'https://plzbot.me.ddtripp.com/whoami?format=json' | grep -o -E '"(status|verdict|reason)": *"[^"]*"'
curl -sS https://plzbot.me.ddtripp.com/whoami | grep -o 'verdict-badge [a-z]*">[^<]*'
echo "Times the key appears in the page: $(curl -sS https://plzbot.me.ddtripp.com/whoami | grep -c -F "$(cat ~/plzbot-check-api-key)")"
```

Expect the last deploy run to be `completed success` (if it is still running, wait and run the
block again), `plzbot` to be `healthy`, then `"status": "ok"` and `"verdict": "contradicted"`
(your Mac is not OpenAI), a verdict badge, and `Times the key appears in the page: 0`. If the
status is `unavailable`, the `reason` says why: "Google sign-in" means block 1 or 2 (the IAM grant
can take a minute or two to apply; run the `curl` lines again), "API key" means block 2.

**4. Delete your local copy of the key** once block 3 passes. It now lives only in Secret Manager
and in `.env` on the VM.

```sh
rm -f ~/plzbot-check-api-key
```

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
