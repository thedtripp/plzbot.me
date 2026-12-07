# Crawler harvest

Code: `src/server/harvest/`, command `src/server/tools/harvestCrawlers.ts`.

plzbot stores the TLS fingerprint (JA4), HTTP/2 fingerprint and header order of every visit.
Some of those visits are real crawlers: Googlebot, GPTBot, ClaudeBot and others. The public
dataset (agent-fingerprints) has a captured JA4 for only a few of them. The crawler harvest
finds the crawler visits plzbot already has, proves each one is genuine, and writes the
captures in the dataset's format, ready for a dataset pull request.

## What it does

1. **Finds claims.** It reads the user agent of every stored fingerprint and keeps those that
   claim a crawler whose operator publishes a check: an IP feed, or forward-confirmed reverse
   DNS. The list comes from the dataset (`src/server/harvest/crawlers.ts`, generated from
   `data/agents.json`). A user agent naming two different crawlers is ambiguous and skipped, and
   the dataset's documented non-claims are honoured (Claude Code's `Claude-User (claude-code/...)`
   is not Anthropic's fetcher).
2. **Verifies each claim without trusting the user agent.** For each claimed agent and address,
   once:
   - With `PLZBOT_CHECK_API_URL` set (and `PLZBOT_CHECK_API_KEY`), it asks the Agent Fingerprints
     API (`POST /v1/check` with the user agent, address, JA4 and the time of the latest visit).
     Only a `verified` verdict counts. The API checks the IP feed as it was at that time, then
     reverse DNS. The API is a private Cloud Run service, so for a `*.run.app` URL the tool also
     sends a Google ID token from the VM's metadata server, as `/whoami` does
     (`PLZBOT_CHECK_API_ID_TOKEN`, see `deploy/README.md`). If it cannot get one, no claim is
     verified (`api_id_token_unavailable`). A failed attempt is remembered for a minute, so the run
     fails fast instead of waiting on the metadata server for every claim.
   - Otherwise it checks here: the agent's IP feed snapshots from a local dataset checkout
     (`--dataset`; the address must be in every snapshot the dataset holds), then
     forward-confirmed reverse DNS (the PTR name must be under the operator's documented domain
     and resolve back to the address). Without `--dataset`, agents verified only by an IP feed
     (GPTBot, ClaudeBot, PerplexityBot and most AI crawlers) cannot be verified here.
   - The summary and every candidate file say which one was used (`verification.source`:
     `agent-fingerprints-api` or `local`) and which method passed (`ip-feed`, `fcrdns`).
   - A private or internal address (a proxy in front of the client) is never checked.
3. **Groups and counts.** Verified visits are grouped by agent, JA4, HTTP/2 fingerprint, HTTP
   version and header order, with visit counts, first and last seen, and how many distinct
   networks they came from.

By default it uses page views and API calls (`page_view`, `api_get`): the crawler's own
requests. Browser submissions and MCP captures are left out.

## What it never does

- **It never writes to the database.** Everything is read inside one `READ ONLY` transaction,
  which Postgres enforces, and rolled back at the end.
- **It never reads a human visitor's data.** Only fingerprints whose user agent claims a crawler
  are loaded. Their addresses are the only ones checked, so a human visitor's address is never
  sent to the API or to DNS.
- **Its output holds no IP address, network, hostname or path.** Networks are counted (IPv4 /24,
  IPv6 /48), never written. It writes no cookie or token: header names only, plus the Accept
  value, which goes through the same redaction as everything plzbot stores
  (`src/server/privacy/redact.ts`). The stored documents are already redacted too.
- It contains only verified crawler traffic. An unverified claim is counted in the summary,
  under the reason it failed, and nothing else.

## Running it

It needs the same `PLZBOT_DATABASE_URL` as the server. On the VM, the container already has the
database and, if `/whoami` is set up, the Agent Fingerprints API. First a dry run, which only
prints the summary:

```zsh
cd ~/plzbot.me
docker compose exec plzbot node dist/src/server/tools/harvestCrawlers.js --dry-run
```

Then write the files and copy them out of the container:

```zsh
cd ~/plzbot.me
docker compose exec plzbot node dist/src/server/tools/harvestCrawlers.js --out /tmp/crawler-harvest
docker compose cp plzbot:/tmp/crawler-harvest ./crawler-harvest-$(date +%F)
docker compose exec plzbot rm -rf /tmp/crawler-harvest
```

From your laptop, copy the folder down. Set the three variables to your VM's name, zone and
project first (the same values as in `deploy/README.md`), and use the date the folder was made
on the VM:

```zsh
PLZBOT_VM=my-vm PLZBOT_ZONE=us-west1-b PLZBOT_PROJECT=my-project
gcloud compute scp --recurse "$PLZBOT_VM:~/plzbot.me/crawler-harvest-$(date +%F)" ~/Downloads/ --zone "$PLZBOT_ZONE" --project "$PLZBOT_PROJECT"
```

Or run it from a checkout on your laptop. The first line asks for the database URL (the
`PLZBOT_DATABASE_URL` in the VM's `.env`) without showing it or saving it in your shell history:

```zsh
read -rs "PLZBOT_DATABASE_URL?Database URL: " && export PLZBOT_DATABASE_URL
cd ~/plzbot.me
npm install
npm run harvest-crawlers -- --dry-run --dataset ../agent-fingerprints
npm run harvest-crawlers -- --out ~/Downloads/crawler-harvest-$(date +%F) --dataset ../agent-fingerprints
unset PLZBOT_DATABASE_URL
```

The API cannot be used from the laptop: it is private, and the ID token comes from the VM's
metadata server. To use the API instead of local checks, run the tool inside the plzbot container
on the VM, where `PLZBOT_CHECK_API_URL` and `PLZBOT_CHECK_API_KEY` are already set, and drop
`--dataset`.

Options:

| Option | What it does |
| --- | --- |
| `--dry-run` (or `--summary`) | Print the summary only. Writes nothing. |
| `--out DIR` | Write the files to `DIR`, which must be new or empty. |
| `--since YYYY-MM-DD` | Only visits from that date on. |
| `--kinds a,b` | Visit kinds to use. Default `page_view,api_get`. |
| `--dataset DIR` | A local agent-fingerprints checkout: its current crawler list, and its IP feed snapshots for local checks. |
| `--local` | Check here even when `PLZBOT_CHECK_API_URL` is set. |
| `--max-checks N` | At most N checks (one per agent and address). Default 2000. The rest are reported as `not_checked_limit`. |

Each check is one API call, so a run costs at most `--max-checks` calls against the API key.

## What it writes

```
crawler-harvest-2026-12-07/
  summary.md                    one row per agent and fingerprint; claims per agent; reasons left out
  summary.json                  the same counts, machine-readable
  candidates/<record-id>.json   one per verified agent
```

A candidate file (`format: plzbot-crawler-harvest/1`) holds:

- `record_id`: the dataset record (the API's `matched_record_id`, or the claimed record locally).
- `captures`: every verified fingerprint: JA4 and whether the dataset already has it
  (`ja4_in_dataset`), HTTP/2 fingerprint and pseudo-header order, HTTP version, ALPN, header
  names in wire order, Accept, the user agents seen, visits, distinct networks, first and last
  seen, visit kinds, and how each visit was verified.
- `identity_patch.tls` and `identity_patch.headers`: the same data in the shapes of the
  dataset's `identity.tls` and `identity.headers` (`schema/agent.schema.json`). The most recent
  capture is in `tls.ja4` and `tls.http2_fingerprint`, dated by `captured_on`; every other one is
  in `tls.other_captures`, newest first. This is how the dataset's own importer
  (`tools/import_plzbot.py`) merges captures.
- `identity_patch.user_agent_samples`: the verified user agents, each matched by the record's
  pattern.
- `source`, `harvested_on`, `verification` (`source`, methods, dataset commit): provenance.

The tests check that `identity_patch` validates against the dataset's schema (a copy of the
subschemas is in `tests/fixtures/agent-fingerprints-identity.schema.json`) and its capture-status
rule, and that no output file holds an address, path, cookie or token.

## Turning the results into a dataset pull request

Review `summary.md` first. Rows marked "New JA4: yes" are what the dataset is missing. Then hand
the folder to an agent with a message like this:

> Here is a crawler harvest from plzbot.me: `~/Downloads/crawler-harvest-2026-12-07`. Read
> `docs/CRAWLER_HARVEST.md` in plzbot.me ("Turning the results into a dataset pull request")
> and open one dataset pull request per agent with new captures.

What the agent does, in a new branch of agent-fingerprints, for each file in `candidates/`:

1. Find the record with id `record_id` in `data/agents.json`. Skip the file if there is none.
2. Merge `identity_patch.tls` into the record's `identity.tls` with the importer's rules
   (`merge_tls` in `tools/import_plzbot.py`): the capture with the latest `captured_on` goes in
   `ja4` / `http2_fingerprint` / `captured_on`; every other capture, including the one it
   replaces, goes in `other_captures`, newest first, one entry per fingerprint. Never drop an
   existing capture. Set `capture_status` to `captured`.
3. If the record's `identity.headers` is still a placeholder (`header_order_notes` like "To be
   captured"), replace it with `identity_patch.headers`. Otherwise leave it, and mention the
   observed order in the pull request.
4. For each sample in `identity_patch.user_agent_samples` that no `user_agents` entry already
   lists, add an entry with the record's existing pattern, that sample, `source` set to the
   candidate's `source`, and `last_verified` set to `harvested_on`.
5. Add the candidate's `source` to the record's `sources`.
6. Write the file in canonical format, regenerate the pages and check everything, as
   `CONTRIBUTING.md` says:

   ```zsh
   python3 -c "import json; p='data/agents.json'; d=json.load(open(p)); open(p,'w').write(json.dumps(d, indent=2, sort_keys=True) + '\n')"
   python3 tools/build_preview.py
   python3 tools/build_agentdex.py
   python3 tools/validate.py
   python3 -m unittest discover -s tests
   ```

7. In the pull request description, say how and when the capture was made (the candidate's
   `source` and `verification`), paste the agent's rows from `summary.md`, and give the visit
   count and number of distinct networks. Never paste an address, hostname or path: the
   harvest output holds none, and the dataset does not accept them.

Do not commit the harvest folder itself to either repository.

## Limits

- The API checks a visit's address against the feed as it was on the day of the latest visit
  from that address. Local reverse DNS is checked as of today, so an address that moved since
  the visit is judged by today's DNS.
- Local IP feed checks are stricter than the API's: an address must be in every snapshot the
  dataset holds, so one added to a feed later is not verified here.
- Each stored fingerprint keeps the document of its first visit. The JA4, HTTP/2 fingerprint and
  header order are part of the fingerprint's hash, so they are the same for every visit grouped
  under it.
- plzbot does not compute JA4H, so `tls.ja4h` is always null.
- `crawlers.ts` is a copy of the dataset's crawler list. Refresh it when the dataset adds an
  agent: `node --import tsx scripts/gen-harvest-crawlers.ts ../agent-fingerprints`, or pass
  `--dataset` to use a checkout directly.
