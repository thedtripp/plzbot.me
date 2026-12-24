/**
 * Read-only: TLS (JA4) and header captures of genuine, verified crawlers from plzbot's stored
 * visits, as candidate captures for the public dataset. See docs/CRAWLER_HARVEST.md.
 *
 *   PLZBOT_DATABASE_URL=postgres://... npm run harvest-crawlers -- --dry-run
 *   PLZBOT_DATABASE_URL=postgres://... npm run harvest-crawlers -- --out ./crawler-harvest
 *
 * In the Docker image: docker compose exec plzbot node dist/src/server/tools/harvestCrawlers.js --dry-run
 *
 * Options:
 *   --out DIR          write candidates/<record-id>.json, summary.md and summary.json to DIR (must be empty or new)
 *   --dry-run          print the summary only; write nothing (also --summary)
 *   --since YYYY-MM-DD only visits from this date on
 *   --kinds a,b        visit kinds to use (default page_view,api_get)
 *   --dataset DIR      a local agent-fingerprints checkout: its crawler list, and its IP feed snapshots for local checks
 *   --local            verify here even if PLZBOT_CHECK_API_URL is set (IP feed snapshots need --dataset; reverse DNS always)
 *   --max-checks N     at most N (agent, address) checks (default 2000)
 *
 * Claims are verified with the Agent Fingerprints API when PLZBOT_CHECK_API_URL is set (and
 * PLZBOT_CHECK_API_KEY), otherwise here. Never writes to the database.
 */
import fs from "node:fs";
import pg from "pg";
import { parseCheckApi } from "../runtime/config.js";
import { CRAWLERS, DATASET_COMMIT } from "../harvest/crawlers.js";
import { FeedSnapshots, readRecords, rulesFromRecords } from "../harvest/dataset.js";
import { harvest } from "../harvest/harvest.js";
import { summaryMarkdown, writeOutput } from "../harvest/output.js";
import { openReadOnly } from "../harvest/pgSource.js";
import { ApiVerifier, LocalVerifier } from "../harvest/verify.js";
import { redactLogText } from "../privacy/redact.js";
import type { Verifier } from "../harvest/types.js";

interface Args {
  out: string | null;
  dryRun: boolean;
  since: string | null;
  kinds: string[] | null;
  dataset: string | null;
  local: boolean;
  maxChecks: number;
}

export function parseArgs(argv: string[]): Args {
  const args: Args = { out: null, dryRun: false, since: null, kinds: null, dataset: null, local: false, maxChecks: 2000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === "--out") args.out = value();
    else if (a === "--dry-run" || a === "--summary") args.dryRun = true;
    else if (a === "--since") {
      args.since = value();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(args.since)) throw new Error("--since must be a date, YYYY-MM-DD");
    } else if (a === "--kinds") args.kinds = value().split(",").map((k) => k.trim()).filter(Boolean);
    else if (a === "--dataset") args.dataset = value();
    else if (a === "--local") args.local = true;
    else if (a === "--max-checks") {
      args.maxChecks = Number(value());
      if (!Number.isInteger(args.maxChecks) || args.maxChecks < 0) throw new Error("--max-checks must be a non-negative integer");
    } else throw new Error(`unknown option ${a}`);
  }
  if (!args.dryRun && !args.out) throw new Error("give --out DIR, or --dry-run to print the summary only");
  return args;
}

async function main(): Promise<void> {
  let args: Args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`harvest-crawlers: ${redactLogText((err as Error).message)}`);
    process.exit(2);
  }
  const url = process.env.PLZBOT_DATABASE_URL ?? process.env.DATABASE_URL;
  if (!url) {
    console.error("Set PLZBOT_DATABASE_URL (or DATABASE_URL) to the database to read.");
    process.exit(2);
  }
  if (args.out && fs.existsSync(args.out) && fs.readdirSync(args.out).length > 0) {
    console.error(`${args.out} is not empty. Give a new or empty folder, so runs are never mixed.`);
    process.exit(2);
  }

  const rules = args.dataset ? rulesFromRecords(readRecords(args.dataset)) : CRAWLERS;
  const api = args.local ? null : parseCheckApi(process.env);
  let verifier: Verifier;
  const feeds = args.dataset && !api ? new FeedSnapshots(args.dataset) : null;
  if (api) {
    verifier = new ApiVerifier(api);
    console.log(`Verifying claims with the Agent Fingerprints API at ${api.baseUrl}.`);
  } else {
    verifier = new LocalVerifier(feeds);
    console.log(
      args.dataset
        ? `Verifying claims here: IP feed snapshots from ${args.dataset}, then forward-confirmed reverse DNS (as of today).`
        : "Verifying claims here with forward-confirmed reverse DNS (as of today). Agents verified only by an IP feed need PLZBOT_CHECK_API_URL or --dataset.",
    );
  }

  const pool = new pg.Pool({ connectionString: url, max: 1, statement_timeout: 120_000 });
  const session = await openReadOnly(pool);
  try {
    const result = await harvest(session.source, {
      rules,
      verifier,
      kinds: args.kinds ?? undefined,
      since: args.since,
      maxChecks: args.maxChecks,
      log: (m) => console.log(m),
    });
    const meta = {
      harvestedOn: new Date().toISOString().slice(0, 10),
      datasetCommit: verifier instanceof ApiVerifier && verifier.datasetCommit ? verifier.datasetCommit : args.dataset ? null : DATASET_COMMIT,
      unreadableSnapshots: feeds?.unreadable.size ?? 0,
    };
    if (args.dryRun) {
      console.log("\nDry run: nothing written.\n");
      console.log(summaryMarkdown(result, meta));
      return;
    }
    const files = writeOutput(args.out!, result, meta);
    console.log(`\nWrote ${files.length} file(s) to ${args.out}:`);
    for (const f of files) console.log(`  ${f}`);
  } finally {
    await session.close();
    await pool.end();
  }
}

if (process.argv[1] && /harvestCrawlers\.(ts|js)$/.test(process.argv[1])) {
  main().catch((err) => {
    console.error(`harvest-crawlers failed: ${redactLogText((err as Error).message)}`);
    process.exit(1);
  });
}
