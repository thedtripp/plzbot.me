/**
 * One-off: redact secrets in fingerprints saved before redaction existed. See docs/ARCHITECTURE.md
 * ("Secrets in visitors' requests") for when and how to run it.
 *
 *   PLZBOT_DATABASE_URL=postgres://... npm run redact-stored            # dry run: counts only
 *   PLZBOT_DATABASE_URL=postgres://... npm run redact-stored -- --apply # rewrites the rows
 *
 * In the Docker image: docker compose exec plzbot node dist/src/server/tools/redactStored.js [--apply]
 */
import pg from "pg";
import { redactStoredRows } from "../storage/redactStored.js";
import { redactLogText } from "../privacy/redact.js";

async function main(): Promise<void> {
  const url = process.env.PLZBOT_DATABASE_URL ?? process.env.DATABASE_URL;
  if (!url) {
    console.error("Set PLZBOT_DATABASE_URL (or DATABASE_URL) to the database to clean.");
    process.exit(2);
  }
  const apply = process.argv.includes("--apply");
  const pool = new pg.Pool({ connectionString: url, max: 1 });
  try {
    console.log(apply ? "Redacting stored rows..." : "Dry run (nothing is written; add --apply to write)...");
    const result = await redactStoredRows(pool, { apply, log: (m) => console.log(m) });
    if (Object.keys(result.tables).length === 0) console.log("No plzbot tables found in this database.");
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(`redact-stored failed: ${redactLogText((err as Error).message)}`);
  process.exit(1);
});
