import type pg from "pg";
import type { Fingerprint } from "../../shared/schema/types.js";
import { redactFingerprint, redactUrl } from "../privacy/redact.js";

/**
 * One-off clean-up of rows saved before secrets were redacted at collection time (see
 * privacy/redact.ts). Rewrites, in place:
 *  - fingerprint_docs.doc (and the docs in fingerprints_legacy / fingerprints, if those tables exist):
 *    credential header values in http.headers_raw, and query values in the target and Referer;
 *  - visits.target: query values.
 * Fingerprint hashes do not change: everything redacted here is outside the hash (dedupe.ts).
 *
 * Dry run unless `apply` is true: it then only counts what it would change. Idempotent: a second
 * run finds nothing to change. Never deletes a row. Run by hand; see docs/ARCHITECTURE.md.
 */

export interface RedactStoredResult {
  apply: boolean;
  /** Per table: rows looked at, and rows that needed (or got) a change. */
  tables: Record<string, { scanned: number; changed: number }>;
}

const PAGE = 200;

async function tableExists(pool: pg.Pool, name: string): Promise<boolean> {
  return Boolean((await pool.query("SELECT to_regclass($1) AS t", [`public.${name}`])).rows[0].t);
}

async function columnExists(pool: pg.Pool, table: string, column: string): Promise<boolean> {
  const r = await pool.query(
    "SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
    [table, column],
  );
  return r.rowCount !== null && r.rowCount > 0;
}

/** Walks `table` in key order, PAGE rows at a time, and rewrites the doc (and target, if any) of rows that change. */
async function redactTable(
  pool: pg.Pool,
  table: string,
  key: string,
  apply: boolean,
  log: (msg: string) => void,
): Promise<{ scanned: number; changed: number }> {
  const hasDoc = await columnExists(pool, table, "doc");
  const hasTarget = await columnExists(pool, table, "target");
  if (!hasDoc && !hasTarget) return { scanned: 0, changed: 0 };
  const cols = [`${key}::text AS k`, hasDoc ? "doc" : "NULL::jsonb AS doc", hasTarget ? "target" : "NULL::text AS target"].join(", ");

  let scanned = 0;
  let changed = 0;
  let after: string | null = null;
  for (;;) {
    const rows: { k: string; doc: Fingerprint | null; target: string | null }[] = (
      await pool.query(
        `SELECT ${cols} FROM ${table} ${after === null ? "" : `WHERE ${key} > $1`} ORDER BY ${key} LIMIT ${PAGE}`,
        after === null ? [] : [after],
      )
    ).rows;
    if (rows.length === 0) break;
    for (const r of rows) {
      scanned++;
      const sets: string[] = [];
      const params: unknown[] = [r.k];
      if (r.doc && typeof r.doc === "object") {
        const clean = redactFingerprint(r.doc);
        if (JSON.stringify(clean) !== JSON.stringify(r.doc)) {
          params.push(JSON.stringify(clean));
          sets.push(`doc = $${params.length}::jsonb`);
        }
      }
      if (typeof r.target === "string") {
        const clean = redactUrl(r.target);
        if (clean !== r.target) {
          params.push(clean);
          sets.push(`target = $${params.length}`);
        }
      }
      if (sets.length === 0) continue;
      changed++;
      if (apply) await pool.query(`UPDATE ${table} SET ${sets.join(", ")} WHERE ${key} = $1`, params);
    }
    after = rows[rows.length - 1]!.k;
  }
  log(`[redact] ${table}: ${scanned} row(s) scanned, ${changed} ${apply ? "redacted" : "would be redacted"}`);
  return { scanned, changed };
}

export async function redactStoredRows(pool: pg.Pool, opts: { apply: boolean; log?: (msg: string) => void }): Promise<RedactStoredResult> {
  const log = opts.log ?? (() => {});
  const result: RedactStoredResult = { apply: opts.apply, tables: {} };
  const tables: [string, string][] = [
    ["fingerprint_docs", "hash"],
    ["visits", "id"],
    ["fingerprints_legacy", "id"],
    ["fingerprints", "id"],
  ];
  for (const [table, key] of tables) {
    if (!(await tableExists(pool, table))) continue;
    result.tables[table] = await redactTable(pool, table, key, opts.apply, log);
  }
  return result;
}
