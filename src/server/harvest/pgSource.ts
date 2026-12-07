import type pg from "pg";
import type { Fingerprint } from "../../shared/schema/types.js";
import type { HarvestSource } from "./harvest.js";
import type { ClaimedVisit } from "./types.js";

/**
 * Reads plzbot's tables (storage/schema.ts) inside one READ ONLY transaction, so the harvest
 * cannot write to the database even by mistake: Postgres refuses any write in it. The
 * transaction is rolled back at the end. It works through connection poolers too (no session
 * settings are changed).
 */

const PAGE = 1000;
const UA_PATH = '$.server.http[*] ? (@.id == "http.headers.user_agent" && @.status == "observed").raw';

export interface ReadOnlySession {
  source: HarvestSource;
  close(): Promise<void>;
}

export async function openReadOnly(pool: pg.Pool): Promise<ReadOnlySession> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN TRANSACTION READ ONLY");
  } catch (err) {
    client.release();
    throw err;
  }
  const source: HarvestSource = {
    async *userAgents() {
      let after: string | null = null;
      for (;;) {
        const rows: { hash: string; ua: string | null }[] = (
          await client.query(
            `SELECT hash, jsonb_path_query_first(doc, '${UA_PATH}') #>> '{}' AS ua
             FROM fingerprint_docs ${after === null ? "" : "WHERE hash > $1"} ORDER BY hash LIMIT ${PAGE}`,
            after === null ? [] : [after],
          )
        ).rows;
        if (rows.length === 0) return;
        yield rows;
        after = rows[rows.length - 1]!.hash;
      }
    },
    async docs(hashes) {
      if (hashes.length === 0) return [];
      return (await client.query<{ hash: string; doc: Fingerprint }>("SELECT hash, doc FROM fingerprint_docs WHERE hash = ANY($1)", [hashes])).rows;
    },
    async visits(hashes, kinds, since) {
      if (hashes.length === 0) return [];
      const rows = (
        await client.query<{ fingerprint: string; seen_at: Date; kind: string; ip: string }>(
          `SELECT fingerprint, seen_at, kind, host(client_ip) AS ip FROM visits
           WHERE fingerprint = ANY($1) AND kind = ANY($2) AND client_ip IS NOT NULL
             AND ($3::timestamptz IS NULL OR seen_at >= $3::timestamptz)
           ORDER BY seen_at`,
          [hashes, kinds, since],
        )
      ).rows;
      return rows.map((r): ClaimedVisit => ({ fingerprint: r.fingerprint, seenAt: new Date(r.seen_at).toISOString(), kind: r.kind, ip: r.ip }));
    },
  };
  return {
    source,
    async close() {
      await client.query("ROLLBACK").catch(() => {});
      client.release();
    },
  };
}
