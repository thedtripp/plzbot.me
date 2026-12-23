import type { ServerResponse } from "node:http";
import type { FingerprintStore } from "./storage/postgres.js";
import { TRAFFIC_SOURCE_JOIN } from "./storage/trafficSource.js";

/**
 * The full export behind GET /api/v1/admin/export: every stored visit in the window ("rows", the
 * same fields as the admin list) plus the fingerprint documents they point at ("details").
 *
 * Documents are stored once per distinct fingerprint, so the export carries each one once too,
 * attached to the newest visit in the window that has it; `fingerprint` joins any row to its
 * document. agent-fingerprints' tools/import_plzbot.py reads the file as it is.
 *
 * Everything is read and written in batches, so memory use does not grow with the window.
 */

const ROW_BATCH = 1000;
const DOC_BATCH = 25;

/** Per-visit columns shared by the admin reports and the export, for use with VISIT_FROM. */
export const VISIT_COLUMNS = `v.id, v.seen_at, v.kind, host(v.client_ip) AS ip, d.ja4, v.hostname, v.host, v.target, v.referrer, src.source, src.medium, src.campaign, src.source_type, v.fingerprint,
    (SELECT o->>'raw' FROM jsonb_array_elements(d.doc->'server'->'http') o WHERE o->>'id' = 'http.headers.user_agent' LIMIT 1) AS ua,
    (SELECT x->'value'->>'name' FROM jsonb_array_elements(d.doc->'derived') x WHERE x->>'id' = 'derived.client_signature' LIMIT 1) AS agent,
    (SELECT x->'value'->>'category' FROM jsonb_array_elements(d.doc->'derived') x WHERE x->>'id' = 'derived.client_signature' LIMIT 1) AS agent_category,
    CASE WHEN jsonb_typeof(d.doc->'interpretation'->'assessments') = 'array' THEN d.doc->'interpretation'->'assessments' ELSE '[]'::jsonb END AS assessments`;
export const VISIT_FROM = `FROM visits v JOIN fingerprint_docs d ON d.hash = v.fingerprint ${TRAFFIC_SOURCE_JOIN}`;

interface ExportRow {
  id: string;
  fingerprint: string;
  /** seen_at with the database's full precision (a JS Date would round it to milliseconds). */
  cursor?: string;
}

/** Write one chunk, waiting for a slow client. Throws once the client has gone, which ends the export. */
async function write(res: ServerResponse, chunk: string): Promise<void> {
  if (res.destroyed || res.writableEnded) throw new Error("client disconnected");
  if (res.write(chunk)) return;
  await new Promise<void>((resolve, reject) => {
    const done = (then: () => void) => () => {
      res.off("drain", onDrain);
      res.off("close", onClose);
      then();
    };
    const onDrain = done(resolve);
    const onClose = done(() => reject(new Error("client disconnected")));
    res.once("drain", onDrain);
    res.once("close", onClose);
  });
}

/** One JSON value per line, comma-separated: the inside of a JSON array. */
const lines = (items: unknown[], first: boolean) => items.map((x, i) => (first && i === 0 ? "\n" : ",\n") + JSON.stringify(x)).join("");

export async function streamExport(store: FingerprintStore, res: ServerResponse, days: number, now = new Date()): Promise<void> {
  // Fixed bounds, so visits recorded while the export runs cannot shift it.
  const until = now.toISOString();
  const from = new Date(now.getTime() - days * 86_400_000).toISOString();

  const nextRows = (after: ExportRow | undefined) =>
    store.query<ExportRow>(
      `SELECT id, seen_at, kind, ip, hostname, host, target, referrer, source, medium, campaign, source_type, ja4, ua, agent, agent_category, jsonb_array_length(assessments)::int AS rules, fingerprint, seen_at::text AS cursor
       FROM (SELECT ${VISIT_COLUMNS} ${VISIT_FROM}
             WHERE v.seen_at >= $1::timestamptz AND v.seen_at <= $2::timestamptz ${after ? "AND (v.seen_at, v.id) < ($4::timestamptz, $5::uuid)" : ""}
             ORDER BY v.seen_at DESC, v.id DESC LIMIT $3) r
       ORDER BY r.seen_at DESC, r.id DESC`,
      after ? [from, until, ROW_BATCH, after.cursor, after.id] : [from, until, ROW_BATCH],
    );

  // The first read happens before any output, so a database error still gets a proper 500.
  let batch = await nextRows(undefined);

  res.statusCode = 200;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("content-disposition", `attachment; filename="plzbot-export-${until.slice(0, 10)}-${days}d.json"`);
  res.setHeader("cache-control", "no-store");
  res.setHeader("x-robots-tag", "noindex, nofollow");
  res.setHeader("x-content-type-options", "nosniff");

  await write(res, `{"exported_at":${JSON.stringify(until)},"from":${JSON.stringify(from)},"days":${days},"rows":[`);
  const newestVisit = new Map<string, string>(); // fingerprint -> its newest visit in the window
  for (let first = true; batch.length > 0; first = false) {
    const last = batch[batch.length - 1]!;
    for (const r of batch) if (!newestVisit.has(r.fingerprint)) newestVisit.set(r.fingerprint, r.id);
    await write(res, lines(batch.map(({ cursor: _cursor, ...row }) => row), first));
    batch = batch.length < ROW_BATCH ? [] : await nextRows(last);
  }

  await write(res, `\n],"details":[`);
  const ids = [...newestVisit.values()];
  for (let i = 0; i < ids.length; i += DOC_BATCH) {
    const details = await store.query(
      `SELECT v.id, v.seen_at, v.kind, host(v.client_ip) AS ip, v.hostname, v.host, v.target, v.fingerprint, d.doc
       FROM visits v JOIN fingerprint_docs d ON d.hash = v.fingerprint WHERE v.id = ANY($1::uuid[])
       ORDER BY v.seen_at DESC, v.id DESC`,
      [ids.slice(i, i + DOC_BATCH)],
    );
    await write(res, lines(details, i === 0));
  }
  res.end("\n]}\n");
}
