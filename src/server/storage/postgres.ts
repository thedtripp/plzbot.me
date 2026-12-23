import pg from "pg";
import type { Fingerprint } from "../../shared/schema/types.js";
import type { RuntimeConfig } from "../runtime/config.js";
import { describeVisit } from "./dedupe.js";
import { redactFingerprint } from "../privacy/redact.js";
import { migrateLegacy } from "./legacy.js";
import { StorageLimiter, limiterKey } from "./rateLimit.js";
import type { VisitFields } from "./dedupe.js";
import { INSERT_VISIT, SCHEMA, visitParams } from "./schema.js";

/** page_view = HTML request, api_get = GET /api/v1/fingerprint, client_submit = browser POST, mcp = fingerprint_me tool call, mcp_initialize = MCP initialize handshake capture. */
export type FingerprintKind = "page_view" | "api_get" | "client_submit" | "mcp" | "mcp_initialize";

export interface FingerprintStore {
  /**
   * Fire-and-forget: never throws and never blocks the request. The visit waits in memory and is
   * written with the others (see PLZBOT_STORE_FLUSH_MINUTES), so a crash loses what is waiting.
   */
  save(fp: Fingerprint, kind: FingerprintKind): void;
  /** Read-only helper for the analysis page. Writes waiting visits first, so results are up to date. */
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  /** Write waiting visits and the counts of rate-limited ones to the database now. Never throws. */
  flush(): Promise<void>;
  close(): Promise<void>;
}

// Visits are written in batches because every write keeps serverless compute (Neon, which sleeps
// after 5 idle minutes and bills the time awake) running for at least that long.
const FLUSH_AT_VISITS = 250; // write early once this many wait, so memory and shutdown time stay small
const MAX_WAITING = 1000; // if the database is down, stop queueing instead of growing memory forever
const RETRY_AFTER_MS = 15 * 60_000; // after a failed write, how long a full batch waits before trying again
const SIZE_CHECK_EVERY_MS = 60 * 60_000;

interface WaitingVisit {
  fp: Fingerprint;
  visit: VisitFields;
  kind: FingerprintKind;
}

/** An error in this row's own data (SQLSTATE classes 22 and 23): trying again cannot help. */
const isBadRow = (err: unknown) => /^2[23]/.test((err as { code?: string }).code ?? "");

export function createStore(config: RuntimeConfig, log: (msg: string) => void): FingerprintStore | null {
  if (!config.databaseUrl) return null;
  const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 4, connectionTimeoutMillis: 5000, statement_timeout: 15_000 });
  pool.on("error", (err) => log(`[store] ${err.message}`));

  const limiter = new StorageLimiter([
    { name: "fast", windowMs: 60_000, max: config.storeLimitPerMinute },
    { name: "medium", windowMs: 3_600_000, max: config.storeLimitPerHour },
    { name: "slow", windowMs: 86_400_000, max: config.storeLimitPerDay },
  ]);

  let schemaReady: Promise<unknown> | null = null;
  const ensureSchema = () =>
    (schemaReady ??= pool
      .query(SCHEMA)
      .then(() => migrateLegacy(pool, log)) // never throws; a failed migration is retried on next start
      .catch((err) => {
        schemaReady = null; // retry at the next write
        throw err;
      }));

  // Counts of visits not recorded, keyed by hour|ip|tier; written together with the waiting visits.
  let suppressed = new Map<string, { hour: string; ip: string; tier: string; n: number }>();
  const countSuppressed = (ip: string | null, tier: string) => {
    const hour = new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000).toISOString();
    const addr = ip ?? "0.0.0.0"; // inet cannot be NULL in the key; 0.0.0.0 = no usable address
    const key = `${hour}|${addr}|${tier}`;
    const row = suppressed.get(key);
    if (row) row.n++;
    else suppressed.set(key, { hour, ip: addr, tier, n: 1 });
  };

  const writeSuppressed = async () => {
    const batch = suppressed;
    suppressed = new Map();
    try {
      for (const [k, r] of [...batch]) {
        await pool.query(
          `INSERT INTO suppressed_fingerprints (hour, ip, tier, n) VALUES ($1, $2, $3, $4)
           ON CONFLICT (hour, ip, tier) DO UPDATE SET n = suppressed_fingerprints.n + EXCLUDED.n`,
          [r.hour, r.ip, r.tier, r.n],
        );
        batch.delete(k); // written: a later failure must not count it again
      }
    } catch (err) {
      for (const [k, r] of batch) {
        const again = suppressed.get(k);
        if (again) again.n += r.n;
        else suppressed.set(k, r);
      }
      throw err;
    }
  };

  let waiting: WaitingVisit[] = [];
  /** Writes `items` a few at a time. Those that could not be written go back in the queue, and the error is thrown. */
  const writeVisits = async (items: WaitingVisit[]) => {
    const todo = [...items];
    const failed: WaitingVisit[] = [];
    let error: unknown = null;
    const worker = async () => {
      while (!error && todo.length > 0) {
        const item = todo.shift()!;
        const { fp, visit, kind } = item;
        try {
          await pool.query(INSERT_VISIT, visitParams(fp, visit, fp.fingerprintId, fp.request.receivedAt, kind, visit.ip));
        } catch (err) {
          if (isBadRow(err)) log(`[store] could not save fingerprint ${fp.fingerprintId}: ${(err as Error).message}`);
          else {
            error = err;
            failed.push(item);
          }
        }
      }
    };
    await Promise.all(Array.from({ length: 4 }, worker));
    if (error) {
      waiting = [...failed, ...todo, ...waiting];
      throw error;
    }
  };

  let nextTryAt = 0;
  let flushing: Promise<void> | null = null;
  const flush = (): Promise<void> => (flushing ??= writeAll().finally(() => (flushing = null)));
  const writeAll = async () => {
    try {
      let wrote = false;
      while (waiting.length > 0 || suppressed.size > 0) {
        await ensureSchema();
        const batch = waiting;
        waiting = [];
        // The first visit with each fingerprint goes first, because its document is the one kept.
        const seen = new Set<string>();
        const first = batch.filter((w) => !seen.has(w.visit.hash) && seen.add(w.visit.hash));
        const firstSet = new Set(first);
        const rest = batch.filter((w) => !firstSet.has(w));
        try {
          await writeVisits(first);
        } catch (err) {
          waiting = [...waiting, ...rest];
          throw err;
        }
        await writeVisits(rest);
        if (suppressed.size > 0) await writeSuppressed();
        wrote = true;
      }
      nextTryAt = 0;
      if (wrote && Date.now() - lastSizeCheckAt >= SIZE_CHECK_EVERY_MS) void checkSize();
    } catch (err) {
      nextTryAt = Date.now() + RETRY_AFTER_MS;
      log(`[store] could not write to the database; ${waiting.length} visit(s) waiting: ${(err as Error).message}`);
    }
  };

  // Overall size guard: past the cap, stop recording visits (they are counted as tier "size").
  // Checked at startup and opportunistically after writes, at most hourly. A timer would
  // query an idle database forever and keep serverless compute (Neon) from scaling to zero.
  let overCap = false;
  let lastSizeCheckAt = 0;
  const checkSize = async () => {
    if (config.storeMaxTableMb <= 0) return;
    lastSizeCheckAt = Date.now();
    try {
      await ensureSchema();
      const { rows } = await pool.query<{ bytes: string }>(
        "SELECT (pg_total_relation_size('visits') + pg_total_relation_size('fingerprint_docs'))::bigint AS bytes",
      );
      const over = Number(rows[0]?.bytes ?? 0) > config.storeMaxTableMb * 1024 * 1024;
      if (over !== overCap) log(over ? `[store] stored data passed ${config.storeMaxTableMb} MB: saving paused, counting only` : "[store] stored data back under the cap: saving resumed");
      overCap = over;
    } catch (err) {
      log(`[store] size check failed: ${(err as Error).message}`);
    }
  };

  // Verify the connection and create the tables at startup; a failure is logged, and saves retry.
  ensureSchema().then(
    () => {
      log("[store] fingerprint storage enabled");
      void checkSize();
    },
    (err) => log(`[store] database unreachable (${err.message}); will retry at the next write`),
  );
  const timer = config.storeFlushMinutes > 0 ? setInterval(() => void flush(), Math.min(config.storeFlushMinutes, 1440) * 60_000) : null;
  timer?.unref();
  let full = false;

  return {
    save(original, kind) {
      // The collectors already redact secrets; this second pass guards anything added later.
      const fp = redactFingerprint(original);
      const visit = describeVisit(fp);
      const denied = overCap ? "size" : limiter.check(limiterKey(visit.ip));
      if (denied) {
        countSuppressed(visit.ip, denied);
        return;
      }
      if (waiting.length >= MAX_WAITING) {
        if (!full) log(`[store] ${MAX_WAITING} visits are waiting for the database: not keeping more until it is back`);
        full = true;
        return;
      }
      full = false;
      waiting.push({ fp, visit, kind });
      const writeNow = config.storeFlushMinutes <= 0 || waiting.length >= FLUSH_AT_VISITS;
      if (writeNow && Date.now() >= nextTryAt) void flush();
    },
    async query(sql, params = []) {
      await ensureSchema();
      await flush();
      return (await pool.query(sql, params)).rows;
    },
    flush,
    async close() {
      if (timer) clearInterval(timer);
      await flush();
      await pool.end().catch(() => {});
    },
  };
}
