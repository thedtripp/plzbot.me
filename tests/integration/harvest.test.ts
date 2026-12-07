import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { CRAWLERS } from "../../src/server/harvest/crawlers.js";
import { harvest } from "../../src/server/harvest/harvest.js";
import { openReadOnly } from "../../src/server/harvest/pgSource.js";
import { LocalVerifier } from "../../src/server/harvest/verify.js";
import { describeVisit } from "../../src/server/storage/dedupe.js";
import { INSERT_VISIT, SCHEMA, visitParams } from "../../src/server/storage/schema.js";
import { JA4, fakeResolver, fixtureRows, memorySource } from "../helpers/harvestFixture.js";

/**
 * The crawler harvest against real plzbot tables. Needs a throwaway Postgres (it TRUNCATES the
 * storage tables). Skipped unless set:
 *   docker run -d --rm -e POSTGRES_PASSWORD=test -e POSTGRES_DB=plzbot_test -p 54329:5432 postgres:16-alpine
 *   PLZBOT_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:54329/plzbot_test npm test
 */
const DB_URL = process.env.PLZBOT_TEST_DATABASE_URL;

describe.skipIf(!DB_URL)("crawler harvest (Postgres)", () => {
  let db: pg.Pool;
  const hashOf = new Map<string, string>();

  beforeAll(async () => {
    db = new pg.Pool({ connectionString: DB_URL, max: 2 });
    await db.query(SCHEMA);
    await db.query("TRUNCATE visits, fingerprint_docs, suppressed_fingerprints");
    for (const row of fixtureRows()) {
      const v = describeVisit(row.doc);
      hashOf.set(row.hash, v.hash);
      for (const visit of row.visits) {
        await db.query(INSERT_VISIT, visitParams(row.doc, { ...v, ip: visit.ip }, crypto.randomUUID(), visit.seenAt, visit.kind, visit.ip));
      }
    }
  });

  afterAll(async () => {
    await db.query("TRUNCATE visits, fingerprint_docs, suppressed_fingerprints");
    await db.end();
  });

  it("finds the same verified crawlers as the in-memory fixture", async () => {
    const session = await openReadOnly(db);
    try {
      const fromDb = await harvest(session.source, { rules: CRAWLERS, verifier: new LocalVerifier(null, fakeResolver()) });
      const fromMemory = await harvest(memorySource(fixtureRows()), { rules: CRAWLERS, verifier: new LocalVerifier(null, fakeResolver()) });
      expect(fromDb.agents.map((a) => [a.rule.id, a.visits, a.groups.map((g) => [g.ja4, g.visits, g.firstSeen, g.lastSeen])])).toEqual(
        fromMemory.agents.map((a) => [a.rule.id, a.visits, a.groups.map((g) => [g.ja4, g.visits, g.firstSeen, g.lastSeen])]),
      );
      expect(fromDb.agents.map((a) => a.rule.id)).toEqual(["google-googlebot"]); // GPTBot needs its IP feed: no --dataset here
      expect(fromDb.agents[0]!.groups.map((g) => g.ja4)).toEqual([JA4.googlebot, JA4.googlebotNew]);
      expect(fromDb.stats.fingerprintsScanned).toBe(fixtureRows().length);
    } finally {
      await session.close();
    }
  });

  it("reads inside a read-only transaction: Postgres refuses any write", async () => {
    let client: pg.PoolClient | null = null;
    const spyPool = {
      connect: async () => (client = await db.connect()),
    } as unknown as pg.Pool;
    const session = await openReadOnly(spyPool);
    try {
      await expect(client!.query("DELETE FROM visits")).rejects.toThrow(/read-only/);
    } finally {
      await session.close();
    }
    const n = await db.query("SELECT count(*)::int AS n FROM visits");
    expect(n.rows[0].n).toBe(fixtureRows().reduce((k, r) => k + r.visits.length, 0));
  });

  it("never loads a human visitor's row", async () => {
    const session = await openReadOnly(db);
    const loaded: string[] = [];
    const docs = session.source.docs.bind(session.source);
    session.source.docs = async (hashes) => {
      loaded.push(...hashes);
      return docs(hashes);
    };
    try {
      await harvest(session.source, { rules: CRAWLERS, verifier: new LocalVerifier(null, fakeResolver()) });
    } finally {
      await session.close();
    }
    expect(loaded).not.toContain(hashOf.get("h1"));
    expect(loaded).not.toContain(hashOf.get("h2"));
    expect(loaded).toContain(hashOf.get("g1"));
  });
});
