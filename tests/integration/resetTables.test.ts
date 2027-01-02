import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { SCHEMA } from "../../src/server/storage/schema.js";
import { resetStoreTables } from "../helpers/db.js";

const DB_URL = process.env.PLZBOT_TEST_DATABASE_URL;

/** Needs a throwaway Postgres (it TRUNCATES tables); skipped unless PLZBOT_TEST_DATABASE_URL is set. */
describe.skipIf(!DB_URL)("resetStoreTables in a database that already has the tables", () => {
  let db: pg.Pool;
  beforeAll(async () => {
    db = new pg.Pool({ connectionString: DB_URL, max: 3 });
    await db.query(SCHEMA);
  });
  afterAll(() => db.end());

  it("waits for a store that is halfway through its setup, without a deadlock", async () => {
    const half = SCHEMA.indexOf("ALTER TABLE visits");
    expect(half).toBeGreaterThan(0);
    const setup = await db.connect();
    try {
      await setup.query("BEGIN");
      await setup.query(SCHEMA.slice(0, half));
      const reset = resetStoreTables(db).then(() => null, (err: Error) => err.message);
      const waiting = async () => (await db.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'TRUNCATE%'")).rowCount;
      for (let i = 0; i < 100 && !(await waiting()); i++) await new Promise((r) => setTimeout(r, 20));
      expect(await waiting()).toBe(1);
      await setup.query(SCHEMA.slice(half));
      await setup.query("COMMIT");
      expect(await reset).toBeNull();
    } finally {
      setup.release(true);
    }
  });
});
