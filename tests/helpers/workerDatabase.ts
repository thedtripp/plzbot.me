import pg from "pg";

/**
 * Points PLZBOT_TEST_DATABASE_URL at this worker's own database, `<name>_w<worker>` on the same server, creating it the
 * first time. A worker runs its files one after another, so no two files share a database at the same moment.
 */
const SHARED = "PLZBOT_TEST_SHARED_DATABASE_URL";
const shared = process.env[SHARED] ?? process.env.PLZBOT_TEST_DATABASE_URL;

if (shared) {
  process.env[SHARED] = shared; // a worker process outlives a file, and the next one must not add a second suffix
  const url = new URL(shared);
  const name = `${decodeURIComponent(url.pathname.slice(1))}_w${process.env.VITEST_POOL_ID}`;
  const client = new pg.Client({ connectionString: shared });
  await client.connect();
  try {
    const { rowCount } = await client.query("SELECT 1 FROM pg_database WHERE datname = $1", [name]);
    if (!rowCount) await client.query(`CREATE DATABASE ${client.escapeIdentifier(name)}`);
  } finally {
    await client.end();
  }
  url.pathname = `/${encodeURIComponent(name)}`;
  process.env.PLZBOT_TEST_DATABASE_URL = url.href;
}
