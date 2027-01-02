import { describe, it, expect, beforeAll, beforeEach, afterAll } from "vitest";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { loadConfig } from "../../src/server/runtime/config.js";
import { createStore } from "../../src/server/storage/postgres.js";
import { SCHEMA } from "../../src/server/storage/schema.js";
import { SCHEMA_VERSION, observed, type Fingerprint } from "../../src/shared/schema/types.js";

/** Needs a throwaway Postgres (it TRUNCATES tables); skipped unless PLZBOT_TEST_DATABASE_URL is set. */
const DB_URL = process.env.PLZBOT_TEST_DATABASE_URL;
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

const fp = (ua: string, id: string = randomUUID()): Fingerprint => ({
  schemaVersion: SCHEMA_VERSION,
  fingerprintId: id,
  generatedAt: new Date().toISOString(),
  request: { method: "GET", httpVersion: "1.1", target: "/", scheme: "https", receivedAt: new Date().toISOString() },
  server: { network: [], tls: [], http: [observed("http.headers.user_agent", "http", "server", "http_header", ua)], http2: [], clientHints: [], mcp: [] },
  client: null,
  derived: [],
  interpretation: { assessments: [] },
});
const until = async (check: () => boolean | Promise<boolean>) => {
  for (let i = 0; i < 200 && !(await check()); i++) await new Promise((r) => setTimeout(r, 25));
};

describe.skipIf(!DB_URL)("batched saving (Postgres)", () => {
  let db: pg.Pool;
  const count = async (table = "visits") => (await db.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n as number;
  const open = (url = DB_URL!, log: string[] = []) =>
    createStore(loadConfig({ PLZBOT_MODE: "http", PLZBOT_DATABASE_URL: url, PLZBOT_STORE_LIMIT_PER_MINUTE: "0", PLZBOT_STORE_LIMIT_PER_HOUR: "0", PLZBOT_STORE_LIMIT_PER_DAY: "0" }), (m) => log.push(m))!;

  beforeAll(async () => {
    db = new pg.Pool({ connectionString: DB_URL, max: 2 });
    await db.query(SCHEMA);
  });
  beforeEach(() => db.query("TRUNCATE fingerprint_docs, visits, suppressed_fingerprints"));
  afterAll(() => db.end());

  it("holds visits in memory, and writes them before answering a query", async () => {
    const store = open();
    await store.query("SELECT 1");
    for (let i = 0; i < 5; i++) store.save(fp("a"), "page_view");
    store.save(fp("b"), "page_view");
    await new Promise((r) => setTimeout(r, 300));
    expect(await count()).toBe(0);
    expect(await store.query("SELECT 1 FROM visits")).toHaveLength(6);
    expect(await count("fingerprint_docs")).toBe(2);
    await store.close();
  });

  it("writes early once a full batch is waiting", async () => {
    const store = open();
    for (let i = 0; i < 250; i++) store.save(fp("a"), "page_view");
    await until(async () => (await count()) === 250);
    expect(await count()).toBe(250);
    await store.close();
  });

  it("writes what is waiting on close", async () => {
    const store = open();
    store.save(fp("a"), "page_view");
    await store.close();
    expect(await count()).toBe(1);
  });

  it("skips a visit the database rejects without losing the others", async () => {
    const log: string[] = [];
    const store = open(DB_URL, log);
    store.save(fp("a"), "page_view");
    store.save(fp("bad", "not-a-uuid"), "page_view");
    store.save(fp("c"), "page_view");
    await store.flush();
    expect(await count()).toBe(2);
    expect(log.filter((l) => l.includes("not-a-uuid"))).toHaveLength(1);
    await store.close();
  });

  it("keeps visits while the database is unreachable, up to a limit, and writes them once it is back", async () => {
    const target = new URL(DB_URL!);
    let up = false;
    const sockets = new Set<net.Socket>();
    const gate = net.createServer((c) => {
      if (!up) return void c.destroy();
      const s = net.connect(Number(target.port || 5432), target.hostname);
      for (const x of [c, s]) sockets.add(x.on("error", () => {}));
      c.pipe(s).pipe(c);
    });
    await new Promise<void>((r) => gate.listen(0, "127.0.0.1", r));
    const url = new URL(DB_URL!);
    url.hostname = "127.0.0.1";
    url.port = String((gate.address() as net.AddressInfo).port);

    const log: string[] = [];
    const store = open(url.toString(), log);
    for (let i = 0; i < 1005; i++) store.save(fp("a"), "page_view");
    await store.flush();
    expect(await count()).toBe(0);
    expect(log.filter((l) => l.includes("not keeping more"))).toHaveLength(1);
    // Written once, not once per visit: a sleeping database must not be tried again and again.
    expect(log.filter((l) => l.includes("could not write")).length).toBeLessThanOrEqual(2);

    up = true;
    await store.flush();
    expect(await count()).toBe(1000);
    await store.close();
    sockets.forEach((s) => s.destroy());
    await new Promise((r) => gate.close(r));
  });

  it("writes waiting visits when the server is stopped with a connection still open", async () => {
    const port = await new Promise<number>((resolve) => {
      const s = net.createServer().listen(0, "127.0.0.1", () => {
        const p = (s.address() as net.AddressInfo).port;
        s.close(() => resolve(p));
      });
    });
    const child = spawn(process.execPath, ["--import", "tsx", "src/server/index.ts"], {
      cwd: repoRoot,
      env: { ...process.env, PLZBOT_MODE: "tls", PLZBOT_HOST: "127.0.0.1", PLZBOT_PORT: String(port), PLZBOT_DATABASE_URL: DB_URL },
    });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const exited = new Promise((r) => child.once("exit", r));
    try {
      // A whole server process starts here, which takes several seconds when all the test files start at once.
      const up = () => out.includes("storage enabled") && out.includes("listening on");
      for (let i = 0; i < 4 && !up(); i++) await until(up);
      expect(up(), out).toBe(true);
      const c = tls.connect({ port, host: "127.0.0.1", rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] });
      c.on("error", () => {});
      let reply = "";
      c.on("data", (d) => (reply += d));
      c.write("GET /api/v1/fingerprint HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
      await until(() => reply.includes("fingerprintId"));
      expect(await count()).toBe(0);
      const started = Date.now();
      child.kill("SIGTERM");
      await exited;
      expect(Date.now() - started).toBeLessThan(6000);
      expect(await count()).toBe(1);
      c.destroy();
    } finally {
      child.kill("SIGKILL");
    }
  }, 40000);
});
