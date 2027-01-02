import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import pg from "pg";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";
import { createStore, type FingerprintStore, type FingerprintKind } from "../../src/server/storage/postgres.js";
import { describeVisit } from "../../src/server/storage/dedupe.js";
import { INSERT_VISIT, visitParams } from "../../src/server/storage/schema.js";
import { redactStoredRows } from "../../src/server/storage/redactStored.js";
import type { Fingerprint } from "../../src/shared/schema/types.js";
import { resetStoreTables } from "../helpers/db.js";

/**
 * A visitor's secrets (cookies, Authorization, API keys, tokens in the query string) must never be
 * stored or returned. Every route that builds a fingerprint is hit with the same secret-laden
 * request; neither the responses nor anything saved may contain a secret.
 */

const SECRETS = [
  "sess-VALUE-1111", "bearer-VALUE-2222", "apikey-VALUE-3333", "query-VALUE-4444", "refq-VALUE-5555", "amz-VALUE-6666",
  "hmac-VALUE-7777", "envoy-VALUE-8888", "semi-VALUE-9999", "nameless-VALUE-0000",
];
const SECRET_HEADERS = {
  cookie: `sid=${SECRETS[0]}; theme=dark; ${SECRETS[9]}`,
  authorization: `Bearer ${SECRETS[1]}`,
  "x-api-key": SECRETS[2],
  referer: `https://elsewhere.example/reset?token=${SECRETS[4]}`,
  "x-amz-security-token": SECRETS[5],
  "x-shopify-hmac-sha256": SECRETS[6],
  "x-envoy-original-path": `/reset?token=${SECRETS[7]}`,
  "user-agent": "redaction-test/1.0",
};
const QUERY = `?access_token=${SECRETS[3]}&utm_source=test;sig=${SECRETS[8]}`;

function request(port: number, method: string, path: string, body?: unknown): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        headers: { ...SECRET_HEADERS, ...(body ? { "content-type": "application/json", accept: "application/json, text/event-stream" } : {}) },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      },
    );
    req.on("error", reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

/** Every route that fingerprints the caller, all sent with the secret headers and query. Returns the response bodies. */
async function hitEveryRoute(port: number): Promise<string[]> {
  return [
    await request(port, "GET", `/${QUERY}`),
    await request(port, "GET", `/api/v1/fingerprint${QUERY}`),
    await request(port, "POST", `/api/v1/fingerprint/client${QUERY}`, { navigator: [] }),
    await request(port, "POST", `/mcp${QUERY}`, {
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "redaction-test", version: "1" } },
    }),
    await request(port, "POST", `/mcp${QUERY}`, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "fingerprint_me", arguments: {} } }),
  ];
}

function expectNoSecrets(text: string): void {
  for (const s of SECRETS) expect(text, `leaked ${s}`).not.toContain(s);
}

class FakeStore implements FingerprintStore {
  saves: { fp: Fingerprint; kind: FingerprintKind }[] = [];
  save(fp: Fingerprint, kind: FingerprintKind): void {
    this.saves.push({ fp, kind });
  }
  async query<T = Record<string, unknown>>(): Promise<T[]> {
    return [];
  }
  async flush(): Promise<void> {}
  async close(): Promise<void> {}
}

describe("secrets in a visitor's request are redacted before anything sees them", () => {
  let server: http.Server;
  let port: number;
  // A store that keeps exactly what the app hands it: this proves the collectors redact, before the store's own second pass.
  const store = new FakeStore();

  beforeAll(async () => {
    server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http" }), store));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as any).port;
  });

  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("returns no secret from any route, and hands none to the store", async () => {
    const bodies = await hitEveryRoute(port);
    for (const b of bodies) expectNoSecrets(b);
    const deadline = Date.now() + 5000;
    while (new Set(store.saves.map((s) => s.kind)).size < 5 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
    expect(new Set(store.saves.map((s) => s.kind))).toEqual(new Set(["page_view", "api_get", "client_submit", "mcp_initialize", "mcp"]));
    expectNoSecrets(JSON.stringify(store.saves));
  });

  it("keeps header names, order, the auth scheme and cookie names as fingerprint signal", async () => {
    const fp = JSON.parse(await request(port, "GET", `/api/v1/fingerprint${QUERY}`)) as Fingerprint;
    const obs = (id: string) => fp.server.http.find((o) => o.id === id)!;
    const raw = obs("http.headers_raw").raw as string[];
    const value = (name: string) => raw[raw.findIndex((n, i) => i % 2 === 0 && n.toLowerCase() === name) + 1];
    expect(value("authorization")).toBe("Bearer [redacted]");
    expect(value("cookie")).toBe("sid=[redacted]; theme=[redacted]; [redacted]");
    expect(value("x-api-key")).toBe("[redacted]");
    expect(value("user-agent")).toBe("redaction-test/1.0");
    expect(obs("http.header_order").raw).toEqual(raw.filter((_, i) => i % 2 === 0));
    expect(obs("http.headers.cookie_names").raw).toEqual(["sid", "theme", "[redacted]"]);
    expect(obs("http.headers.authorization_present").raw).toBe(true);
    expect(obs("http.target").raw).toBe("/api/v1/fingerprint?access_token=[redacted]&utm_source=test;sig=[redacted]");
    expect(fp.request.target).toBe("/api/v1/fingerprint?access_token=[redacted]&utm_source=test;sig=[redacted]");
  });
});

/**
 * Needs a throwaway Postgres (it TRUNCATES the storage tables). Skipped unless set:
 *   PLZBOT_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:54329/plzbot_test npm test
 */
const DB_URL = process.env.PLZBOT_TEST_DATABASE_URL;

describe.skipIf(!DB_URL)("stored fingerprints never contain a visitor's secrets (Postgres)", () => {
  let db: pg.Pool;
  let store: FingerprintStore;
  let server: http.Server;
  let port: number;

  const dump = async () =>
    JSON.stringify([
      (await db.query("SELECT doc FROM fingerprint_docs")).rows,
      (await db.query("SELECT target, host, hostname FROM visits")).rows,
    ]);

  beforeAll(async () => {
    const config = loadConfig({ PLZBOT_MODE: "http", PLZBOT_DATABASE_URL: DB_URL, PLZBOT_STORE_FLUSH_MINUTES: "0" });
    store = createStore(config, () => {})!;
    db = new pg.Pool({ connectionString: DB_URL, max: 2 });
    await resetStoreTables(db);
    await db.query("DROP TABLE IF EXISTS fingerprints_legacy");
    server = http.createServer(createApp(config, store));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as any).port;
  });

  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await store.close();
    await db.query("DROP TABLE IF EXISTS fingerprints_legacy");
    await db.end();
  });

  it("stores the visits with every secret redacted", async () => {
    await hitEveryRoute(port);
    const deadline = Date.now() + 5000;
    let n = 0;
    while (n < 5 && Date.now() < deadline) {
      n = (await db.query("SELECT count(*)::int AS n FROM visits")).rows[0].n;
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(n).toBe(5);
    const text = await dump();
    expectNoSecrets(text);
    expect(text).toContain("Bearer [redacted]");
  });

  it("cleans rows saved before redaction existed, without changing their hash", async () => {
    await db.query("TRUNCATE fingerprint_docs, visits");
    // Build a real fingerprint, then put the secrets back in, as an older release would have saved it.
    const fp = JSON.parse(await request(port, "GET", "/api/v1/fingerprint")) as Fingerprint;
    await store.flush(); // The request's own visit is saved in the background. Wait for it, or it can land after the next line.
    await db.query("TRUNCATE fingerprint_docs, visits"); // drop the visit the request itself saved
    fp.request.target = `/api/v1/fingerprint${QUERY}`;
    const raw = fp.server.http.find((o) => o.id === "http.headers_raw")!;
    raw.raw = Object.entries(SECRET_HEADERS).flat();
    fp.server.http.find((o) => o.id === "http.target")!.raw = fp.request.target;
    const visit = describeVisit(fp);
    await db.query(INSERT_VISIT, visitParams(fp, visit, fp.fingerprintId, fp.request.receivedAt, "api_get", visit.ip));
    // And an old one-document-per-visit table with the same secrets.
    await db.query("CREATE TABLE fingerprints_legacy (id uuid PRIMARY KEY, seen_at timestamptz, kind text, client_ip inet, doc jsonb)");
    await db.query("INSERT INTO fingerprints_legacy VALUES ($1, now(), 'api_get', '127.0.0.1', $2::jsonb)", [fp.fingerprintId, JSON.stringify(fp)]);
    for (const s of SECRETS.filter((s) => !s.startsWith("refq"))) expect(await dump() + JSON.stringify((await db.query("SELECT doc FROM fingerprints_legacy")).rows)).toContain(s);

    const dry = await redactStoredRows(db, { apply: false });
    expect(dry.tables).toEqual({
      fingerprint_docs: { scanned: 1, changed: 1 },
      visits: { scanned: 1, changed: 1 },
      fingerprints_legacy: { scanned: 1, changed: 1 },
    });
    expect(await dump()).toContain(SECRETS[1]); // a dry run writes nothing

    await redactStoredRows(db, { apply: true });
    expectNoSecrets(await dump());
    expectNoSecrets(JSON.stringify((await db.query("SELECT doc FROM fingerprints_legacy")).rows));
    const rows = (await db.query("SELECT hash FROM fingerprint_docs")).rows;
    expect(rows).toEqual([{ hash: visit.hash }]);
    expect((await db.query("SELECT target FROM visits")).rows[0].target).toBe("/api/v1/fingerprint?access_token=[redacted]&utm_source=test;sig=[redacted]");

    const again = await redactStoredRows(db, { apply: true });
    expect(Object.values(again.tables).every((t) => t.changed === 0)).toBe(true);
  });
});
