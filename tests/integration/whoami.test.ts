import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";

/**
 * GET /whoami against a fake Agent Fingerprints API: what is sent to it, how each answer (and
 * each failure) is shown, and that the page never echoes secrets from the visitor's headers.
 */

const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

interface FakeApi {
  server: http.Server;
  url: string;
  requests: { headers: http.IncomingHttpHeaders; body: any }[];
  respond: (body: any) => { status: number; body: unknown } | "hang";
}

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
}

async function startFakeApi(): Promise<FakeApi> {
  const api = { requests: [], respond: () => ({ status: 500, body: {} }) } as unknown as FakeApi;
  api.server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "null");
      api.requests.push({ headers: req.headers, body });
      const answer = api.respond(body);
      if (answer === "hang") return; // never answers: the page must time out
      res.statusCode = answer.status;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(answer.body));
    });
  });
  api.url = `http://127.0.0.1:${await listen(api.server)}`;
  return api;
}

async function startApp(env: NodeJS.ProcessEnv): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http", ...env })));
  return { server, port: await listen(server) };
}

function get(port: number, path: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: "127.0.0.1", port, path, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
      })
      .on("error", reject);
  });
}

const close = (s: http.Server) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); });

function apiResult(verdict: string, extra: Record<string, unknown> = {}) {
  return {
    verdict,
    explanation: `The fake API says ${verdict}.`,
    claimed_record_ids: ["google-googlebot"],
    matched_record_id: "google-googlebot",
    checks: [
      { signal: "ua", result: "claims_agent", strength: "self_declared", detail: "Claims Googlebot." },
      {
        signal: "ip",
        result: verdict === "verified" ? "vendor_check_passed" : "vendor_check_failed",
        strength: "vendor_check",
        detail: "IP methods.",
        methods: [{ method: "ip-feed", outcome: verdict === "verified" ? "pass" : "fail", detail: "Feed <b>detail</b>." }],
      },
    ],
    evidence: { ja4_match: false, ua_match: true, ua_sample_kind: "declared" },
    record: { id: "google-googlebot", name: "Googlebot", operator: { name: "Google" }, identity: { big: "x".repeat(1000) } },
    dataset: { commit: "0123456789abcdef0123" },
    ...extra,
  };
}

describe("GET /whoami", () => {
  let api: FakeApi;
  let app: { server: http.Server; port: number };

  beforeAll(async () => {
    api = await startFakeApi();
    app = await startApp({ PLZBOT_CHECK_API_URL: api.url + "/", PLZBOT_CHECK_API_KEY: "test-key", PLZBOT_CHECK_API_TIMEOUT_MS: "300", PLZBOT_CHECK_LIMIT_PER_MINUTE: "0", PLZBOT_CHECK_LIMIT_PER_HOUR: "0", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "0", PLZBOT_CHECK_GLOBAL_PER_DAY: "0" });
  });
  afterAll(async () => {
    await close(app.server);
    await close(api.server);
  });

  it("sends the user agent and address to POST /v1/check with the API key, and shows a verified result", async () => {
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const res = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT });
    expect(res.status).toBe(200);
    expect(api.requests).toHaveLength(1);
    expect(api.requests[0]!.headers["x-api-key"]).toBe("test-key");
    expect(api.requests[0]!.body).toEqual({ ua: GOOGLEBOT, ip: "127.0.0.1" }); // no JA4 in HTTP mode, no signature
    expect(res.headers["content-type"]).toMatch(/^text\/html/);
    expect(res.body).toContain('<span class="verdict-badge good">Verified</span>');
    expect(res.body).toContain("Verified is not proof of who sent it.");
    expect(res.body).toContain("Googlebot <span class=\"faint\">(Google)</span>");
    expect(res.body).toContain("Feed &lt;b&gt;detail&lt;/b&gt;."); // API text is escaped
    expect(res.body).toContain("TLS was terminated before this server");
    expect(res.body).toContain("loopback address");
    expect(res.body).not.toContain("<script");
  });

  it("sets a strict CSP and no-store, and is reachable from the home page", async () => {
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const res = await get(app.port, "/whoami");
    expect(res.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(res.headers["content-security-policy"]).not.toContain("script-src");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers.vary).toContain("Accept");
    expect((await get(app.port, "/")).body).toContain('<a href="/whoami">');
  });

  it("shows a contradicted result with its careful wording", async () => {
    api.respond = () => ({ status: 200, body: apiResult("contradicted") });
    const res = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT });
    expect(res.body).toContain('<span class="verdict-badge bad">Contradicted</span>');
    expect(res.body).toContain("Contradicted is strong evidence, not proof.");
  });

  it("answers JSON for ?format=json and Accept: application/json, without the full dataset record", async () => {
    api.respond = () => ({ status: 200, body: apiResult("contradicted") });
    for (const [path, headers] of [["/whoami?format=json", {}], ["/whoami", { accept: "application/json" }]] as const) {
      const res = await get(app.port, path, { "user-agent": GOOGLEBOT, ...headers });
      expect(res.headers["content-type"]).toMatch(/^application\/json/);
      const body = JSON.parse(res.body);
      expect(body.claim.user_agent).toBe(GOOGLEBOT);
      expect(body.claim.recognized_agent.name).toBe("Googlebot");
      expect(body.evidence.ip).toBe("127.0.0.1");
      expect(body.evidence.ja4).toBeNull();
      expect(body.check.status).toBe("ok");
      expect(body.check.verdict).toBe("contradicted");
      expect(body.check.does_not_prove).toContain("strong evidence, not proof");
      expect(body.check.agent).toBe("Googlebot");
      expect(res.body).not.toContain("x".repeat(100));
    }
    const browser = await get(app.port, "/whoami", { accept: "text/html,application/json;q=0.9" });
    expect(browser.headers["content-type"]).toMatch(/^text\/html/);
  });

  it("never sends or shows cookies or Authorization, even when a signature covers them", async () => {
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("claimed") });
    const res = await get(app.port, "/whoami?format=json", {
      "user-agent": "Mozilla/5.0 ChatGPT-User/1.0",
      host: "plzbot.example",
      cookie: "session=SECRET-COOKIE",
      authorization: "Bearer SECRET-TOKEN",
      "signature-agent": '"https://chatgpt.com"',
      "signature-input": 'sig1=("@authority" "signature-agent" "authorization" "cookie");created=1;keyid="k";tag="web-bot-auth"',
      signature: "sig1=:AAAA:",
    });
    const sent = api.requests[0]!.body;
    expect(sent.signed_request).toEqual({
      method: "GET",
      url: "http://plzbot.example/whoami?format=json",
      headers: {
        signature: "sig1=:AAAA:",
        "signature-input": 'sig1=("@authority" "signature-agent" "authorization" "cookie");created=1;keyid="k";tag="web-bot-auth"',
        "signature-agent": '"https://chatgpt.com"',
      },
    });
    expect(JSON.stringify(sent)).not.toContain("SECRET");
    expect(res.body).not.toContain("SECRET");
    expect(JSON.parse(res.body).claim.signed).toBe(true);
    expect(JSON.parse(res.body).claim.signature_agent).toBe('"https://chatgpt.com"');
    expect((await get(app.port, "/whoami", { cookie: "session=SECRET-COOKIE", authorization: "Bearer SECRET-TOKEN" })).body).not.toContain("SECRET");
  });

  it("retries without the signature when the API rejects it as malformed", async () => {
    api.requests = [];
    api.respond = (body) => (body.signed_request ? { status: 400, body: { error: "invalid signed_request" } } : { status: 200, body: apiResult("claimed") });
    const res = await get(app.port, "/whoami?format=json", { "user-agent": GOOGLEBOT, "signature-input": "garbage", signature: "garbage" });
    expect(api.requests).toHaveLength(2);
    const body = JSON.parse(res.body);
    expect(body.check.verdict).toBe("claimed");
    expect(body.check.note).toContain("without it");
  });

  it("says the check is unavailable when the API times out, errors, refuses the key or answers garbage", async () => {
    const cases: [FakeApi["respond"], string][] = [
      [() => "hang", "did not answer within 300 ms"],
      [() => ({ status: 500, body: { error: "boom" } }), "HTTP 500"],
      [() => ({ status: 401, body: { error: "unauthorized" } }), "API key"],
      [() => ({ status: 200, body: { verdict: "maybe" } }), "expected format"],
    ];
    for (const [respond, reason] of cases) {
      api.respond = respond;
      const started = Date.now();
      const res = await get(app.port, "/whoami?format=json", { "user-agent": GOOGLEBOT });
      expect(Date.now() - started).toBeLessThan(2000);
      expect(res.status).toBe(200);
      const body = JSON.parse(res.body);
      expect(body.check.status).toBe("unavailable");
      expect(body.check.reason).toContain(reason);
      expect(body.claim.user_agent).toBe(GOOGLEBOT);
    }
    api.respond = () => "hang";
    const html = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT });
    expect(html.body).toContain('<span class="verdict-badge neutral">Check unavailable</span>');
    expect(html.body).toContain("Nothing was decided about your claim.");
  });
});

describe("GET /whoami when the API is down", () => {
  let app: { server: http.Server; port: number };
  beforeAll(async () => {
    const closed = http.createServer();
    const port = await listen(closed);
    await close(closed); // nothing listens here now
    app = await startApp({ PLZBOT_CHECK_API_URL: `http://127.0.0.1:${port}` });
  });
  afterAll(() => close(app.server));

  it("still serves the page and says the check could not be reached", async () => {
    const res = await get(app.port, "/whoami?format=json", { "user-agent": GOOGLEBOT });
    expect(res.status).toBe(200);
    const body = JSON.parse(res.body);
    expect(body.check).toEqual({ status: "unavailable", reason: "The check could not be reached." });
    // The rest of the site is unaffected.
    expect((await get(app.port, "/api/v1/fingerprint")).status).toBe(200);
  });
});

describe("GET /whoami without an API configured", () => {
  let app: { server: http.Server; port: number };
  beforeAll(async () => (app = await startApp({})));
  afterAll(() => close(app.server));

  it("shows the claim and says the check is unavailable", async () => {
    const res = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT });
    expect(res.status).toBe(200);
    expect(res.body).toContain("Check unavailable");
    expect(res.body).toContain("not connected to the Agent Fingerprints API");
    expect(res.body).toContain("Googlebot");
    const json = JSON.parse((await get(app.port, "/whoami?format=json")).body);
    expect(json.check.status).toBe("not_configured");
  });
});

describe("GET /whoami rate limit", () => {
  let api: FakeApi;
  let app: { server: http.Server; port: number };
  beforeAll(async () => {
    api = await startFakeApi();
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    app = await startApp({ PLZBOT_CHECK_API_URL: api.url, PLZBOT_CHECK_LIMIT_PER_MINUTE: "2" });
  });
  afterAll(async () => {
    await close(app.server);
    await close(api.server);
  });

  it("skips the API call once a visitor is over the limit", async () => {
    const statuses = [];
    for (let i = 0; i < 3; i++) statuses.push(JSON.parse((await get(app.port, "/whoami?format=json")).body).check.status);
    expect(statuses).toEqual(["ok", "ok", "rate_limited"]);
    expect(api.requests).toHaveLength(2);
  });
});

describe("GET /whoami rate limit with IPv4-mapped addresses", () => {
  let api: FakeApi;
  let app: { server: http.Server; port: number };
  beforeAll(async () => {
    api = await startFakeApi();
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    // A proxy that reports IPv4 clients in their IPv4-mapped form, as a dual-stack listener does.
    app = await startApp({ PLZBOT_CHECK_API_URL: api.url, PLZBOT_CHECK_LIMIT_PER_MINUTE: "1", PLZBOT_CLIENT_IP_HEADER: "x-client-ip" });
  });
  afterAll(async () => {
    await close(app.server);
    await close(api.server);
  });

  it("limits each IPv4 visitor on its own, not all of them together (review 7)", async () => {
    const statuses = [];
    for (const ip of ["::ffff:198.51.100.1", "::ffff:203.0.113.2", "::ffff:198.51.100.1"]) {
      statuses.push(JSON.parse((await get(app.port, "/whoami?format=json", { "x-client-ip": ip })).body).check.status);
    }
    expect(statuses).toEqual(["ok", "ok", "rate_limited"]);
  });
});

describe("GET /whoami global caps (review 7, R-330)", () => {
  let api: FakeApi;
  const apps: { server: http.Server; port: number }[] = [];
  const start = async (env: NodeJS.ProcessEnv) => {
    const app = await startApp({ PLZBOT_CHECK_API_URL: api.url, PLZBOT_CHECK_LIMIT_PER_MINUTE: "0", PLZBOT_CHECK_LIMIT_PER_HOUR: "0", ...env });
    apps.push(app);
    return app;
  };
  // Each visitor its own address, so only the global caps can refuse.
  const check = async (port: number, ip: string, headers: Record<string, string> = {}) =>
    JSON.parse((await get(port, "/whoami?format=json", { "user-agent": GOOGLEBOT, "x-client-ip": ip, ...headers })).body).check;
  const MALFORMED = { "signature-input": "garbage", signature: "garbage" };

  beforeAll(async () => {
    api = await startFakeApi();
  });
  afterAll(async () => {
    for (const app of apps) await close(app.server);
    await close(api.server);
  });

  it("stops calling the API past the per-minute cap, for all visitors together, and still serves the page", async () => {
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const app = await start({ PLZBOT_CLIENT_IP_HEADER: "x-client-ip", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "2", PLZBOT_CHECK_GLOBAL_PER_DAY: "0" });
    const checks = [];
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) checks.push(await check(app.port, ip));
    expect(checks.map((c) => c.status)).toEqual(["ok", "ok", "unavailable"]);
    expect(checks[2].reason).toContain("busy right now");
    expect(checks[2].reason).toContain("this minute");
    expect(api.requests).toHaveLength(2);
    const html = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT, "x-client-ip": "198.51.100.4" });
    expect(html.status).toBe(200);
    expect(html.body).toContain("Check unavailable");
    expect(html.body).toContain("busy right now");
    expect(api.requests).toHaveLength(2);
  });

  it("stops calling the API past the per-day cap", async () => {
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const app = await start({ PLZBOT_CLIENT_IP_HEADER: "x-client-ip", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "0", PLZBOT_CHECK_GLOBAL_PER_DAY: "2" });
    const checks = [];
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) checks.push(await check(app.port, ip));
    expect(checks.map((c) => c.status)).toEqual(["ok", "ok", "unavailable"]);
    expect(checks[2].reason).toContain("today");
    expect(api.requests).toHaveLength(2);
  });

  it("counts the retry after a malformed signature as a second call", async () => {
    api.requests = [];
    api.respond = (body) => (body.signed_request ? { status: 400, body: { error: "invalid signed_request" } } : { status: 200, body: apiResult("claimed") });
    const app = await start({ PLZBOT_CLIENT_IP_HEADER: "x-client-ip", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "3", PLZBOT_CHECK_GLOBAL_PER_DAY: "0" });
    expect((await check(app.port, "198.51.100.1", MALFORMED)).status).toBe("ok"); // two calls
    expect((await check(app.port, "198.51.100.2")).status).toBe("ok"); // the third
    expect((await check(app.port, "198.51.100.3")).status).toBe("unavailable");
    expect(api.requests).toHaveLength(3);
  });

  it("does not retry when the retry would pass the cap", async () => {
    api.requests = [];
    api.respond = (body) => (body.signed_request ? { status: 400, body: { error: "invalid signed_request" } } : { status: 200, body: apiResult("claimed") });
    const app = await start({ PLZBOT_CLIENT_IP_HEADER: "x-client-ip", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "1", PLZBOT_CHECK_GLOBAL_PER_DAY: "0" });
    const c = await check(app.port, "198.51.100.1", MALFORMED);
    expect(c.status).toBe("unavailable");
    expect(c.reason).toContain("busy right now");
    expect(api.requests).toHaveLength(1);
  });

  it("is on by default: 20 a minute", async () => {
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const app = await start({ PLZBOT_CLIENT_IP_HEADER: "x-client-ip" });
    const statuses = [];
    for (let i = 1; i <= 21; i++) statuses.push((await check(app.port, `198.51.100.${i}`)).status);
    expect(statuses.filter((s) => s === "ok")).toHaveLength(20);
    expect(statuses[20]).toBe("unavailable");
    expect(api.requests).toHaveLength(20);
  });
});

describe("GET /whoami with a Google ID token (private Cloud Run API)", () => {
  const exp = () => Math.floor(Date.now() / 1000) + 3600;
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const TOKEN = `${part({ alg: "RS256" })}.${part({ exp: exp(), email: "vm@example.iam" })}.SIGNATURE`;
  let api: FakeApi;
  let metadata: http.Server;
  let metadataRequests: http.IncomingHttpHeaders[];
  let metadataAnswer: { status: number; body: string };
  let app: { server: http.Server; port: number };

  beforeAll(async () => {
    api = await startFakeApi();
    metadataRequests = [];
    metadata = http.createServer((req, res) => {
      metadataRequests.push(req.headers);
      res.statusCode = metadataAnswer.status;
      res.end(metadataAnswer.body);
    });
    const mdPort = await listen(metadata);
    app = await startApp({
      PLZBOT_CHECK_API_URL: api.url,
      PLZBOT_CHECK_API_KEY: "test-key",
      PLZBOT_CHECK_API_ID_TOKEN: "metadata",
      PLZBOT_CHECK_API_METADATA_URL: `http://127.0.0.1:${mdPort}`,
      PLZBOT_CHECK_API_TIMEOUT_MS: "500",
      PLZBOT_CHECK_LIMIT_PER_MINUTE: "0",
      PLZBOT_CHECK_LIMIT_PER_HOUR: "0",
      PLZBOT_CHECK_GLOBAL_PER_MINUTE: "0",
      PLZBOT_CHECK_GLOBAL_PER_DAY: "0",
    });
  });
  afterAll(async () => {
    await close(app.server);
    await close(api.server);
    await close(metadata);
  });

  it("sends the ID token with the API key, fetches it once, and never shows it", async () => {
    metadataAnswer = { status: 200, body: TOKEN };
    api.requests = [];
    api.respond = () => ({ status: 200, body: apiResult("verified") });
    const html = await get(app.port, "/whoami", { "user-agent": GOOGLEBOT });
    const json = await get(app.port, "/whoami?format=json", { "user-agent": GOOGLEBOT });
    expect(api.requests).toHaveLength(2);
    for (const r of api.requests) {
      expect(r.headers.authorization).toBe(`Bearer ${TOKEN}`);
      expect(r.headers["x-api-key"]).toBe("test-key");
    }
    expect(metadataRequests).toHaveLength(1); // cached
    expect(metadataRequests[0]!["metadata-flavor"]).toBe("Google");
    expect(JSON.parse(json.body).check.status).toBe("ok");
    for (const page of [html.body, json.body]) {
      expect(page).not.toContain("SIGNATURE");
      expect(page).not.toContain("test-key");
    }
  });

  it("says the check is unavailable, without details, when no token can be had, and does not call the API", async () => {
    const fresh = await startApp({
      PLZBOT_CHECK_API_URL: api.url,
      PLZBOT_CHECK_API_KEY: "test-key",
      PLZBOT_CHECK_API_ID_TOKEN: "metadata",
      PLZBOT_CHECK_API_METADATA_URL: `http://127.0.0.1:${(metadata.address() as AddressInfo).port}`,
    });
    try {
      metadataAnswer = { status: 404, body: "SECRET metadata error body" };
      api.requests = [];
      const res = await get(fresh.port, "/whoami?format=json", { "user-agent": GOOGLEBOT });
      expect(res.status).toBe(200);
      const body = JSON.parse(res.body);
      expect(body.check.status).toBe("unavailable");
      expect(body.check.reason).toContain("Google sign-in");
      expect(res.body).not.toContain("SECRET");
      expect(res.body).not.toContain("404");
      expect(api.requests).toHaveLength(0);
      const html = await get(fresh.port, "/whoami", { "user-agent": GOOGLEBOT });
      expect(html.body).toContain('<span class="verdict-badge neutral">Check unavailable</span>');
    } finally {
      await close(fresh.server);
    }
  });

  it("explains a 403 from Google as a refused sign-in", async () => {
    metadataAnswer = { status: 200, body: TOKEN };
    api.respond = () => ({ status: 403, body: { error: "forbidden" } });
    const res = await get(app.port, "/whoami?format=json", { "user-agent": GOOGLEBOT });
    expect(JSON.parse(res.body).check.reason).toContain("not allowed to call the API");
  });
});
