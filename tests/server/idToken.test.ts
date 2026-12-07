import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { FAILURE_BACKOFF_MS, IdTokenError, jwtExpiryMs, MetadataIdTokenSource, TOKEN_FETCH_TIMEOUT_MS } from "../../src/server/whoami/idToken.js";
import { checkVisitor, createIdTokenProvider } from "../../src/server/whoami/check.js";
import { StorageLimiter } from "../../src/server/storage/rateLimit.js";
import { DEFAULT_METADATA_URLS, parseCheckApi } from "../../src/server/runtime/config.js";

/** An unsigned JWT with the given expiry (seconds since the epoch). plzbot never checks the signature; Google does. */
function fakeJwt(expSeconds: number, extra: Record<string, unknown> = {}): string {
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${part({ alg: "RS256", typ: "JWT" })}.${part({ exp: expSeconds, ...extra })}.c2ln`;
}

interface FakeMetadata {
  server: http.Server;
  url: string;
  requests: { url: string; flavor: string | undefined }[];
  respond: () => { status: number; body: string };
}

async function startFakeMetadata(): Promise<FakeMetadata> {
  const md = { requests: [], respond: () => ({ status: 500, body: "" }) } as unknown as FakeMetadata;
  md.server = http.createServer((req, res) => {
    md.requests.push({ url: req.url ?? "", flavor: req.headers["metadata-flavor"] as string | undefined });
    const a = md.respond();
    res.statusCode = a.status;
    res.end(a.body);
  });
  await new Promise<void>((r) => md.server.listen(0, "127.0.0.1", () => r()));
  md.url = `http://127.0.0.1:${(md.server.address() as AddressInfo).port}`;
  return md;
}

describe("whoami: ID token config", () => {
  it("is on for a Cloud Run URL by default and off otherwise", () => {
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://svc-abc-uc.a.run.app" })).toMatchObject({ idToken: "metadata", metadataUrls: DEFAULT_METADATA_URLS });
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example" })?.idToken).toBe("off");
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://svc-abc-uc.a.run.app", PLZBOT_CHECK_API_ID_TOKEN: "off" })?.idToken).toBe("off");
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "http://127.0.0.1:9", PLZBOT_CHECK_API_ID_TOKEN: "Metadata" })?.idToken).toBe("metadata");
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "http://127.0.0.1:9", PLZBOT_CHECK_API_METADATA_URL: "http://127.0.0.1:7/" })?.metadataUrls).toEqual(["http://127.0.0.1:7"]);
  });

  it("refuses unknown modes and odd metadata URLs", () => {
    expect(() => parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example", PLZBOT_CHECK_API_ID_TOKEN: "yes" })).toThrow(/PLZBOT_CHECK_API_ID_TOKEN/);
    for (const bad of ["nope", "https://169.254.169.254", "http://x/?a=1"]) {
      expect(() => parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example", PLZBOT_CHECK_API_METADATA_URL: bad }), bad).toThrow(/PLZBOT_CHECK_API_METADATA_URL/);
    }
  });

  it("asks for a token for the API's origin", () => {
    expect(createIdTokenProvider(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example" }))).toBeNull();
    expect(createIdTokenProvider(null)).toBeNull();
    expect(createIdTokenProvider(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://svc-abc-uc.a.run.app/base/" }))).toBeInstanceOf(MetadataIdTokenSource);
  });
});

describe("whoami: JWT expiry", () => {
  it("reads exp from the payload", () => {
    expect(jwtExpiryMs(fakeJwt(1_800_000_000))).toBe(1_800_000_000_000);
  });

  it("rejects anything else", () => {
    for (const bad of ["", "abc", "a.b", "a.b.c.d", `${fakeJwt(1)}\r\nx: y`, "a.!!!.c", `a.${Buffer.from('{"exp":"soon"}').toString("base64url")}.c`]) {
      expect(jwtExpiryMs(bad), bad).toBeNull();
    }
  });
});

describe("whoami: metadata server ID tokens", () => {
  let md: FakeMetadata;
  let closedUrl: string; // nothing listens there
  beforeAll(async () => {
    md = await startFakeMetadata();
    const closed = http.createServer();
    await new Promise<void>((r) => closed.listen(0, "127.0.0.1", () => r()));
    closedUrl = `http://127.0.0.1:${(closed.address() as AddressInfo).port}`;
    await new Promise<void>((r) => closed.close(() => r()));
  });
  afterAll(() => new Promise<void>((r) => md.server.close(() => r())));

  it("asks with Metadata-Flavor and the audience, and caches the token until shortly before it expires", async () => {
    let now = 1_800_000_000_000;
    md.requests = [];
    md.respond = () => ({ status: 200, body: fakeJwt(now / 1000 + 3600) + "\n" });
    const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [md.url], timeoutMs: 1000, now: () => now });
    const first = await src.get();
    expect(jwtExpiryMs(first)).toBe(now + 3_600_000);
    expect(md.requests).toHaveLength(1);
    expect(md.requests[0]!.flavor).toBe("Google");
    expect(md.requests[0]!.url).toBe("/computeMetadata/v1/instance/service-accounts/default/identity?audience=https%3A%2F%2Fsvc.a.run.app&format=full");

    now += 50 * 60_000; // 10 minutes left: still cached
    expect(await src.get()).toBe(first);
    expect(md.requests).toHaveLength(1);

    now += 6 * 60_000; // 4 minutes left: fetched again
    const second = await src.get();
    expect(md.requests).toHaveLength(2);
    expect(second).not.toBe(first);
  });

  it("shares one fetch between concurrent callers", async () => {
    md.requests = [];
    md.respond = () => ({ status: 200, body: fakeJwt(Date.now() / 1000 + 3600) });
    const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [md.url], timeoutMs: 1000 });
    const tokens = await Promise.all([src.get(), src.get(), src.get()]);
    expect(new Set(tokens).size).toBe(1);
    expect(md.requests).toHaveLength(1);
  });

  it("tries the next address when one cannot be reached", async () => {
    md.requests = [];
    md.respond = () => ({ status: 200, body: fakeJwt(Date.now() / 1000 + 3600) });
    const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [closedUrl, md.url], timeoutMs: 1000 });
    expect(jwtExpiryMs(await src.get())).not.toBeNull();
    expect(md.requests).toHaveLength(1);
  });

  it("fails with a message that holds neither the token nor the server's answer, and caches nothing", async () => {
    const cases: [() => { status: number; body: string }, RegExp][] = [
      [() => ({ status: 404, body: "SECRET-not-found-body" }), /HTTP 404/],
      [() => ({ status: 200, body: "SECRET-not-a-jwt" }), /expected format/],
      [() => ({ status: 200, body: fakeJwt(Date.now() / 1000 - 10, { s: "SECRET" }) }), /already expired/],
    ];
    for (const [respond, msg] of cases) {
      md.requests = [];
      md.respond = respond;
      const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [md.url], timeoutMs: 1000 });
      const err = await src.get().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(IdTokenError);
      expect((err as Error).message).toMatch(msg);
      expect((err as Error).message).not.toContain("SECRET");
      expect(md.requests).toHaveLength(1);
    }
    const unreachable = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [closedUrl], timeoutMs: 500 });
    await expect(unreachable.get()).rejects.toThrow(/could not be reached/);
  });

  it("remembers a failure for a while, so callers fail at once instead of waiting again (review 8, R-343)", async () => {
    let now = 1_800_000_000_000;
    md.requests = [];
    md.respond = () => ({ status: 500, body: "" });
    const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [md.url], timeoutMs: 1000, now: () => now });
    // Concurrent callers share the one failing fetch.
    const errs = await Promise.all([src.get(), src.get(), src.get()].map((p) => p.catch((e: unknown) => e)));
    for (const e of errs) expect((e as Error).message).toMatch(/HTTP 500/);
    expect(md.requests).toHaveLength(1);

    now += FAILURE_BACKOFF_MS - 1; // still backing off: no new request
    await expect(src.get()).rejects.toThrow(/HTTP 500/);
    expect(md.requests).toHaveLength(1);

    now += 1; // backoff over: asks again, and a success clears the failure
    md.respond = () => ({ status: 200, body: fakeJwt(now / 1000 + 3600) });
    expect(jwtExpiryMs(await src.get())).toBe(now + 3_600_000);
    expect(md.requests).toHaveLength(2);
  });

  it("gives up on a slow metadata server after its own short timeout, then fails fast", async () => {
    expect(TOKEN_FETCH_TIMEOUT_MS).toBeLessThanOrEqual(1000);
    const hang = http.createServer(() => undefined); // never answers
    await new Promise<void>((r) => hang.listen(0, "127.0.0.1", () => r()));
    const hangUrl = `http://127.0.0.1:${(hang.address() as AddressInfo).port}`;
    try {
      const src = new MetadataIdTokenSource({ audience: "https://svc.a.run.app", metadataUrls: [hangUrl, hangUrl], timeoutMs: 100 });
      let t = Date.now();
      await expect(src.get()).rejects.toThrow(/could not be reached/);
      expect(Date.now() - t).toBeLessThan(1000);
      t = Date.now();
      await expect(src.get()).rejects.toThrow(/could not be reached/);
      expect(Date.now() - t).toBeLessThan(50); // backing off: no new request
    } finally {
      hang.closeAllConnections();
      await new Promise<void>((r) => hang.close(() => r()));
    }
  });
});

describe("whoami: the API's timeout starts after the ID token (review 8, R-343)", () => {
  it("does not count a slow token fetch against the API call's budget", async () => {
    const api = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        setTimeout(() => {
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify({ verdict: "verified", claims: [] }));
        }, 100);
      });
    });
    await new Promise<void>((r) => api.listen(0, "127.0.0.1", () => r()));
    try {
      const cfg = { ...parseCheckApi({ PLZBOT_CHECK_API_URL: `http://127.0.0.1:${(api.address() as AddressInfo).port}` })!, timeoutMs: 300 };
      const slowToken = { get: () => new Promise<string>((r) => setTimeout(() => r(fakeJwt(Date.now() / 1000 + 3600)), 400)) };
      const visitor = { ip: "203.0.113.9", userAgent: "Googlebot", ja4: null, ja4h: null, signedRequest: null } as any;
      const out = await checkVisitor(visitor, cfg, new StorageLimiter([]), new StorageLimiter([]), slowToken);
      expect(out.status).toBe("ok");
    } finally {
      await new Promise<void>((r) => api.close(() => r()));
    }
  });
});
