import { describe, it, expect } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { parseCheckApi } from "../../src/server/runtime/config.js";
import { CRAWLERS } from "../../src/server/harvest/crawlers.js";
import { ClaimMatcher } from "../../src/server/harvest/claims.js";
import { FeedSnapshots, parsePrefix, prefixContains, rulesFromRecords } from "../../src/server/harvest/dataset.js";
import { harvest, networkKey, summarize } from "../../src/server/harvest/harvest.js";
import { candidateFor, summaryMarkdown, writeOutput } from "../../src/server/harvest/output.js";
import { ApiVerifier, LocalVerifier, underSuffix } from "../../src/server/harvest/verify.js";
import { parseArgs } from "../../src/server/tools/harvestCrawlers.js";
import type { CrawlerRule, Verifier } from "../../src/server/harvest/types.js";
import { DATASET_SCHEMA, tlsCaptureStatusErrors, validate } from "../helpers/datasetSchema.js";
import { CHROME_UA, GOOGLEBOT_UA, GPTBOT_UA, IP, JA4, SECRETS, fakeResolver, fixtureRows, memorySource } from "../helpers/harvestFixture.js";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "harvest-"));

/** A dataset checkout with just enough in it: GPTBot's IP feed (one snapshot) and Googlebot's reverse-DNS rule. */
function fakeDataset(): string {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, "data", "ip-snapshots"), { recursive: true });
  const snap = "data/ip-snapshots/openai-gptbot-2026-11-28.json";
  fs.writeFileSync(path.join(dir, snap), JSON.stringify({ prefixes: [{ ipv4Prefix: "20.171.207.0/24" }, { ipv4Prefix: "20.0.0.0/8" }] }));
  const records = [
    {
      id: "openai-gptbot",
      name: "GPTBot",
      category: "training-crawler",
      operator: { name: "OpenAI" },
      verification: { methods: ["ip-feed"] },
      identity: { user_agents: [{ pattern: "GPTBot/\\d+\\.\\d+" }], ip_ranges: { feed_url: "https://openai.com/gptbot.json", snapshot_file: snap }, rdns: { suffixes: [] }, tls: { ja4: JA4.gptbot } },
    },
    {
      id: "google-googlebot",
      name: "Googlebot",
      category: "search-crawler",
      operator: { name: "Google" },
      verification: { methods: ["fcrdns"] },
      identity: { user_agents: [{ pattern: "Googlebot/\\d+\\.\\d+" }], ip_ranges: null, rdns: { suffixes: ["*.googlebot.com"] }, tls: { ja4: JA4.googlebot } },
    },
    { id: "python-requests", name: "requests", category: "http-library", verification: { methods: ["tls-capture"] }, identity: { user_agents: [{ pattern: "python-requests/" }] } },
  ];
  fs.writeFileSync(path.join(dir, "data", "agents.json"), JSON.stringify(records));
  fs.writeFileSync(path.join(dir, "data", "ip-history.json"), JSON.stringify({ feeds: { "openai-gptbot": [{ file: snap }] } }));
  return dir;
}

/** Every string an output folder holds. */
function readAll(dir: string): string {
  let out = "";
  for (const entry of fs.readdirSync(dir, { withFileTypes: true, recursive: true })) {
    if (entry.isFile()) out += fs.readFileSync(path.join(entry.parentPath, entry.name), "utf8");
  }
  return out;
}

describe("crawler claims", () => {
  const matcher = new ClaimMatcher(CRAWLERS);

  it("matches the dataset's patterns, case-insensitively", () => {
    expect(matcher.claim(GOOGLEBOT_UA)?.id).toBe("google-googlebot");
    expect(matcher.claim(GPTBOT_UA.toLowerCase())?.id).toBe("openai-gptbot");
  });

  it("claims nothing for browsers, libraries, or a user agent naming two crawlers", () => {
    expect(matcher.claim(CHROME_UA)).toBeNull();
    expect(matcher.claim("python-requests/2.32.3")).toBeNull();
    expect(matcher.claim("Mozilla/5.0 (compatible; Googlebot/2.1; GPTBot/1.2)")).toBeNull();
    expect(matcher.claim(null)).toBeNull();
  });

  it("honours the dataset's documented non-claims", () => {
    // Claude Code's WebFetch sends a Claude-User user agent from the user's own machine.
    expect(matcher.claim("Claude-User (claude-code/2.0.1; +https://support.anthropic.com/)")).toBeNull();
    expect(matcher.claim("Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)")?.id).toBe("anthropic-claude-user");
  });

  it("is generated only from agents whose operator publishes a check", () => {
    expect(CRAWLERS.length).toBeGreaterThan(40);
    for (const r of CRAWLERS) expect(r.hasIpFeed || r.rdnsSuffixes.length > 0).toBe(true);
    const rules = rulesFromRecords(JSON.parse(fs.readFileSync(path.join(fakeDataset(), "data", "agents.json"), "utf8")));
    expect(rules.map((r) => r.id)).toEqual(["google-googlebot", "openai-gptbot"]);
    expect(rules[0]!.rdnsSuffixes).toEqual(["googlebot.com"]);
  });
});

describe("local verification", () => {
  const googlebot = CRAWLERS.find((r) => r.id === "google-googlebot")!;

  it("passes forward-confirmed reverse DNS and rejects a PTR that does not resolve back", async () => {
    const v = new LocalVerifier(null, fakeResolver());
    expect(await v.verify(googlebot, IP.googlebot1)).toMatchObject({ verified: true, method: "fcrdns", recordId: "google-googlebot", source: "local" });
    expect(await v.verify(googlebot, IP.googlebotV6)).toMatchObject({ verified: true, method: "fcrdns" });
    expect((await v.verify(googlebot, IP.fakeGooglebotPtrLie)).verified).toBe(false);
    expect((await v.verify(googlebot, IP.fakeGooglebotNoPtr)).verified).toBe(false);
  });

  it("treats a DNS failure as unavailable, never as verified", async () => {
    const r = fakeResolver();
    r.reverse = async () => {
      throw Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    };
    expect(await new LocalVerifier(null, r).verify(googlebot, IP.googlebot1)).toMatchObject({ verified: false, reason: expect.stringContaining("fcrdns_unavailable") });
  });

  it("checks an IP feed only against a local dataset's snapshots, and ignores prefixes broader than /16", async () => {
    const ds = fakeDataset();
    const gptbot = rulesFromRecords(JSON.parse(fs.readFileSync(path.join(ds, "data", "agents.json"), "utf8"))).find((r) => r.id === "openai-gptbot")!;
    expect(await new LocalVerifier(null, fakeResolver()).verify(gptbot, IP.gptbot)).toMatchObject({ verified: false, reason: "ip_feed_not_loaded" });
    const v = new LocalVerifier(new FeedSnapshots(ds), fakeResolver());
    expect(await v.verify(gptbot, IP.gptbot)).toMatchObject({ verified: true, method: "ip-feed" });
    // 20.10.0.1 is inside the /8 in the snapshot, which is too broad to verify anything.
    expect(await v.verify(gptbot, "20.10.0.1")).toMatchObject({ verified: false, reason: "ip_feed_fail" });
  });

  it("does not verify by IP feed while one of the feed's snapshots can't be read", async () => {
    const ds = fakeDataset();
    const second = "data/ip-snapshots/openai-gptbot-2026-11-01.json";
    fs.writeFileSync(path.join(ds, "data", "ip-history.json"), JSON.stringify({ feeds: { "openai-gptbot": [{ file: second }] } }));
    const gptbot = rulesFromRecords(JSON.parse(fs.readFileSync(path.join(ds, "data", "agents.json"), "utf8"))).find((r) => r.id === "openai-gptbot")!;
    const verify = () => new LocalVerifier(new FeedSnapshots(ds), fakeResolver()).verify(gptbot, IP.gptbot);
    // The address is in one snapshot only.
    fs.writeFileSync(path.join(ds, second), JSON.stringify({ prefixes: [{ ipv4Prefix: "30.1.0.0/16" }] }));
    expect(await verify()).toMatchObject({ verified: false, reason: "ip_feed_fail" });
    fs.writeFileSync(path.join(ds, second), "{");
    expect(await verify()).toMatchObject({ verified: false, reason: "ip_feed_unreadable" });
  });

  it("counts the snapshots it could not read, and the summary says so", async () => {
    const ds = fakeDataset();
    fs.writeFileSync(path.join(ds, "data", "ip-snapshots", "openai-gptbot-2026-11-28.json"), "{");
    const feeds = new FeedSnapshots(ds);
    const verifier = new LocalVerifier(feeds, fakeResolver());
    const result = await harvest(memorySource(fixtureRows()), { rules: CRAWLERS, verifier });
    expect(feeds.unreadable.size).toBe(1);
    const meta = { harvestedOn: "2026-12-07", datasetCommit: null };
    expect(summaryMarkdown(result, { ...meta, unreadableSnapshots: 1 })).toContain("could not be read: 1.");
    expect(summaryMarkdown(result, { ...meta, unreadableSnapshots: 0 })).toBe(summaryMarkdown(result, meta));
    expect(summaryMarkdown(result, meta)).not.toContain("could not be read");
  });

  it("matches prefixes and suffixes exactly", () => {
    expect(prefixContains(parsePrefix("2001:4860:4801:10::/64")!, IP.googlebotV6)).toBe(true);
    expect(prefixContains(parsePrefix("66.249.64.0/19")!, IP.googlebot1)).toBe(true);
    expect(prefixContains(parsePrefix("66.249.64.0/19")!, IP.googlebotV6)).toBe(false);
    expect(underSuffix("crawl-1.googlebot.com.", "*.googlebot.com")).toBe(true);
    expect(underSuffix("crawl-1.evilgooglebot.com", "googlebot.com")).toBe(false);
    expect(underSuffix("googlebot.com", "googlebot.com")).toBe(false);
  });
});

describe("Agent Fingerprints API verification", () => {
  const gptbot = CRAWLERS.find((r) => r.id === "openai-gptbot")!;
  const api = { baseUrl: "http://127.0.0.1:1", apiKey: "k", timeoutMs: 1000, limitPerMinute: 0, limitPerHour: 0, globalPerMinute: 0, globalPerDay: 0, idToken: "off" as const, metadataUrls: [] };

  function fakeFetch(calls: any[]): typeof fetch {
    return (async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body));
      calls.push({ body, headers: init.headers });
      const verified = body.ip === IP.gptbot;
      return new Response(
        JSON.stringify({
          verdict: verified ? "verified" : "contradicted",
          matched_record_id: "openai-gptbot",
          claimed_record_ids: ["openai-gptbot"],
          checks: [{ signal: "ip", result: verified ? "vendor_check_passed" : "vendor_check_failed", methods: [{ method: "ip-feed", outcome: verified ? "pass" : "fail" }] }],
          dataset: { commit: "abc123" },
        }),
        { status: 200 },
      );
    }) as unknown as typeof fetch;
  }

  it("keeps only a verified verdict and records the method and dataset commit", async () => {
    const calls: any[] = [];
    const v = new ApiVerifier(api, fakeFetch(calls));
    expect(await v.verify(gptbot, IP.gptbot, GPTBOT_UA, JA4.gptbot, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: true, method: "ip-feed", recordId: "openai-gptbot", source: "agent-fingerprints-api" });
    expect(await v.verify(gptbot, IP.fakeGptbot, GPTBOT_UA, null, "2026-11-12T00:00:00.000Z")).toMatchObject({ verified: false, reason: "verdict_contradicted" });
    expect(v.datasetCommit).toBe("abc123");
    expect(calls[0].body).toEqual({ ua: GPTBOT_UA, ip: IP.gptbot, ja4: JA4.gptbot, time: "2026-11-10T00:00:00.000Z" });
    expect(calls[0].headers["x-api-key"]).toBe("k");
  });

  it("sends a Google ID token with the key when one is configured, and never verifies without one", async () => {
    const calls: any[] = [];
    const tokens = { get: async () => "header.payload.sig" };
    expect(await new ApiVerifier(api, fakeFetch(calls), tokens).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: true });
    expect(calls[0].headers.authorization).toBe("Bearer header.payload.sig");
    expect(calls[0].headers["x-api-key"]).toBe("k");
    expect(new ApiVerifier(api, fakeFetch([])) as any).toHaveProperty("idTokens", null); // off: no token

    const noToken = { get: async () => { throw new Error("metadata server down"); } };
    const unused: any[] = [];
    expect(await new ApiVerifier(api, fakeFetch(unused), noToken).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: false, reason: "api_id_token_unavailable" });
    expect(unused).toHaveLength(0);
    const forbidden = (async () => new Response("{}", { status: 403 })) as unknown as typeof fetch;
    expect(await new ApiVerifier(api, forbidden, tokens).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: false, reason: "api_access_refused" });
  });

  it("asks the metadata server for a token for a Cloud Run URL", async () => {
    let seen: { url: string; flavor: string | undefined } | null = null;
    const md = http.createServer((req, res) => {
      seen = { url: req.url ?? "", flavor: req.headers["metadata-flavor"] as string | undefined };
      const part = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
      res.end(`${part({ alg: "RS256" })}.${part({ exp: Math.floor(Date.now() / 1000) + 3600 })}.c2ln`);
    });
    await new Promise<void>((r) => md.listen(0, "127.0.0.1", () => r()));
    try {
      const runApi = parseCheckApi({ PLZBOT_CHECK_API_URL: "https://svc-abc-uc.a.run.app", PLZBOT_CHECK_API_KEY: "k", PLZBOT_CHECK_API_METADATA_URL: `http://127.0.0.1:${(md.address() as AddressInfo).port}` })!;
      const calls: any[] = [];
      expect(await new ApiVerifier(runApi, fakeFetch(calls)).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: true });
      expect(calls[0].headers.authorization).toMatch(/^Bearer [\w-]+\.[\w-]+\.c2ln$/);
      expect(seen!.flavor).toBe("Google");
      expect(seen!.url).toContain("audience=https%3A%2F%2Fsvc-abc-uc.a.run.app&");
    } finally {
      await new Promise<void>((r) => md.close(() => r()));
    }
  });

  it("fails fast when the metadata server is down: one attempt, not one per claim (review 8, R-343)", async () => {
    let hits = 0;
    const md = http.createServer((_req, res) => {
      hits++;
      res.statusCode = 500;
      res.end();
    });
    await new Promise<void>((r) => md.listen(0, "127.0.0.1", () => r()));
    try {
      const runApi = parseCheckApi({ PLZBOT_CHECK_API_URL: "https://svc-abc-uc.a.run.app", PLZBOT_CHECK_API_KEY: "k", PLZBOT_CHECK_API_METADATA_URL: `http://127.0.0.1:${(md.address() as AddressInfo).port}` })!;
      const calls: any[] = [];
      const verifier = new ApiVerifier(runApi, fakeFetch(calls));
      for (let i = 0; i < 50; i++) {
        expect(await verifier.verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: false, reason: "api_id_token_unavailable" });
      }
      expect(hits).toBe(1);
      expect(calls).toHaveLength(0);
    } finally {
      await new Promise<void>((r) => md.close(() => r()));
    }
  });

  it("never verifies when the API fails", async () => {
    const down = (async () => {
      throw new Error("ECONNREFUSED");
    }) as unknown as typeof fetch;
    expect(await new ApiVerifier(api, down).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: false, reason: "api_unreachable" });
    const limited = (async () => new Response("{}", { status: 429 })) as unknown as typeof fetch;
    expect(await new ApiVerifier(api, limited).verify(gptbot, IP.gptbot, GPTBOT_UA, null, "2026-11-10T00:00:00.000Z")).toMatchObject({ verified: false, reason: "api_rate_limited" });
  });
});

describe("harvest", () => {
  async function run(verifier?: Verifier, rules: CrawlerRule[] = CRAWLERS) {
    const source = memorySource(fixtureRows());
    const asked: string[] = [];
    const inner = verifier ?? new LocalVerifier(new FeedSnapshots(fakeDataset()), fakeResolver());
    const spy: Verifier = {
      source: inner.source,
      verify: (rule, ip, ua, ja4, time) => {
        asked.push(ip);
        return inner.verify(rule, ip, ua, ja4, time);
      },
    };
    const result = await harvest(source, { rules, verifier: spy });
    return { result, source, asked };
  }

  it("keeps only verified crawler visits, grouped by agent and fingerprint", async () => {
    const { result } = await run();
    expect(result.agents.map((a) => a.rule.id)).toEqual(["google-googlebot", "openai-gptbot"]);
    const g = result.agents[0]!;
    expect(g.visits).toBe(4);
    expect(g.groups.map((x) => [x.ja4, x.visits, x.distinctNetworks])).toEqual([
      [JA4.googlebot, 3, 2],
      [JA4.googlebotNew, 1, 1],
    ]);
    expect(g.groups[0]!.firstSeen).toBe("2026-11-01T10:00:00.000Z");
    expect(g.groups[0]!.lastSeen).toBe("2026-11-06T10:00:00.000Z");
    expect(g.groups[1]!.http2Fingerprint).toContain("m,a,s,p");
    expect(result.agents[1]!.groups.map((x) => [x.ja4, x.visits])).toEqual([[JA4.gptbot, 2]]);
  });

  it("excludes unverified claims and says why", async () => {
    const { result } = await run();
    const all = result.agents.flatMap((a) => a.groups.map((g) => g.ja4));
    expect(all).not.toContain(JA4.spoof);
    expect(result.stats.perAgent["google-googlebot"]).toEqual({ claimed: 7, verified: 4 });
    expect(result.stats.perAgent["openai-gptbot"]).toEqual({ claimed: 3, verified: 2 });
    // Googlebot has an IP feed too, but the local dataset here holds no snapshot of it, so reverse DNS decides.
    expect(result.stats.excluded).toEqual({ not_public_address: 1, "ip_feed_no_snapshot,fcrdns_fail": 2, ip_feed_fail: 1 });
  });

  it("never reads a human visitor's document or visits, and never checks their address", async () => {
    const { result, source, asked } = await run();
    expect(source.docsRead).not.toContain("h1");
    expect(source.docsRead).not.toContain("h2");
    expect(source.visitsRead).not.toContain("h1");
    expect(asked).not.toContain(IP.human);
    expect(asked).not.toContain(IP.humanV6);
    expect(asked).not.toContain("10.0.0.7");
    expect(result.agents.flatMap((a) => a.groups.map((g) => g.ja4))).not.toContain(JA4.human);
  });

  it("checks each (agent, address) once", async () => {
    const { asked } = await run();
    expect(asked.filter((ip) => ip === IP.googlebot1)).toHaveLength(1);
  });

  it("stops at --max-checks and reports the rest as not checked", async () => {
    const source = memorySource(fixtureRows());
    const result = await harvest(source, { rules: CRAWLERS, verifier: new LocalVerifier(null, fakeResolver()), maxChecks: 1 });
    expect(result.stats.checksMade).toBe(1);
    expect(result.stats.excluded.not_checked_limit).toBeGreaterThan(0);
  });

  it("uses only page views and API calls by default, and honours --since", async () => {
    const source = memorySource(fixtureRows());
    const result = await harvest(source, { rules: CRAWLERS, verifier: new LocalVerifier(null, fakeResolver()), since: "2026-12-01" });
    expect(result.agents.map((a) => [a.rule.id, a.visits])).toEqual([["google-googlebot", 1]]);
  });

  it("summarizes a document without reading its address, path or header values", () => {
    const row = fixtureRows()[0]!;
    const s = summarize(row.doc)!;
    expect(s.headerOrder).toEqual(["Host", "User-Agent", "Accept", "Accept-Encoding", "Cookie", "From"]);
    expect(JSON.stringify(s)).not.toContain(SECRETS[0]);
    expect(JSON.stringify(s)).not.toContain(IP.googlebot1);
    expect(JSON.stringify(s)).not.toContain("private");
  });

  it("counts networks by /24 and /48", () => {
    expect(networkKey("66.249.66.1")).toBe(networkKey("66.249.66.200"));
    expect(networkKey("66.249.66.1")).not.toBe(networkKey("66.249.67.1"));
    expect(networkKey("2001:4860:4801:10::1")).toBe(networkKey("2001:4860:4801:ffff::2"));
    expect(networkKey("2001:4860:4801:10::1")).not.toBe(networkKey("2001:4860:4802::1"));
  });
});

describe("output", () => {
  const meta = { harvestedOn: "2026-12-07", datasetCommit: "13f563ec" };

  async function written() {
    const source = memorySource(fixtureRows());
    const result = await harvest(source, { rules: CRAWLERS, verifier: new LocalVerifier(new FeedSnapshots(fakeDataset()), fakeResolver()) });
    const dir = tmp();
    const files = writeOutput(dir, result, meta);
    return { dir, files, result };
  }

  it("writes one candidate per verified agent plus a summary", async () => {
    const { dir, files } = await written();
    expect(files.map((f) => path.relative(dir, f)).sort()).toEqual(["candidates/google-googlebot.json", "candidates/openai-gptbot.json", "summary.json", "summary.md"]);
    const md = fs.readFileSync(path.join(dir, "summary.md"), "utf8");
    expect(md).toContain(`| google-googlebot | ${JA4.googlebotNew} | yes |`);
    expect(md).toContain(`| google-googlebot | ${JA4.googlebot} | no |`);
    expect(md).toContain("| ip_feed_no_snapshot,fcrdns_fail | 2 |");
  });

  it("contains no IP address, network, hostname, path, cookie or token", async () => {
    const { dir } = await written();
    const all = readAll(dir);
    for (const ip of [...Object.values(IP), "10.0.0.7"]) {
      expect(all).not.toContain(ip);
      expect(all).not.toContain(networkKey(ip));
    }
    expect(all).not.toContain("66.249.");
    expect(all).not.toContain("2001:4860");
    expect(all).not.toContain("crawl-"); // no reverse-DNS names
    expect(all).not.toContain("host.example.net");
    for (const s of SECRETS) expect(all).not.toContain(s);
    expect(all).not.toContain("sid=");
    expect(all).not.toContain(CHROME_UA);
    // Any IPv4-looking string at all.
    expect(all).not.toMatch(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);
  });

  it("validates against the dataset schema and its TLS capture rule", async () => {
    const { dir } = await written();
    for (const f of fs.readdirSync(path.join(dir, "candidates"))) {
      const c = JSON.parse(fs.readFileSync(path.join(dir, "candidates", f), "utf8"));
      expect(validate(DATASET_SCHEMA.tls, c.identity_patch.tls)).toEqual([]);
      expect(validate(DATASET_SCHEMA.headers, c.identity_patch.headers)).toEqual([]);
      expect(tlsCaptureStatusErrors(c.identity_patch.tls)).toEqual([]);
      // Each sample must be matched by the record's pattern, as tools/validate.py requires.
      const rule = CRAWLERS.find((r) => r.id === c.record_id)!;
      for (const ua of c.identity_patch.user_agent_samples) expect(rule.patterns.some((p) => new RegExp(p, "i").test(ua))).toBe(true);
      expect(fs.readFileSync(path.join(dir, "candidates", f), "utf8").endsWith("}\n")).toBe(true);
    }
  });

  it("puts the most recent capture on top and keeps the others, newest first", async () => {
    const { result } = await written();
    const c = candidateFor(result.agents[0]!, result, meta);
    expect(c.identity_patch.tls).toEqual({
      capture_status: "captured",
      captured_on: "2026-12-02",
      http2_fingerprint: "1:65536;3:100;4:6291456|?|1:?:?:256|m,a,s,p",
      ja4: JA4.googlebotNew,
      ja4h: null,
      other_captures: [{ captured_on: "2026-11-06", http2_fingerprint: null, ja4: JA4.googlebot }],
    });
    expect(c.identity_patch.headers).toEqual({
      accept: "*/*",
      distinctive_headers: ["From"],
      header_order_notes: "Observed order (plzbot.me, HTTP/1.1, 3 of 4 verified visits): Host, User-Agent, Accept, Accept-Encoding, Cookie, From",
    });
    expect(c.captures[1]!.ja4_in_dataset).toBe(false);
    expect(c.verification).toEqual({ dataset_commit: "13f563ec", methods: { fcrdns: 4 }, source: "local" });
  });

  it("a schema violation is caught by the test helper", () => {
    expect(validate(DATASET_SCHEMA.tls, { capture_status: "captured", captured_on: "7 Dec", ja4: 5 })).not.toEqual([]);
    expect(tlsCaptureStatusErrors({ capture_status: "not-captured", ja4: JA4.gptbot })).not.toEqual([]);
  });
});

describe("command line", () => {
  it("needs --out or --dry-run, and checks its options", () => {
    expect(() => parseArgs([])).toThrow(/--out/);
    expect(parseArgs(["--dry-run"]).dryRun).toBe(true);
    expect(parseArgs(["--summary", "--since", "2026-11-01", "--kinds", "page_view"])).toMatchObject({ dryRun: true, since: "2026-11-01", kinds: ["page_view"] });
    expect(() => parseArgs(["--dry-run", "--since", "yesterday"])).toThrow(/YYYY-MM-DD/);
    expect(() => parseArgs(["--dry-run", "--apply"])).toThrow(/unknown option/);
    expect(parseArgs(["--out", "x"]).maxChecks).toBe(2000);
  });
});
