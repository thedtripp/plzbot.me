import { isIP } from "node:net";
import type { Fingerprint, Observation } from "../../shared/schema/types.js";
import { classifyIp } from "../runtime/ipClass.js";
import { redactHeaderValue } from "../privacy/redact.js";
import { ClaimMatcher } from "./claims.js";
import type { CaptureSummary, ClaimedVisit, CrawlerRule, Verifier, VerifyResult } from "./types.js";

/**
 * The crawler harvest: from plzbot's stored visits, the TLS and header captures of genuine,
 * verified crawlers, grouped per agent and fingerprint, ready to become dataset captures.
 *
 * 1. Every stored fingerprint whose user agent claims a crawler the dataset can verify (claims.ts).
 *    Nothing else is read further, so a human visitor's document is never loaded, and a human
 *    visitor's address never leaves the database.
 * 2. Each claiming visit's address is checked with the operator's published checks (verify.ts),
 *    once per (agent, address). The user agent is never trusted. Unverified visits are dropped.
 * 3. Verified visits are grouped by agent, JA4, HTTP/2 fingerprint and header order, and counted.
 *
 * The result holds no address, hostname, path, cookie or token: only fingerprints, counts, dates,
 * header names and the crawler's own user agent.
 */

/** Where the harvest reads from: Postgres (pgSource.ts) or an in-memory fixture in tests. Read only. */
export interface HarvestSource {
  /** Every stored fingerprint's hash and user agent, in pages. */
  userAgents(): AsyncIterable<{ hash: string; ua: string | null }[]>;
  /** The full documents for these hashes. */
  docs(hashes: string[]): Promise<{ hash: string; doc: Fingerprint }[]>;
  /** The visits of these fingerprints, of the given kinds, since a date if given. */
  visits(hashes: string[], kinds: string[], since: string | null): Promise<ClaimedVisit[]>;
}

export interface HarvestOptions {
  rules: CrawlerRule[];
  verifier: Verifier;
  /** Visit kinds to use. Default: page views and API calls (a crawler's own requests). */
  kinds?: string[];
  since?: string | null;
  /** At most this many (agent, address) checks; the rest are reported as not checked. */
  maxChecks?: number;
  concurrency?: number;
  log?: (msg: string) => void;
}

export interface CaptureGroup {
  recordId: string;
  ja4: string | null;
  http2Fingerprint: string | null;
  httpVersion: string | null;
  alpn: string | null;
  headerOrder: string[];
  pseudoHeaderOrder: string | null;
  accept: string | null;
  userAgents: string[];
  visits: number;
  /** Distinct IPv4 /24 or IPv6 /48 networks the visits came from. A count only, never the networks. */
  distinctNetworks: number;
  firstSeen: string;
  lastSeen: string;
  kinds: Record<string, number>;
  methods: Record<string, number>;
}

export interface AgentHarvest {
  rule: CrawlerRule;
  groups: CaptureGroup[];
  visits: number;
  firstSeen: string;
  lastSeen: string;
}

export interface HarvestStats {
  fingerprintsScanned: number;
  fingerprintsClaimingCrawler: number;
  claimedVisits: number;
  verifiedVisits: number;
  checksMade: number;
  /** Claimed visits left out, by reason (e.g. verdict_contradicted, fcrdns_fail, not_public_address). */
  excluded: Record<string, number>;
  /** Per claimed agent: claimed and verified visits. */
  perAgent: Record<string, { claimed: number; verified: number }>;
}

export interface HarvestResult {
  agents: AgentHarvest[];
  stats: HarvestStats;
  verifySource: Verifier["source"];
}

export const DEFAULT_KINDS = ["page_view", "api_get"];
const DOC_BATCH = 200;
const MAX_HEADER_NAMES = 64;
const MAX_TEXT = 512;

function obs(list: Observation[] | undefined, id: string): Observation | undefined {
  return (list ?? []).find((o) => o && o.id === id && o.status === "observed");
}

const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v.slice(0, MAX_TEXT) : null);

/** The fields the dataset uses, from one stored document. Never reads network.*, hostnames or targets. */
export function summarize(doc: Fingerprint): CaptureSummary | null {
  const server = doc?.server;
  if (!server) return null;
  const ua = text(obs(server.http, "http.headers.user_agent")?.raw);
  if (!ua) return null;
  const order = obs(server.http, "http.header_order")?.raw;
  const pseudo = obs(server.http2, "http2.pseudo_header_order");
  const accept = text(obs(server.http, "http.headers.accept")?.raw);
  return {
    userAgent: ua,
    ja4: text(doc.derived?.find((d) => d?.id === "derived.ja4")?.value),
    http2Fingerprint: text(obs(server.http2, "http2.fingerprint_partial")?.raw),
    httpVersion: text(doc.request?.httpVersion),
    alpn: text(obs(server.tls, "tls.alpn_negotiated")?.raw),
    headerOrder: Array.isArray(order) ? order.filter((n): n is string => typeof n === "string" && !n.startsWith(":")).slice(0, MAX_HEADER_NAMES).map((n) => n.slice(0, 64)) : [],
    pseudoHeaderOrder: text(pseudo?.normalized) ?? (Array.isArray(pseudo?.raw) ? (pseudo!.raw as string[]).map((p) => p.slice(1, 2)).join(",") : null),
    // Accept carries no secret, but goes through the same redaction as everything plzbot shows.
    accept: accept === null ? null : redactHeaderValue("accept", accept),
  };
}

/** The /24 (IPv4) or /48 (IPv6) an address is in, as a key. Used only to count, never written. */
export function networkKey(ip: string): string {
  if (isIP(ip) === 4) return ip.split(".").slice(0, 3).join(".");
  const full = expandIpv6(ip);
  return full ? full.slice(0, 3).join(":") : ip;
}

function expandIpv6(ip: string): string[] | null {
  const [head, tail] = ip.toLowerCase().split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const missing = 8 - h.length - t.length;
  if (missing < 0) return null;
  return [...h, ...Array(ip.includes("::") ? missing : 0).fill("0"), ...t].map((x) => x.padStart(4, "0"));
}

async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
}

const bump = (m: Record<string, number>, k: string, n = 1) => {
  m[k] = (m[k] ?? 0) + n;
};

export async function harvest(source: HarvestSource, opts: HarvestOptions): Promise<HarvestResult> {
  const log = opts.log ?? (() => {});
  const kinds = opts.kinds?.length ? opts.kinds : DEFAULT_KINDS;
  const matcher = new ClaimMatcher(opts.rules);
  const stats: HarvestStats = {
    fingerprintsScanned: 0,
    fingerprintsClaimingCrawler: 0,
    claimedVisits: 0,
    verifiedVisits: 0,
    checksMade: 0,
    excluded: {},
    perAgent: {},
  };

  // 1. Fingerprints whose user agent claims a verifiable crawler.
  const claimed = new Map<string, CrawlerRule>();
  for await (const page of source.userAgents()) {
    for (const { hash, ua } of page) {
      stats.fingerprintsScanned++;
      const rule = matcher.claim(ua);
      if (rule) claimed.set(hash, rule);
    }
  }
  stats.fingerprintsClaimingCrawler = claimed.size;
  log(`[harvest] ${stats.fingerprintsScanned} fingerprint(s) scanned, ${claimed.size} claim a crawler`);

  // 2. Their summaries and visits.
  const summaries = new Map<string, CaptureSummary>();
  const visits: ClaimedVisit[] = [];
  const hashes = [...claimed.keys()];
  for (let i = 0; i < hashes.length; i += DOC_BATCH) {
    const batch = hashes.slice(i, i + DOC_BATCH);
    for (const { hash, doc } of await source.docs(batch)) {
      const s = summarize(doc);
      // The document's own user agent must still claim the same crawler (it is what was matched).
      if (s && matcher.claim(s.userAgent)?.id === claimed.get(hash)?.id) summaries.set(hash, s);
    }
    visits.push(...(await source.visits(batch, kinds, opts.since ?? null)));
  }

  // 3. One check per (claimed agent, address), as of the latest visit from it.
  const latest = new Map<string, { rule: CrawlerRule; ip: string; ua: string; ja4: string | null; time: string }>();
  const usable: { visit: ClaimedVisit; rule: CrawlerRule; summary: CaptureSummary; key: string }[] = [];
  for (const visit of visits) {
    const rule = claimed.get(visit.fingerprint);
    const summary = summaries.get(visit.fingerprint);
    if (!rule || !summary) continue;
    stats.claimedVisits++;
    (stats.perAgent[rule.id] ??= { claimed: 0, verified: 0 }).claimed++;
    if (classifyIp(visit.ip).scope !== "public") {
      // A private or internal address is a proxy in front of the client: nothing can be checked.
      bump(stats.excluded, "not_public_address");
      continue;
    }
    const key = `${rule.id}|${visit.ip}`;
    const prev = latest.get(key);
    if (!prev || visit.seenAt > prev.time) latest.set(key, { rule, ip: visit.ip, ua: summary.userAgent, ja4: summary.ja4, time: visit.seenAt });
    usable.push({ visit, rule, summary, key });
  }

  const results = new Map<string, VerifyResult>();
  const pending = [...latest.entries()];
  const max = opts.maxChecks ?? Infinity;
  const toCheck = pending.slice(0, max);
  for (const [key] of pending.slice(max)) {
    results.set(key, { verified: false, recordId: null, method: "none", source: opts.verifier.source, reason: "not_checked_limit" });
  }
  log(`[harvest] ${stats.claimedVisits} claimed visit(s); checking ${toCheck.length} (agent, address) pair(s) with ${opts.verifier.source}`);
  await mapLimit(toCheck, opts.concurrency ?? 4, async ([key, c]) => {
    stats.checksMade++;
    results.set(key, await opts.verifier.verify(c.rule, c.ip, c.ua, c.ja4, c.time));
  });

  // 4. Group the verified visits.
  const groups = new Map<string, CaptureGroup & { nets: Set<string>; uas: Set<string> }>();
  for (const { visit, rule, summary, key } of usable) {
    const r = results.get(key)!;
    if (!r.verified || !r.recordId) {
      bump(stats.excluded, r.reason ?? "not_verified");
      continue;
    }
    stats.verifiedVisits++;
    stats.perAgent[rule.id]!.verified++;
    const gk = JSON.stringify([r.recordId, summary.ja4, summary.http2Fingerprint, summary.httpVersion, summary.headerOrder]);
    let g = groups.get(gk);
    if (!g) {
      g = {
        recordId: r.recordId,
        ja4: summary.ja4,
        http2Fingerprint: summary.http2Fingerprint,
        httpVersion: summary.httpVersion,
        alpn: summary.alpn,
        headerOrder: summary.headerOrder,
        pseudoHeaderOrder: summary.pseudoHeaderOrder,
        accept: summary.accept,
        userAgents: [],
        visits: 0,
        distinctNetworks: 0,
        firstSeen: visit.seenAt,
        lastSeen: visit.seenAt,
        kinds: {},
        methods: {},
        nets: new Set(),
        uas: new Set(),
      };
      groups.set(gk, g);
    }
    g.visits++;
    g.nets.add(networkKey(visit.ip));
    g.uas.add(summary.userAgent);
    if (visit.seenAt < g.firstSeen) g.firstSeen = visit.seenAt;
    if (visit.seenAt > g.lastSeen) g.lastSeen = visit.seenAt;
    bump(g.kinds, visit.kind);
    bump(g.methods, r.method);
  }

  const byRecord = new Map<string, CaptureGroup[]>();
  for (const { nets, uas, ...g } of groups.values()) {
    const group: CaptureGroup = { ...g, distinctNetworks: nets.size, userAgents: [...uas].sort() };
    (byRecord.get(g.recordId) ?? byRecord.set(g.recordId, []).get(g.recordId)!).push(group);
  }
  const ruleById = new Map(opts.rules.map((r) => [r.id, r]));
  const agents: AgentHarvest[] = [...byRecord.entries()]
    .map(([id, gs]) => {
      gs.sort((a, b) => b.visits - a.visits || (b.lastSeen < a.lastSeen ? -1 : 1));
      const rule = ruleById.get(id) ?? { id, name: id, operator: null, category: "unknown", patterns: [], excludes: [], rdnsSuffixes: [], hasIpFeed: false, knownJa4: [] };
      return {
        rule,
        groups: gs,
        visits: gs.reduce((n, g) => n + g.visits, 0),
        firstSeen: gs.reduce((m, g) => (g.firstSeen < m ? g.firstSeen : m), gs[0]!.firstSeen),
        lastSeen: gs.reduce((m, g) => (g.lastSeen > m ? g.lastSeen : m), gs[0]!.lastSeen),
      };
    })
    .sort((a, b) => (a.rule.id < b.rule.id ? -1 : 1));
  return { agents, stats, verifySource: opts.verifier.source };
}
