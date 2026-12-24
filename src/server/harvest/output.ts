import fs from "node:fs";
import path from "node:path";
import type { AgentHarvest, CaptureGroup, HarvestResult } from "./harvest.js";

/**
 * Candidate capture files, one per verified agent, in the public dataset's shapes:
 * `identity_patch.tls` and `identity_patch.headers` are what a record's identity.tls and
 * identity.headers hold (schema/agent.schema.json in agent-fingerprints), built the way the
 * dataset's own importer merges captures (tools/import_plzbot.py, merge_tls): the most recent
 * capture in tls.ja4 / tls.http2_fingerprint, every other one in tls.other_captures, newest first.
 *
 * Nothing written here holds an IP address, network, hostname, path, cookie or token.
 */

export const FORMAT = "plzbot-crawler-harvest/1";

/** Headers too common to tell clients apart (the list tools/promote_captures.py uses). */
const COMMON_HEADERS = new Set([
  "host", "user-agent", "accept", "accept-encoding", "accept-language", "connection",
  "content-length", "content-type", "authorization", "cache-control", "pragma",
  "upgrade-insecure-requests", "priority", "referer", "origin", "cookie",
]);

const day = (iso: string) => iso.slice(0, 10);

export interface OutputMeta {
  harvestedOn: string;
  /** Dataset commit the crawler table (or the API) came from. */
  datasetCommit: string | null;
  /** IP feed snapshots in the dataset that could not be read. */
  unreadableSnapshots?: number;
}

function tlsPatch(groups: CaptureGroup[]) {
  // One entry per (JA4, HTTP/2 fingerprint), dated by its latest verified visit.
  const byFp = new Map<string, { ja4: string | null; http2_fingerprint: string | null; captured_on: string; visits: number }>();
  for (const g of groups) {
    if (!g.ja4 && !g.http2Fingerprint) continue;
    const k = JSON.stringify([g.ja4, g.http2Fingerprint]);
    const e = byFp.get(k);
    if (!e) byFp.set(k, { ja4: g.ja4, http2_fingerprint: g.http2Fingerprint, captured_on: day(g.lastSeen), visits: g.visits });
    else {
      e.visits += g.visits;
      if (day(g.lastSeen) > e.captured_on) e.captured_on = day(g.lastSeen);
    }
  }
  const all = [...byFp.values()].sort((a, b) => (a.captured_on !== b.captured_on ? (a.captured_on < b.captured_on ? 1 : -1) : b.visits - a.visits));
  if (all.length === 0) return null;
  const [top, ...rest] = all;
  const tls: Record<string, unknown> = {
    capture_status: "captured",
    captured_on: top!.captured_on,
    http2_fingerprint: top!.http2_fingerprint,
    ja4: top!.ja4,
    ja4h: null,
  };
  if (rest.length) tls.other_captures = rest.map(({ ja4, http2_fingerprint, captured_on }) => ({ captured_on, http2_fingerprint, ja4 }));
  return tls;
}

function headersPatch(groups: CaptureGroup[], verified: number) {
  const g = groups.find((x) => x.headerOrder.length);
  if (!g) return null;
  const distinctive = g.headerOrder.filter((h) => !COMMON_HEADERS.has(h.toLowerCase()) && !h.toLowerCase().startsWith("sec-"));
  return {
    accept: g.accept,
    distinctive_headers: [...new Set(distinctive)],
    header_order_notes: `Observed order (plzbot.me, HTTP/${g.httpVersion ?? "?"}, ${g.visits} of ${verified} verified visits): ${g.headerOrder.join(", ")}`,
  };
}

function capture(g: CaptureGroup, known: Set<string>) {
  return {
    accept: g.accept,
    alpn: g.alpn,
    distinct_networks: g.distinctNetworks,
    first_seen: g.firstSeen,
    header_order: g.headerOrder,
    http2_fingerprint: g.http2Fingerprint,
    http_version: g.httpVersion,
    ja4: g.ja4,
    ja4_in_dataset: g.ja4 ? known.has(g.ja4) : false,
    kinds: g.kinds,
    last_seen: g.lastSeen,
    pseudo_header_order: g.pseudoHeaderOrder,
    user_agents: g.userAgents,
    verified_by: g.methods,
    visits: g.visits,
  };
}

/** Sorted keys, 2-space indent, trailing newline: the dataset's canonical JSON. */
export function canonicalJson(value: unknown): string {
  const sort = (v: unknown): unknown =>
    Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort((v as Record<string, unknown>)[k])])) : v;
  return JSON.stringify(sort(value), null, 2) + "\n";
}

export function candidateFor(agent: AgentHarvest, result: HarvestResult, meta: OutputMeta) {
  const methods: Record<string, number> = {};
  for (const g of agent.groups) for (const [m, n] of Object.entries(g.methods)) methods[m] = (methods[m] ?? 0) + n;
  const known = new Set(agent.rule.knownJa4);
  const by = result.verifySource === "agent-fingerprints-api" ? "the Agent Fingerprints API" : "plzbot's own checks";
  return {
    agent_name: agent.rule.name,
    captures: agent.groups.map((g) => capture(g, known)),
    first_seen: agent.firstSeen,
    format: FORMAT,
    harvested_on: meta.harvestedOn,
    identity_patch: {
      headers: headersPatch(agent.groups, agent.visits),
      tls: tlsPatch(agent.groups),
      user_agent_samples: [...new Set(agent.groups.flatMap((g) => g.userAgents))].sort(),
    },
    last_seen: agent.lastSeen,
    operator: agent.rule.operator,
    record_id: agent.rule.id,
    source: `plzbot.me crawler harvest ${meta.harvestedOn} (verified by ${by})`,
    verification: {
      dataset_commit: meta.datasetCommit,
      methods,
      source: result.verifySource,
    },
    visits: agent.visits,
  };
}

const cell = (s: string | null | undefined) => (s ?? "").replace(/\|/g, "\\|");

/** A short Markdown report: one row per agent and fingerprint, then what was left out and why. */
export function summaryMarkdown(result: HarvestResult, meta: OutputMeta): string {
  const s = result.stats;
  const lines = [
    `# Crawler harvest ${meta.harvestedOn}`,
    "",
    `Verified by: ${result.verifySource}. Dataset commit: ${meta.datasetCommit ?? "unknown"}.`,
    `Fingerprints scanned: ${s.fingerprintsScanned}. Claiming a crawler: ${s.fingerprintsClaimingCrawler}.`,
    `Claimed visits: ${s.claimedVisits}. Verified: ${s.verifiedVisits}. Checks made: ${s.checksMade}.`,
    ...(meta.unreadableSnapshots ? [`IP feed snapshots that could not be read: ${meta.unreadableSnapshots}. Those feeds were not used, so some real visits may be missing.`] : []),
    "",
    "| Agent | JA4 | New JA4 | HTTP/2 fingerprint | HTTP | Visits | Networks | First seen | Last seen | Verified by |",
    "| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- |",
  ];
  for (const a of result.agents) {
    const known = new Set(a.rule.knownJa4);
    for (const g of a.groups) {
      const by = Object.entries(g.methods).map(([m, n]) => `${m} ${n}`).join(", ");
      lines.push(
        `| ${cell(a.rule.id)} | ${cell(g.ja4 ?? "none")} | ${g.ja4 && !known.has(g.ja4) ? "yes" : "no"} | ${cell(g.http2Fingerprint ?? "none")} | ${cell(g.httpVersion)} | ${g.visits} | ${g.distinctNetworks} | ${day(g.firstSeen)} | ${day(g.lastSeen)} | ${cell(by)} |`,
      );
    }
  }
  if (result.agents.length === 0) lines.push("| (no verified crawler visits) | | | | | | | | | |");
  lines.push("", "## Claims per agent", "", "| Agent | Claimed visits | Verified visits |", "| --- | ---: | ---: |");
  for (const [id, n] of Object.entries(s.perAgent).sort()) lines.push(`| ${cell(id)} | ${n.claimed} | ${n.verified} |`);
  lines.push("", "| Reason left out | Visits |", "| --- | ---: |");
  for (const [reason, n] of Object.entries(s.excluded).sort()) lines.push(`| ${cell(reason)} | ${n} |`);
  return lines.join("\n") + "\n";
}

export function writeOutput(dir: string, result: HarvestResult, meta: OutputMeta): string[] {
  const written: string[] = [];
  fs.mkdirSync(path.join(dir, "candidates"), { recursive: true });
  for (const agent of result.agents) {
    const file = path.join(dir, "candidates", `${agent.rule.id.replace(/[^a-z0-9-]/g, "_")}.json`);
    fs.writeFileSync(file, canonicalJson(candidateFor(agent, result, meta)));
    written.push(file);
  }
  const summaryJson = path.join(dir, "summary.json");
  fs.writeFileSync(
    summaryJson,
    canonicalJson({
      dataset_commit: meta.datasetCommit,
      format: FORMAT,
      harvested_on: meta.harvestedOn,
      stats: result.stats,
      verified_agents: result.agents.map((a) => ({ record_id: a.rule.id, fingerprints: a.groups.length, visits: a.visits })),
      verify_source: result.verifySource,
    }),
  );
  const summaryMd = path.join(dir, "summary.md");
  fs.writeFileSync(summaryMd, summaryMarkdown(result, meta));
  written.push(summaryJson, summaryMd);
  return written;
}
