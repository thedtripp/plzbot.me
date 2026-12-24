import fs from "node:fs";
import path from "node:path";
import { isIP } from "node:net";
import { ipToBigInt } from "../runtime/ip2asn.js";
import type { CrawlerRule } from "./types.js";

/**
 * Reads the public dataset (a local checkout of agent-fingerprints). Read only: nothing here
 * writes to it. Used by scripts/gen-harvest-crawlers.ts to refresh the bundled table
 * (crawlers.ts), and by `harvest-crawlers --dataset DIR` to verify against IP feed snapshots.
 */

/** Verification methods the operator publishes: a claim to such an agent can be checked. */
const VENDOR_METHODS = new Set(["ip-feed", "fcrdns", "rdns"]);
const PREFIX_KEYS = ["ipv4Prefix", "ipv6Prefix", "ip_prefix", "ipv6_prefix"];

// Dataset files are read loosely: a field the harvest does not need may change shape.
type Json = Record<string, any>;

const stripFlags = (p: string) => p.replace(/^\(\?i\)/, "");

/** The crawler rules for every dataset record whose operator publishes an IP feed or a reverse-DNS rule. */
export function rulesFromRecords(records: Json[]): CrawlerRule[] {
  const out: CrawlerRule[] = [];
  for (const r of records) {
    const methods: string[] = r.verification?.methods ?? [];
    if (!methods.some((m) => VENDOR_METHODS.has(m))) continue;
    const id: Json = r.identity ?? {};
    const uas: Json[] = id.user_agents ?? [];
    const patterns = [...new Set(uas.map((u) => u.pattern).filter((p): p is string => typeof p === "string" && p !== "").map(stripFlags))];
    if (patterns.length === 0) continue;
    const excludes = [
      ...new Set(uas.flatMap((u) => ((u.excludes ?? []) as Json[]).map((e) => e.pattern)).filter((p): p is string => typeof p === "string" && p !== "").map(stripFlags)),
    ];
    const tls: Json = id.tls ?? {};
    const knownJa4 = [tls.ja4, ...((tls.other_captures ?? []) as Json[]).map((c) => c.ja4)].filter((j): j is string => typeof j === "string" && j !== "");
    out.push({
      id: r.id,
      name: r.name,
      operator: r.operator?.name ?? null,
      category: r.category,
      patterns,
      excludes,
      rdnsSuffixes: ((id.rdns?.suffixes ?? []) as string[]).map((s) => s.replace(/^\*\./, "").toLowerCase()),
      hasIpFeed: Boolean(id.ip_ranges?.feed_url),
      knownJa4: [...new Set(knownJa4)],
    });
  }
  return out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

export function readRecords(datasetDir: string): Json[] {
  return JSON.parse(fs.readFileSync(path.join(datasetDir, "data", "agents.json"), "utf8"));
}

export interface Prefix {
  version: 4 | 6;
  base: bigint;
  bits: number;
}

export function parsePrefix(value: string): Prefix | null {
  const [addr, bitsRaw] = value.trim().split("/");
  const version = isIP(addr ?? "");
  if (version !== 4 && version !== 6) return null;
  const max = version === 4 ? 32 : 128;
  const bits = bitsRaw === undefined ? max : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > max) return null;
  const base = ipToBigInt(addr!);
  if (base === null) return null;
  return { version, base, bits };
}

export function prefixContains(p: Prefix, ip: string): boolean {
  const version = isIP(ip);
  if (version !== p.version) return false;
  const n = ipToBigInt(ip);
  if (n === null) return false;
  const width = p.version === 4 ? 32 : 128;
  const mask = p.bits === 0 ? 0n : ((1n << BigInt(p.bits)) - 1n) << BigInt(width - p.bits);
  return (n & mask) === (p.base & mask);
}

/**
 * Prefixes broader than /16 (IPv4) or /32 (IPv6) are not used to verify, as in the Agent
 * Fingerprints API: an address inside one shows the operator's network, not this agent.
 */
const tooBroad = (p: Prefix) => (p.version === 4 ? p.bits < 16 : p.bits < 32);

/**
 * The snapshots of each record's IP feed: every file in data/ip-history.json for the record, plus
 * its current snapshot_file. Each snapshot is a list of prefixes.
 */
export class FeedSnapshots {
  private readonly cache = new Map<string, Prefix[][] | null>();
  private history: Json | null = null;
  private records: Map<string, Json> | null = null;
  /** Snapshot files that could not be read. Their records are not verified by IP feed. */
  readonly unreadable = new Set<string>();

  constructor(private readonly datasetDir: string) {}

  /** Null if any of the record's snapshots can't be read: an address must be in every one to pass. */
  snapshots(recordId: string): Prefix[][] | null {
    const hit = this.cache.get(recordId);
    if (hit !== undefined) return hit;
    if (!this.history) {
      const p = path.join(this.datasetDir, "data", "ip-history.json");
      this.history = fs.existsSync(p) ? (JSON.parse(fs.readFileSync(p, "utf8")).feeds ?? {}) : {};
    }
    if (!this.records) this.records = new Map(readRecords(this.datasetDir).map((r) => [r.id as string, r]));
    const files = new Set<string>(((this.history![recordId] ?? []) as Json[]).map((e) => e.file).filter(Boolean));
    const current = this.records.get(recordId)?.identity?.ip_ranges?.snapshot_file;
    if (current) files.add(current);
    const snaps: Prefix[][] = [];
    let complete = true;
    for (const rel of [...files].sort()) {
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(this.datasetDir, rel), "utf8"));
        const prefixes: Prefix[] = [];
        for (const entry of doc.prefixes ?? []) {
          for (const k of PREFIX_KEYS) {
            const p = typeof entry?.[k] === "string" ? parsePrefix(entry[k]) : null;
            if (p && !tooBroad(p)) prefixes.push(p);
          }
        }
        if (prefixes.length) snaps.push(prefixes);
      } catch {
        this.unreadable.add(rel);
        complete = false;
      }
    }
    const result = complete ? snaps : null;
    this.cache.set(recordId, result);
    return result;
  }
}
