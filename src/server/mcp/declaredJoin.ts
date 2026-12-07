import { createHash, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import type { McpDeclaredIdentity } from "../collectors/mcp.js";

/**
 * Joins a fingerprint_me call to the initialize handshake that declared the caller's identity.
 *
 * The two arrive on separate HTTP requests, and often on separate connections. Between them the
 * egress IP can rotate inside a NAT/proxy pool, and the JA4 extension hash (its third section)
 * can change because TLS session resumption changes the extensions offered. So an exact
 * (IP, JA4) key misses real agent clients. Two ways to join, strongest first:
 *
 * 1. Mcp-Session-Id. The route issues one in the initialize response; 2025-era clients echo it on
 *    later requests (the SDKs do this on their own). An echoed id proves the call belongs to the
 *    same MCP session. Confidence "verified". It verifies the join only: the declared values are
 *    still the client's own claims.
 * 2. A scored match, for clients that echo nothing. Every one of these is required: JA4 sections
 *    a and b equal, the same IP or /24 (IPv6: /48) or AS number, the same User-Agent, and an
 *    initialize no older than the window. Further evidence (full JA4, same IP) only ranks
 *    candidates. When candidates with different declared identities qualify, nothing is joined.
 *    Confidence "consistent", never "verified": another client behind the same network with the
 *    same TLS stack would look the same.
 *
 * State is in memory and per process: entries expire, and a restart forgets them. Session ids
 * are kept only as SHA-256 hashes and are never returned or stored with a fingerprint (the
 * header itself is redacted by the collectors, see privacy/redact.ts).
 */

export type JoinMethod = "mcp_session_id" | "fingerprint_score" | "none";
export type JoinConfidence = "verified" | "consistent" | "none";

/** What a call or a handshake looked like on the wire, for comparing the two. */
export interface JoinTraits {
  clientIp: string | null;
  asn: number | null;
  ja4: string | null;
  userAgent: string | null;
}

export interface JoinOutcome {
  declared: McpDeclaredIdentity | null;
  method: JoinMethod;
  confidence: JoinConfidence;
  /** Which keys agreed, e.g. mcp_session_id, ja4_ab, ja4_full, same_ip, same_/24, same_asn, same_user_agent. */
  evidence: string[];
  /** Seconds between the joined initialize and this call; null when nothing was joined. */
  ageSeconds: number | null;
  /** How many recent handshakes qualified for a scored join (more than one identity means no join). */
  candidates: number;
}

interface Entry extends JoinTraits {
  declared: McpDeclaredIdentity;
  sessionHash: string;
  at: number;
  lastSeen: number;
  /** The client echoed this entry's session id at least once, so it is a client that echoes. */
  echoed: boolean;
}

export interface DeclaredJoinOptions {
  now?: () => number;
  /** How long a session id stays joinable after its last use. */
  sessionTtlMs?: number;
  /** How old an initialize may be for a scored join. */
  scoredWindowMs?: number;
  maxEntries?: number;
}

const hash = (sessionId: string): string => createHash("sha256").update(sessionId).digest("hex");

/** "t13d1011h1_61a7ad8aa9b6_xxxx" -> "t13d1011h1_61a7ad8aa9b6"; null for anything that is not a JA4. */
export function ja4ab(ja4: string | null): string | null {
  if (!ja4) return null;
  const parts = ja4.split("_");
  return parts.length === 3 && parts[0] && parts[1] ? `${parts[0]}_${parts[1]}` : null;
}

/** The /24 of an IPv4 address or the /48 of an IPv6 address, as a comparable string. */
export function ipPrefix(ip: string | null): string | null {
  if (!ip) return null;
  const v4 = ip.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, "");
  if (isIP(v4) === 4) return v4.split(".").slice(0, 3).join(".");
  if (isIP(ip) !== 6) return null;
  const [head = "", tail] = ip.toLowerCase().split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const groups = [...headParts, ...Array<string>(Math.max(0, 8 - headParts.length - tailParts.length)).fill("0"), ...tailParts];
  return groups.slice(0, 3).map((g) => parseInt(g || "0", 16).toString(16)).join(":");
}

const sameIdentity = (a: McpDeclaredIdentity, b: McpDeclaredIdentity): boolean => JSON.stringify(a) === JSON.stringify(b);

export class DeclaredJoins {
  private readonly entries = new Map<string, Entry>();
  private readonly now: () => number;
  private readonly sessionTtlMs: number;
  private readonly scoredWindowMs: number;
  private readonly maxEntries: number;

  constructor(opts: DeclaredJoinOptions = {}) {
    this.now = opts.now ?? Date.now;
    this.sessionTtlMs = opts.sessionTtlMs ?? 30 * 60_000;
    this.scoredWindowMs = opts.scoredWindowMs ?? 2 * 60_000;
    this.maxEntries = opts.maxEntries ?? 10_000;
  }

  /** Records an initialize handshake and returns the session id to send back in Mcp-Session-Id. */
  record(declared: McpDeclaredIdentity, traits: JoinTraits): string {
    const now = this.now();
    this.prune(now);
    const sessionId = randomBytes(24).toString("base64url");
    const sessionHash = hash(sessionId);
    this.entries.set(sessionHash, { ...traits, declared, sessionHash, at: now, lastSeen: now, echoed: false });
    return sessionId;
  }

  /** Finds the declared identity for a call. `sessionId` is the call's Mcp-Session-Id header, if any. */
  lookup(sessionId: string | null, traits: JoinTraits): JoinOutcome {
    const now = this.now();
    const none = (candidates = 0): JoinOutcome => ({ declared: null, method: "none", confidence: "none", evidence: [], ageSeconds: null, candidates });
    const probeHash = sessionId ? hash(sessionId) : null;

    if (probeHash) {
      const hit = this.entries.get(probeHash);
      if (hit && now - hit.lastSeen <= this.sessionTtlMs) {
        hit.lastSeen = now;
        hit.echoed = true;
        return { declared: hit.declared, method: "mcp_session_id", confidence: "verified", evidence: ["mcp_session_id"], ageSeconds: Math.round((now - hit.at) / 1000), candidates: 1 };
      }
    }

    const probeAb = ja4ab(traits.ja4);
    if (!probeAb) return none(); // without a JA4 there is too little to score
    const probePrefix = ipPrefix(traits.clientIp);
    const scored: { entry: Entry; score: number; evidence: string[] }[] = [];
    for (const e of this.entries.values()) {
      const age = now - e.at;
      if (age < 0 || age > this.scoredWindowMs) continue;
      // A call carrying some other session id, or none from a client known to echo ids, is not that session.
      if (probeHash ? probeHash !== e.sessionHash : e.echoed) continue;
      if (ja4ab(e.ja4) !== probeAb) continue;
      if ((e.userAgent ?? null) !== (traits.userAgent ?? null)) continue;
      // The network must agree somehow: same IP, same prefix, or same AS.
      const network: string[] = [];
      let score = 0;
      if (e.clientIp !== null && e.clientIp === traits.clientIp) (network.push("same_ip"), (score += 2));
      else if (probePrefix !== null && ipPrefix(e.clientIp) === probePrefix) (network.push(probePrefix.includes(":") ? "same_/48" : "same_/24"), (score += 1));
      if (e.asn !== null && e.asn === traits.asn) (network.push("same_asn"), (score += 1));
      if (network.length === 0) continue;
      const evidence = ["ja4_ab"];
      if (e.ja4 === traits.ja4) (evidence.push("ja4_full"), (score += 2));
      evidence.push(...network);
      if (traits.userAgent) (evidence.push("same_user_agent"), (score += 1));
      scored.push({ entry: e, score, evidence });
    }
    if (scored.length === 0) return none();
    scored.sort((x, y) => y.score - x.score || y.entry.at - x.entry.at);
    const best = scored[0]!;
    // Candidates that would claim different identities: refuse to guess between them.
    if (scored.some((s) => !sameIdentity(s.entry.declared, best.entry.declared))) return none(scored.length);
    return { declared: best.entry.declared, method: "fingerprint_score", confidence: "consistent", evidence: best.evidence, ageSeconds: Math.round((now - best.entry.at) / 1000), candidates: scored.length };
  }

  get size(): number {
    return this.entries.size;
  }

  private prune(now: number): void {
    if (this.entries.size < this.maxEntries) return;
    for (const [k, e] of this.entries) if (now - e.lastSeen > this.sessionTtlMs) this.entries.delete(k);
    // Still full: drop the oldest (Map keeps insertion order).
    for (const k of this.entries.keys()) {
      if (this.entries.size < this.maxEntries) break;
      this.entries.delete(k);
    }
  }
}
