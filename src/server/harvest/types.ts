/** One agent the harvest can verify: from the public dataset (crawlers.ts, or --dataset). */
export interface CrawlerRule {
  /** Dataset record id, e.g. "google-googlebot". */
  id: string;
  name: string;
  operator: string | null;
  category: string;
  /** User-agent patterns, case-insensitive. A match is only a claim. */
  patterns: string[];
  /** Documented non-claims: a user agent matching one does not claim this agent. */
  excludes: string[];
  /** Reverse-DNS domains the operator documents (without "*."), for forward-confirmed reverse DNS. */
  rdnsSuffixes: string[];
  hasIpFeed: boolean;
  /** JA4s the dataset already holds for this agent, so the summary can mark new ones. */
  knownJa4: string[];
}

/** The parts of one stored fingerprint document the harvest uses. Never an address, hostname or path. */
export interface CaptureSummary {
  userAgent: string;
  ja4: string | null;
  http2Fingerprint: string | null;
  httpVersion: string | null;
  alpn: string | null;
  /** Header names in wire order (no values). */
  headerOrder: string[];
  /** HTTP/2 pseudo-header order, e.g. "m,a,s,p". */
  pseudoHeaderOrder: string | null;
  accept: string | null;
}

/** One stored visit of a fingerprint that claims a crawler. */
export interface ClaimedVisit {
  fingerprint: string;
  seenAt: string;
  kind: string;
  ip: string;
}

export type VerifySource = "agent-fingerprints-api" | "local";

export interface VerifyResult {
  verified: boolean;
  /** Dataset record the check confirmed (the API's matched_record_id, or the claimed record locally). */
  recordId: string | null;
  /** The method that passed, e.g. "ip-feed" or "fcrdns"; or why it did not. */
  method: string;
  source: VerifySource;
  /** Why the claim was not verified (API verdict, or the local outcome). */
  reason?: string;
}

export interface Verifier {
  readonly source: VerifySource;
  /** `time` is when the visit happened (ISO 8601). Never throws. */
  verify(rule: CrawlerRule, ip: string, userAgent: string, ja4: string | null, time: string): Promise<VerifyResult>;
}
