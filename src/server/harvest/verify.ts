import dns from "node:dns";
import { isIP } from "node:net";
import type { CheckApiConfig } from "../runtime/config.js";
import { ipToBigInt } from "../runtime/ip2asn.js";
import { createIdTokenProvider, parseApiResult, type IdTokenProvider } from "../whoami/check.js";
import { prefixContains, type FeedSnapshots } from "./dataset.js";
import type { CrawlerRule, Verifier, VerifyResult } from "./types.js";

/**
 * Checks a crawler claim without trusting the user agent: only the operator's published checks
 * count (its IP feed, or forward-confirmed reverse DNS).
 *
 *  - ApiVerifier asks the Agent Fingerprints API (POST /v1/check) and keeps only a `verified`
 *    verdict. The API applies the feed as it was when the visit happened. A private Cloud Run API
 *    also gets a Google ID token from the VM's metadata server (PLZBOT_CHECK_API_ID_TOKEN, as for /whoami).
 *  - LocalVerifier does it here: the IP feed snapshots of a local dataset checkout (--dataset), then
 *    forward-confirmed reverse DNS. Reverse DNS is checked as of today, not as of the visit.
 */

const MAX_UA = 2048;

export class ApiVerifier implements Verifier {
  readonly source = "agent-fingerprints-api" as const;
  /** The dataset commit the API reported, for provenance. */
  datasetCommit: string | null = null;

  constructor(
    private readonly api: CheckApiConfig,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly idTokens: IdTokenProvider | null = createIdTokenProvider(api),
  ) {}

  async verify(rule: CrawlerRule, ip: string, userAgent: string, ja4: string | null, time: string): Promise<VerifyResult> {
    const fail = (reason: string): VerifyResult => ({ verified: false, recordId: null, method: "none", source: this.source, reason });
    const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json" };
    if (this.api.apiKey) headers["x-api-key"] = this.api.apiKey;
    if (this.idTokens) {
      // The token is cached by the provider; a failure says nothing about the claim.
      try {
        headers.authorization = `Bearer ${await this.idTokens.get()}`;
      } catch {
        return fail("api_id_token_unavailable");
      }
    }
    const body: Record<string, string> = { ua: userAgent.slice(0, MAX_UA), ip, time };
    if (ja4) body.ja4 = ja4;
    let status: number;
    let json: unknown = null;
    try {
      const res = await this.fetchFn(`${this.api.baseUrl}/v1/check`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(Math.max(this.api.timeoutMs, 5000)),
      });
      status = res.status;
      json = await res.json().catch(() => null);
    } catch {
      return fail("api_unreachable");
    }
    if (status === 401) return fail("api_key_refused");
    // A private Cloud Run service answers 403 itself when the ID token is missing or not allowed.
    if (status === 403) return fail("api_access_refused");
    if (status === 429) return fail("api_rate_limited");
    if (status !== 200) return fail(`api_http_${status}`);
    const result = parseApiResult(json);
    if (!result) return fail("api_bad_answer");
    if (result.datasetCommit) this.datasetCommit = result.datasetCommit;
    if (result.verdict !== "verified") return fail(`verdict_${result.verdict}`);
    const passed = result.checks.flatMap((c) => (c.methods ?? []).filter((m) => m.outcome === "pass").map((m) => m.method));
    const signature = result.checks.some((c) => c.signal === "signature" && c.result === "signature_verified");
    return {
      verified: true,
      recordId: result.matchedRecordId ?? rule.id,
      method: passed[0] ?? (signature ? "web-bot-auth" : "vendor-check"),
      source: this.source,
    };
  }
}

/** The DNS lookups forward-confirmed reverse DNS needs. Injected in tests. */
export interface Resolver {
  reverse(ip: string): Promise<string[]>;
  resolve4(name: string): Promise<string[]>;
  resolve6(name: string): Promise<string[]>;
}

export const systemResolver: Resolver = {
  reverse: (ip) => dns.promises.reverse(ip),
  resolve4: (name) => dns.promises.resolve4(name),
  resolve6: (name) => dns.promises.resolve6(name),
};

/** DNS answers that mean "no", as opposed to "could not ask". */
const DEFINITIVE = new Set(["ENOTFOUND", "ENODATA", "NXDOMAIN"]);

const sameIp = (a: string, b: string) => isIP(a) === isIP(b) && ipToBigInt(a) === ipToBigInt(b);

export function underSuffix(hostname: string, suffix: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  const s = suffix.toLowerCase().replace(/^\*?\./, "").replace(/\.$/, "");
  return h.endsWith(`.${s}`);
}

export class LocalVerifier implements Verifier {
  readonly source = "local" as const;

  constructor(
    private readonly feeds: FeedSnapshots | null,
    private readonly resolver: Resolver = systemResolver,
  ) {}

  async verify(rule: CrawlerRule, ip: string): Promise<VerifyResult> {
    const ok = (method: string): VerifyResult => ({ verified: true, recordId: rule.id, method, source: this.source });
    const reasons: string[] = [];

    if (rule.hasIpFeed) {
      const snaps = this.feeds ? this.feeds.snapshots(rule.id) : [];
      if (snaps === null) {
        reasons.push("ip_feed_unreadable");
      } else if (snaps.length === 0) {
        reasons.push(this.feeds ? "ip_feed_no_snapshot" : "ip_feed_not_loaded");
      } else if (snaps.every((prefixes) => prefixes.some((p) => prefixContains(p, ip)))) {
        // In every snapshot the dataset holds, so in the feed whenever the visit happened.
        return ok("ip-feed");
      } else {
        reasons.push("ip_feed_fail");
      }
    }

    if (rule.rdnsSuffixes.length) {
      const outcome = await this.fcrdns(ip, rule.rdnsSuffixes);
      if (outcome === "pass") return ok("fcrdns");
      reasons.push(`fcrdns_${outcome}`);
    }

    if (reasons.length === 0) reasons.push("no_published_check");
    return { verified: false, recordId: null, method: "none", source: this.source, reason: reasons.join(",") };
  }

  /** pass: a PTR name under a documented suffix resolves back to the address. */
  private async fcrdns(ip: string, suffixes: string[]): Promise<"pass" | "fail" | "unavailable"> {
    let names: string[];
    try {
      names = await this.resolver.reverse(ip);
    } catch (err) {
      return DEFINITIVE.has((err as NodeJS.ErrnoException).code ?? "") ? "fail" : "unavailable";
    }
    const candidates = names.filter((n) => suffixes.some((s) => underSuffix(n, s)));
    if (candidates.length === 0) return "fail";
    let unavailable = false;
    for (const name of candidates) {
      try {
        const fqdn = name.endsWith(".") ? name : `${name}.`;
        const addrs = isIP(ip) === 6 ? await this.resolver.resolve6(fqdn) : await this.resolver.resolve4(fqdn);
        if (addrs.some((a) => sameIp(a, ip))) return "pass";
      } catch (err) {
        if (!DEFINITIVE.has((err as NodeJS.ErrnoException).code ?? "")) unavailable = true;
      }
    }
    return unavailable ? "unavailable" : "fail";
  }
}
