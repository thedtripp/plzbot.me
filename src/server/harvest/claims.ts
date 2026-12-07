import type { CrawlerRule } from "./types.js";

/** User agents longer than this are not examined (the Agent Fingerprints API does the same). */
const MAX_UA = 2048;

interface Compiled {
  rule: CrawlerRule;
  patterns: RegExp[];
  excludes: RegExp[];
}

function compile(p: string): RegExp | null {
  try {
    return new RegExp(p, "i");
  } catch {
    return null; // an RE2 pattern JavaScript cannot read claims nothing, rather than crashing the run
  }
}

/**
 * Which crawler a user agent claims to be. A match is a claim, never evidence: the claim is only
 * used to pick visits to verify, and to know which operator's checks to run.
 */
export class ClaimMatcher {
  private readonly compiled: Compiled[];

  constructor(rules: CrawlerRule[]) {
    this.compiled = rules.map((rule) => ({
      rule,
      patterns: rule.patterns.map(compile).filter((r): r is RegExp => r !== null),
      excludes: rule.excludes.map(compile).filter((r): r is RegExp => r !== null),
    }));
  }

  /**
   * The claimed crawler, or null when the user agent claims none, or claims several different ones
   * through different patterns (`Googlebot/2.1; GPTBot/1.0`): such a claim is ambiguous and is
   * never verified, so a crafted user agent cannot borrow whichever operator's feed holds its address.
   */
  claim(userAgent: string | null): CrawlerRule | null {
    if (!userAgent || userAgent.length > MAX_UA) return null;
    const hits = this.compiled.filter(
      (c) => c.patterns.some((p) => p.test(userAgent)) && !c.excludes.some((e) => e.test(userAgent)),
    );
    if (hits.length === 0) return null;
    if (hits.length === 1) return hits[0]!.rule;
    const first = new Set(hits[0]!.rule.patterns);
    const shared = hits.every((h) => h.rule.patterns.some((p) => first.has(p)));
    return shared ? hits[0]!.rule : null;
  }
}
