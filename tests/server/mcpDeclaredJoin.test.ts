import { describe, it, expect } from "vitest";
import { DeclaredJoins, ipPrefix, ja4ab, type JoinTraits } from "../../src/server/mcp/declaredJoin.js";
import type { McpDeclaredIdentity } from "../../src/server/collectors/mcp.js";

// The live miss of Nov 28, 2026: same JA4 a+b, a new extension hash, an egress IP rotated within one AS.
const JA4_INIT = "t13d1011h1_61a7ad8aa9b6_1a2b3c4d5e6f";
const JA4_CALL = "t13d1011h1_61a7ad8aa9b6_6f5e4d3c2b1a";
const INIT: JoinTraits = { clientIp: "87.81.243.124", asn: 64500, ja4: JA4_INIT, userAgent: "curl/8.7.1" };
const CALL: JoinTraits = { clientIp: "87.81.235.7", asn: 64500, ja4: JA4_CALL, userAgent: "curl/8.7.1" };

const id = (name: string): McpDeclaredIdentity => ({ name, version: "1.0.0", protocolVersion: "2025-06-18", capabilities: [] });

function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

describe("DeclaredJoins", () => {
  it("joins the live miss as a scored, consistent (not verified) match", () => {
    const joins = new DeclaredJoins();
    joins.record(id("agent"), INIT);
    const o = joins.lookup(null, CALL);
    expect(o.declared?.name).toBe("agent");
    expect(o.method).toBe("fingerprint_score");
    expect(o.confidence).toBe("consistent");
    expect(o.evidence).toEqual(["ja4_ab", "same_asn", "same_user_agent"]);
  });

  it("an echoed session id joins with certainty, whatever else changed", () => {
    const joins = new DeclaredJoins();
    const sid = joins.record(id("agent"), INIT);
    const o = joins.lookup(sid, { clientIp: "198.51.100.1", asn: null, ja4: null, userAgent: null });
    expect(o).toMatchObject({ method: "mcp_session_id", confidence: "verified", evidence: ["mcp_session_id"] });
    expect(o.declared?.name).toBe("agent");
  });

  it("ranks the full JA4 and same IP as extra evidence", () => {
    const joins = new DeclaredJoins();
    joins.record(id("agent"), INIT);
    expect(joins.lookup(null, INIT).evidence).toEqual(["ja4_ab", "ja4_full", "same_ip", "same_asn", "same_user_agent"]);
    expect(joins.lookup(null, { ...CALL, asn: null, clientIp: "87.81.243.9" }).evidence).toEqual(["ja4_ab", "same_/24", "same_user_agent"]);
  });

  it("does not join different JA4 a/b sections", () => {
    const joins = new DeclaredJoins();
    joins.record(id("agent"), INIT);
    expect(joins.lookup(null, { ...INIT, ja4: "t13d1012h1_61a7ad8aa9b6_1a2b3c4d5e6f" }).method).toBe("none"); // one more extension
    expect(joins.lookup(null, { ...INIT, ja4: "t13d1011h1_000000000000_1a2b3c4d5e6f" }).method).toBe("none"); // other ciphers
    expect(joins.lookup(null, { ...INIT, ja4: null }).method).toBe("none"); // nothing to score
  });

  it("does not join a different client behind the same NAT", () => {
    const joins = new DeclaredJoins();
    joins.record(id("agent"), INIT);
    expect(joins.lookup(null, { ...INIT, userAgent: "python-httpx/0.27" }).method).toBe("none");
    expect(joins.lookup(null, { ...INIT, userAgent: null }).method).toBe("none");
  });

  it("does not join across unrelated networks", () => {
    const joins = new DeclaredJoins();
    joins.record(id("agent"), INIT);
    expect(joins.lookup(null, { ...CALL, clientIp: "203.0.113.9", asn: 64501 }).method).toBe("none");
    expect(joins.lookup(null, { ...CALL, clientIp: "203.0.113.9", asn: null }).method).toBe("none");
  });

  it("does not join outside the time window, but a session id lasts longer", () => {
    const c = clock();
    const joins = new DeclaredJoins({ now: c.now, scoredWindowMs: 120_000, sessionTtlMs: 1_800_000 });
    const sid = joins.record(id("agent"), INIT);
    c.advance(120_001);
    expect(joins.lookup(null, CALL).method).toBe("none");
    expect(joins.lookup(sid, CALL).method).toBe("mcp_session_id");
    c.advance(1_800_001);
    expect(joins.lookup(sid, CALL).method).toBe("none"); // idle past the session TTL
  });

  it("refuses to guess between concurrent sessions that declare different identities", () => {
    const joins = new DeclaredJoins();
    const one = joins.record(id("one"), INIT);
    const two = joins.record(id("two"), CALL);
    const guess = joins.lookup(null, CALL);
    expect(guess).toMatchObject({ declared: null, method: "none", candidates: 2 });
    expect(joins.lookup(one, CALL).declared?.name).toBe("one");
    expect(joins.lookup(two, INIT).declared?.name).toBe("two");
  });

  it("joins when every candidate declares the same identity", () => {
    const joins = new DeclaredJoins();
    joins.record(id("same"), INIT);
    joins.record(id("same"), INIT);
    expect(joins.lookup(null, CALL)).toMatchObject({ method: "fingerprint_score", candidates: 2 });
  });

  it("skips sessions owned by another id, and sessions whose client is known to echo ids", () => {
    const joins = new DeclaredJoins();
    const sid = joins.record(id("echoer"), INIT);
    expect(joins.lookup("not-a-known-id", CALL).method).toBe("none");
    joins.lookup(sid, CALL); // the client echoes: from now on a call without the id is someone else
    expect(joins.lookup(null, CALL).method).toBe("none");
  });

  it("stays bounded", () => {
    const joins = new DeclaredJoins({ maxEntries: 3 });
    for (let i = 0; i < 10; i++) joins.record(id(`c${i}`), INIT);
    expect(joins.size).toBeLessThanOrEqual(3);
  });
});

describe("join helpers", () => {
  it("ja4ab keeps sections a and b", () => {
    expect(ja4ab(JA4_INIT)).toBe("t13d1011h1_61a7ad8aa9b6");
    expect(ja4ab("not a ja4")).toBeNull();
    expect(ja4ab(null)).toBeNull();
  });

  it("ipPrefix is the /24 for IPv4 (mapped too) and the /48 for IPv6", () => {
    expect(ipPrefix("87.81.243.124")).toBe("87.81.243");
    expect(ipPrefix("::ffff:87.81.243.124")).toBe("87.81.243");
    expect(ipPrefix("2001:db8:abcd:12::1")).toBe(ipPrefix("2001:0db8:abcd:ff00::2"));
    expect(ipPrefix("2001:db8:abcd::1")).not.toBe(ipPrefix("2001:db8:abce::1"));
    expect(ipPrefix("garbage")).toBeNull();
  });
});
