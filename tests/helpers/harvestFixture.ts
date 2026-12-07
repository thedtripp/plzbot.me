import type { Fingerprint, Observation } from "../../src/shared/schema/types.js";
import type { HarvestSource } from "../../src/server/harvest/harvest.js";
import type { ClaimedVisit } from "../../src/server/harvest/types.js";
import type { Resolver } from "../../src/server/harvest/verify.js";

/**
 * A small, stored-shaped dataset for the crawler harvest tests: genuine crawlers, crawlers'
 * user agents sent from the wrong addresses, and human visitors, with secrets in their requests
 * so the tests can prove none of it reaches the output.
 */

const obs = (id: string, category: string, raw: unknown, normalized: unknown = null): Observation =>
  ({ id, category, source: "server", collectionMethod: "test", status: "observed", raw, normalized, observedAt: "2026-12-01T00:00:00.000Z" }) as Observation;

export interface DocSpec {
  ua: string;
  ja4: string | null;
  h2?: string | null;
  headers?: string[];
  ip: string;
  target?: string;
  cookie?: string;
}

export function makeDoc(spec: DocSpec): Fingerprint {
  const headers = spec.headers ?? ["Host", "User-Agent", "Accept", "Accept-Encoding", "Cookie", "From"];
  const raw: string[] = [];
  for (const h of headers) {
    raw.push(h, h === "User-Agent" ? spec.ua : h === "Cookie" ? (spec.cookie ?? "sid=[redacted]") : h === "Accept" ? "*/*" : "x");
  }
  return {
    schemaVersion: "1.1.0",
    fingerprintId: crypto.randomUUID(),
    generatedAt: "2026-12-01T00:00:00.000Z",
    request: { method: "GET", target: spec.target ?? "/", httpVersion: spec.h2 ? "2.0" : "1.1", scheme: "https", receivedAt: "2026-12-01T00:00:00.000Z" },
    server: {
      network: [obs("network.client_ip", "network", spec.ip), obs("network.reverse_dns", "network", null, ["host.example.net"])],
      tls: [obs("tls.alpn_negotiated", "tls", spec.h2 ? "h2" : "http/1.1")],
      http: [
        obs("http.target", "http", spec.target ?? "/"),
        obs("http.headers_raw", "http", raw),
        obs("http.header_order", "http", headers),
        obs("http.headers.user_agent", "http", spec.ua),
        obs("http.headers.accept", "http", "*/*"),
      ],
      http2: spec.h2 ? [obs("http2.fingerprint_partial", "http2", spec.h2), obs("http2.pseudo_header_order", "http2", [":method", ":authority", ":scheme", ":path"], "m,a,s,p")] : [],
      clientHints: [],
      mcp: [],
    },
    client: null,
    derived: spec.ja4 ? [{ id: "derived.ja4", derivedFrom: [], value: spec.ja4, method: "test", status: "computed" }] : [],
    interpretation: { assessments: [] },
  } as unknown as Fingerprint;
}

export const GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
export const GPTBOT_UA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
export const CHROME_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export const JA4 = {
  googlebot: "t13d181200_e8a523a41297_6a3d802a7139",
  googlebotNew: "t13d1516h2_8daaf6152771_02713d6af862",
  gptbot: "t13d311100_e8f1e7e78f70_d41ae481755e",
  spoof: "t13d1715h2_5b57614c22b0_3d5424432f57",
  human: "t13d1516h2_8daaf6152771_b0da82dd1658",
};

/** Real-looking public addresses (the harvest skips private and documentation ranges). */
export const IP = {
  googlebot1: "66.249.66.1",
  googlebot2: "66.249.79.33",
  googlebotV6: "2001:4860:4801:10::1",
  fakeGooglebotPtrLie: "45.33.32.156",
  fakeGooglebotNoPtr: "93.184.215.14",
  gptbot: "20.171.207.10",
  fakeGptbot: "185.199.108.153",
  human: "81.2.69.160",
  humanV6: "2a02:1205:5000:1234::99",
};

export const SECRETS = ["SECRETCOOKIE123", "TOKENVALUE456", "/private/admin-path"];

export interface FixtureRow {
  hash: string;
  doc: Fingerprint;
  visits: ClaimedVisit[];
}

export function fixtureRows(): FixtureRow[] {
  const rows: FixtureRow[] = [];
  const add = (hash: string, spec: DocSpec, times: string[], kind = "page_view") => {
    rows.push({ hash, doc: makeDoc(spec), visits: times.map((t) => ({ fingerprint: hash, seenAt: t, kind, ip: spec.ip })) });
  };
  const secretTarget = `${SECRETS[2]}?token=${SECRETS[1]}`;
  // Genuine Googlebot, two TLS stacks over time, from two addresses.
  add("g1", { ua: GOOGLEBOT_UA, ja4: JA4.googlebot, ip: IP.googlebot1, target: secretTarget, cookie: `sid=${SECRETS[0]}` }, ["2026-11-01T10:00:00.000Z", "2026-11-05T10:00:00.000Z"]);
  rows.at(-1)!.visits.push({ fingerprint: "g1", seenAt: "2026-11-06T10:00:00.000Z", kind: "page_view", ip: IP.googlebot2 });
  add("g2", { ua: GOOGLEBOT_UA, ja4: JA4.googlebotNew, h2: "1:65536;3:100;4:6291456|?|1:?:?:256|m,a,s,p", headers: ["user-agent", "accept", "accept-encoding", "from"], ip: IP.googlebotV6 }, ["2026-12-02T08:00:00.000Z"]);
  // Googlebot user agent, wrong addresses.
  add("fg1", { ua: GOOGLEBOT_UA, ja4: JA4.spoof, ip: IP.fakeGooglebotPtrLie }, ["2026-11-20T00:00:00.000Z"]);
  add("fg2", { ua: GOOGLEBOT_UA, ja4: JA4.spoof, headers: ["Host", "User-Agent", "Accept"], ip: IP.fakeGooglebotNoPtr }, ["2026-11-21T00:00:00.000Z"]);
  // Genuine GPTBot (verified by its IP feed), and a GPTBot user agent from elsewhere.
  add("o1", { ua: GPTBOT_UA, ja4: JA4.gptbot, ip: IP.gptbot }, ["2026-11-10T00:00:00.000Z", "2026-11-11T00:00:00.000Z"]);
  add("fo1", { ua: GPTBOT_UA, ja4: JA4.spoof, headers: ["Host", "User-Agent"], ip: IP.fakeGptbot }, ["2026-11-12T00:00:00.000Z"]);
  // Human visitors, including a browser submission, with secrets.
  add("h1", { ua: CHROME_UA, ja4: JA4.human, ip: IP.human, target: secretTarget, cookie: `sid=${SECRETS[0]}` }, ["2026-11-15T00:00:00.000Z"]);
  add("h2", { ua: CHROME_UA, ja4: JA4.human, h2: "1:65536|?|?|m,a,s,p", ip: IP.humanV6 }, ["2026-11-16T00:00:00.000Z"], "client_submit");
  // A crawler visit behind a private address (a proxy): cannot be checked.
  add("p1", { ua: GOOGLEBOT_UA, ja4: JA4.googlebot, headers: ["Host", "User-Agent", "X-Forwarded-For"], ip: "10.0.0.7" }, ["2026-11-25T00:00:00.000Z"]);
  return rows;
}

export function memorySource(rows: FixtureRow[]): HarvestSource & { docsRead: string[]; visitsRead: string[] } {
  const docsRead: string[] = [];
  const visitsRead: string[] = [];
  return {
    docsRead,
    visitsRead,
    async *userAgents() {
      yield rows.map((r) => ({ hash: r.hash, ua: (r.doc.server.http.find((o) => o.id === "http.headers.user_agent")?.raw as string) ?? null }));
    },
    async docs(hashes) {
      docsRead.push(...hashes);
      return rows.filter((r) => hashes.includes(r.hash)).map((r) => ({ hash: r.hash, doc: structuredClone(r.doc) }));
    },
    async visits(hashes, kinds, since) {
      visitsRead.push(...hashes);
      return rows.flatMap((r) => r.visits).filter((v) => hashes.includes(v.fingerprint) && kinds.includes(v.kind) && (!since || v.seenAt >= since));
    },
  };
}

const notFound = () => Object.assign(new Error("not found"), { code: "ENOTFOUND" });

/** DNS as the operators publish it: genuine Googlebot addresses confirm; the impostor's PTR lies. */
export function fakeResolver(): Resolver & { asked: string[] } {
  const ptr: Record<string, string[]> = {
    [IP.googlebot1]: ["crawl-66-249-66-1.googlebot.com"],
    [IP.googlebot2]: ["crawl-66-249-79-33.googlebot.com"],
    [IP.googlebotV6]: ["crawl-2001-4860-4801-10--1.googlebot.com"],
    [IP.fakeGooglebotPtrLie]: ["crawl-1-2-3-4.googlebot.com"],
  };
  const a: Record<string, string[]> = {
    "crawl-66-249-66-1.googlebot.com.": [IP.googlebot1],
    "crawl-66-249-79-33.googlebot.com.": [IP.googlebot2],
    "crawl-1-2-3-4.googlebot.com.": ["66.249.64.4"],
  };
  const aaaa: Record<string, string[]> = { "crawl-2001-4860-4801-10--1.googlebot.com.": ["2001:4860:4801:10:0:0:0:1"] };
  const asked: string[] = [];
  return {
    asked,
    async reverse(ip) {
      asked.push(ip);
      if (ptr[ip]) return ptr[ip]!;
      throw notFound();
    },
    async resolve4(name) {
      if (a[name]) return a[name]!;
      throw notFound();
    },
    async resolve6(name) {
      if (aaaa[name]) return aaaa[name]!;
      throw notFound();
    },
  };
}
