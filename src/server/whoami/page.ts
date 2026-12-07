import type { IncomingMessage, ServerResponse } from "node:http";
import type { RuntimeConfig } from "../runtime/config.js";
import { checkVisitor, createCheckLimiter, createGlobalCheckLimiter, createIdTokenProvider, readVisitor, type CheckOutcome, type Verdict, type Visitor } from "./check.js";

/**
 * GET /whoami: "Who are you?" One server-rendered page that works without JavaScript, for
 * browsers, AI agents, crawlers and scripts alike. JSON with `?format=json` or
 * `Accept: application/json`. The verdict wording follows the Agent Fingerprints API's
 * docs/VERDICTS.md: what each verdict establishes, and what it does not.
 */

interface VerdictText {
  title: string;
  tone: "good" | "bad" | "warn" | "neutral";
  means: string;
  doesNotProve: string;
}

export const VERDICT_TEXT: Record<Verdict, VerdictText> = {
  verified: {
    title: "Verified",
    tone: "good",
    means:
      "Your request passed a check the claimed agent's operator publishes: its IP list, forward-confirmed reverse DNS, or a Web Bot Auth signature by one of its keys. The request came from infrastructure the operator says that agent uses.",
    doesNotProve:
      "Verified is not proof of who sent it. Another tenant on a shared cloud range could send from the same addresses. It does not mean the request is authorized, and says nothing about its content. Unless the signature check passed, it is not cryptographic authentication.",
  },
  contradicted: {
    title: "Contradicted",
    tone: "bad",
    means: "Your claim fails every check the claimed agent's operator publishes. That is strong evidence of impersonation.",
    doesNotProve:
      "Contradicted is strong evidence, not proof. It assumes the address seen here is the real client address, not a proxy or load balancer in front of it.",
  },
  inconsistent: {
    title: "Inconsistent",
    tone: "warn",
    means:
      "No operator check decided. Your TLS fingerprint (JA4) differs from every capture of the claimed agent, so the claim is doubtful.",
    doesNotProve: "It does not prove impersonation: agents do change TLS stacks, and this one may have done so since it was last captured.",
  },
  consistent: {
    title: "Consistent",
    tone: "neutral",
    means: "No operator check decided. Your TLS fingerprint (JA4) matches a capture of the claimed agent.",
    doesNotProve: "It does not mean you are that agent: other clients share or can imitate the same TLS stack. Not verified.",
  },
  claimed: {
    title: "Claimed",
    tone: "neutral",
    means: "You say you are a known agent, and nothing available decides it either way.",
    doesNotProve: "Claimed means nothing was decided: not genuine, not fake. Only that the client says it is this agent.",
  },
  unknown: {
    title: "Unknown",
    tone: "neutral",
    means:
      "Your user agent names no agent in the dataset (most browsers and many scripts do not), so there is no claim to test.",
    doesNotProve: "It does not mean you are a human, a browser, or harmless.",
  },
};

const UNAVAILABLE_TITLE: Record<Exclude<CheckOutcome["status"], "ok">, string> = {
  not_configured: "Check unavailable",
  rate_limited: "Check skipped",
  unavailable: "Check unavailable",
};

export function wantsJson(req: IncomingMessage): boolean {
  const format = new URL(req.url ?? "/", "https://placeholder.invalid").searchParams.get("format");
  if (format === "json") return true;
  if (format === "html") return false;
  const accept = String(req.headers.accept ?? "").toLowerCase();
  return accept.includes("application/json") && !accept.includes("text/html");
}

const IP_NOTE: Record<string, string> = {
  loopback: "This is a loopback address: the request came from this machine, or through a local proxy. Operator IP checks cannot verify it.",
  private: "This is a private network address, probably a proxy or load balancer in front of this server, not your real address.",
  unique_local: "This is a private network address, probably a proxy in front of this server, not your real address.",
  link_local: "This is a link-local address, not a public one.",
  shared_cgnat: "This is a carrier-grade NAT address, shared by many clients.",
};

export function whoamiJson(visitor: Visitor, outcome: CheckOutcome): unknown {
  const check =
    outcome.status === "ok"
      ? {
          status: "ok",
          verdict: outcome.result.verdict,
          means: VERDICT_TEXT[outcome.result.verdict].means,
          does_not_prove: VERDICT_TEXT[outcome.result.verdict].doesNotProve,
          explanation: outcome.result.explanation,
          claimed_record_ids: outcome.result.claimedRecordIds,
          matched_record_id: outcome.result.matchedRecordId,
          agent: outcome.result.agentName,
          operator: outcome.result.operatorName,
          checks: outcome.result.checks,
          dataset_commit: outcome.result.datasetCommit,
          ...(outcome.note ? { note: outcome.note } : {}),
        }
      : { status: outcome.status, reason: outcome.reason };
  return {
    page: "Who are you?",
    claim: {
      user_agent: visitor.userAgent,
      recognized_agent: visitor.recognizedAgent,
      signature_agent: visitor.signatureAgent,
      signed: visitor.signed,
      ...(visitor.signedNote ? { signed_note: visitor.signedNote } : {}),
    },
    evidence: {
      ip: visitor.ip,
      ip_source: visitor.ipSource,
      ip_scope: visitor.ipScope,
      ...(visitor.ipScope && IP_NOTE[visitor.ipScope] ? { ip_note: IP_NOTE[visitor.ipScope] } : {}),
      ja4: visitor.ja4,
      ...(visitor.ja4Note ? { ja4_note: visitor.ja4Note } : {}),
    },
    check,
    about:
      "The user agent is a claim: any client can send any string. The address, TLS fingerprint and Web Bot Auth signature are evidence about that claim, checked by the Agent Fingerprints API. Cookies and Authorization headers are never read or shown.",
  };
}

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const code = (v: string | null, empty = "(none)") => (v === null || v === "" ? `<span class="faint">${empty}</span>` : `<code>${esc(v)}</code>`);

function row(label: string, value: string): string {
  return `<tr><th scope="row">${esc(label)}</th><td>${value}</td></tr>`;
}

function claimSection(v: Visitor): string {
  const agent = v.recognizedAgent
    ? `${esc(v.recognizedAgent.name)} <span class="faint">(${esc(v.recognizedAgent.vendor)}, ${esc(v.recognizedAgent.category.replace(/_/g, " "))})</span>`
    : '<span class="faint">No known agent token in your user agent.</span>';
  const signed = v.signed
    ? `Yes: a Web Bot Auth signature${v.signatureAgent ? "" : " with no Signature-Agent"}.${v.signedNote ? ` ${v.signedNote}` : ""}`
    : "No";
  return `
      <section class="block">
        <h2>What you claim to be</h2>
        <p class="lead">Your user agent is a claim. Any client can send any string.</p>
        <table class="kv-table">
          ${row("User-Agent", code(v.userAgent, "(none sent)"))}
          ${row("Recognized agent token", agent)}
          ${row("Signature-Agent", code(v.signatureAgent))}
          ${row("Signed request", esc(signed))}
        </table>
      </section>`;
}

function evidenceSection(v: Visitor): string {
  const ipNote = v.ipScope && IP_NOTE[v.ipScope] ? `<span class="note">${esc(IP_NOTE[v.ipScope]!)}</span>` : "";
  return `
      <section class="block">
        <h2>What this server observed</h2>
        <p class="lead">Evidence about the claim. Cookies and Authorization headers are never read or shown.</p>
        <table class="kv-table">
          ${row("Your address", `${code(v.ip, "(unknown)")} <span class="faint">from ${esc(v.ipSource)}</span>${ipNote}`)}
          ${row("TLS fingerprint (JA4)", v.ja4 ? code(v.ja4) : `<span class="faint">not available</span><span class="note">${esc(v.ja4Note ?? "")}</span>`)}
        </table>
      </section>`;
}

function verdictSection(outcome: CheckOutcome): string {
  if (outcome.status !== "ok") {
    return `
      <section class="block" id="verdict">
        <h2>Does the claim hold up?</h2>
        <p><span class="verdict-badge neutral">${esc(UNAVAILABLE_TITLE[outcome.status])}</span></p>
        <p>${esc(outcome.reason)}</p>
        <p class="lead">Nothing was decided about your claim. That is neither a pass nor a fail.</p>
      </section>`;
  }
  const r = outcome.result;
  const t = VERDICT_TEXT[r.verdict];
  const claimed = r.agentName
    ? `${esc(r.agentName)}${r.operatorName ? ` <span class="faint">(${esc(r.operatorName)})</span>` : ""}`
    : r.claimedRecordIds.length
      ? r.claimedRecordIds.map((id) => `<code>${esc(id)}</code>`).join(", ")
      : '<span class="faint">no agent in the dataset</span>';
  const checks = r.checks
    .map((c) => {
      const methods = (c.methods ?? [])
        .map((m) => `<li><code>${esc(m.method)}</code>: ${esc(m.outcome)}. ${esc(m.detail)}</li>`)
        .join("");
      return `<tr><td><code>${esc(c.signal)}</code></td><td><code>${esc(c.result)}</code>${c.code ? ` <code>${esc(c.code)}</code>` : ""}</td><td class="faint">${esc(c.strength.replace(/_/g, " "))}</td><td>${esc(c.detail)}${methods ? `<ul class="methods">${methods}</ul>` : ""}</td></tr>`;
    })
    .join("");
  return `
      <section class="block" id="verdict">
        <h2>Does the claim hold up?</h2>
        <p><span class="verdict-badge ${t.tone}">${esc(t.title)}</span> <span class="faint">Claimed agent:</span> ${claimed}</p>
        <p><strong>What it means.</strong> ${esc(t.means)}</p>
        <p><strong>What it does not prove.</strong> ${esc(t.doesNotProve)}</p>
        ${outcome.note ? `<p class="lead">${esc(outcome.note)}</p>` : ""}
        <p class="lead">The API's explanation: ${esc(r.explanation)}</p>
        <table class="obs-table checks-table">
          <thead><tr><th>Signal</th><th>Result</th><th>Strength</th><th>Detail</th></tr></thead>
          <tbody>${checks}</tbody>
        </table>
        ${r.datasetCommit ? `<p class="lead">Dataset commit <code>${esc(r.datasetCommit.slice(0, 12))}</code>.</p>` : ""}
      </section>`;
}

export function whoamiHtml(visitor: Visitor, outcome: CheckOutcome): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Who are you? | plzbot.me</title>
  <meta name="description" content="What your client claims to be, and whether that claim holds up." />
  <link rel="alternate" type="application/json" href="/whoami?format=json" />
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page">
    <header class="hero">
      <div>
        <h1>Who are you?</h1>
        <p>What your client claims to be, and whether that claim holds up. Checked live, for this request, by the Agent Fingerprints API. Scripts and agents: add <code>?format=json</code> or send <code>Accept: application/json</code>.</p>
      </div>
      <nav class="top-nav">
        <a href="/">Fingerprint</a>
        <a href="/whoami" class="active">Who are you?</a>
        <a href="/behavior">Behavior</a>
        <a href="/docs.html">How it works</a>
        <a href="/api/v1">API</a>
        <a href="https://www.ddtripp.com/plzbot.me/">About</a>
      </nav>
    </header>
${verdictSection(outcome)}
${claimSection(visitor)}
${evidenceSection(visitor)}
      <section class="block">
        <h2>How the check works</h2>
        <p class="lead">The user agent is the claim. Only checks the claimed agent's operator publishes (its IP list, forward-confirmed reverse DNS, a Web Bot Auth signature) can make a claim verified or contradicted. A TLS fingerprint is shared by many clients, so it can only make a claim consistent or inconsistent, never verified.</p>
      </section>

    <footer class="page-footer">
      <p>This page is computed fresh for each request. The visit is recorded like any other page view (<a href="/docs.html#privacy">privacy</a>).</p>
    </footer>
  </div>
</body>
</html>
`;
}

const CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

export function whoamiRoute(config: RuntimeConfig): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const limiter = createCheckLimiter(config.checkApi);
  const global = createGlobalCheckLimiter(config.checkApi);
  const idTokens = createIdTokenProvider(config.checkApi);
  return async (req, res) => {
    // Read everything first: the connection's TLS metadata goes away if the client closes early.
    const visitor = readVisitor(req, config);
    const json = wantsJson(req);
    const outcome = await checkVisitor(visitor, config.checkApi, limiter, global, idTokens);
    res.statusCode = 200;
    res.setHeader("cache-control", "no-store");
    res.setHeader("vary", "Accept, Accept-CH");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("referrer-policy", "no-referrer");
    if (json) {
      res.setHeader("content-type", "application/json; charset=utf-8");
      res.end(JSON.stringify(whoamiJson(visitor, outcome), null, 2));
      return;
    }
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("content-security-policy", CSP);
    res.end(whoamiHtml(visitor, outcome));
  };
}
