import type { IncomingMessage } from "node:http";
import type { CheckApiConfig, RuntimeConfig } from "../runtime/config.js";
import { getRequestContext } from "../runtime/requestContext.js";
import { getConnectionMeta } from "../tls-capture/frontProxy.js";
import { classifyIp } from "../runtime/ipClass.js";
import { matchAgentSignature, type ClientSignatureMatch } from "../derive/agentSignatures.js";
import { StorageLimiter, limiterKey } from "../storage/rateLimit.js";
import { isSecretHeader } from "../privacy/redact.js";
import { MetadataIdTokenSource } from "./idToken.js";

/**
 * The "Who are you?" page's server-side check: what the visitor claims to be (its User-Agent, and
 * the Signature-Agent of a Web Bot Auth signature), and whether the Agent Fingerprints API finds
 * that claim holds up (POST /v1/check, verdicts documented in that repo's docs/VERDICTS.md).
 *
 * The check is best-effort. It has a short timeout, is rate limited per visitor and for the whole server, and any failure
 * becomes "check unavailable" on the page. It runs only for /whoami, never in the capture pipeline.
 */

export const VERDICTS = ["verified", "contradicted", "inconsistent", "consistent", "claimed", "unknown"] as const;
export type Verdict = (typeof VERDICTS)[number];


/** The Web Bot Auth headers themselves, always forwarded (their names look like credentials to isSecretHeader). */
const WBA_HEADERS = new Set(["signature", "signature-input", "signature-agent"]);

const MAX_UA_BYTES = 2048;
const MAX_SIGNED_HEADERS = 32;
const MAX_SIGNED_HEADER_BYTES = 16 * 1024;
const MAX_SIGNED_URL_BYTES = 4 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;

export interface SignedRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
}

/** Everything the page needs from the request, read synchronously (TLS metadata goes away with the socket). */
export interface Visitor {
  userAgent: string | null;
  /** plzbot's own User-Agent token match (src/server/derive/agentSignatures.ts). Self-reported. */
  recognizedAgent: ClientSignatureMatch | null;
  /** Signature-Agent header of a Web Bot Auth request, if any. Also a claim. */
  signatureAgent: string | null;
  /** True when Signature and Signature-Input headers are present. */
  signed: boolean;
  /** Why the signed request was not sent to the API, when it was not. */
  signedNote: string | null;
  ip: string | null;
  ipSource: string;
  ipScope: string | null;
  ja4: string | null;
  ja4Note: string | null;
  signedRequest: SignedRequest | null;
}

function header(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  return Array.isArray(v) ? v.join(", ") : v;
}

/**
 * Header names a Web Bot Auth signature covers, from Signature-Input (RFC 9421):
 * `sig1=("@authority" "signature-agent");created=...`. Derived components (`@...`) are rebuilt by
 * the API from the URL and method, so only real header names are returned.
 */
export function coveredHeaders(signatureInput: string): string[] {
  const names = new Set<string>();
  for (const list of signatureInput.matchAll(/\(([^)]*)\)/g)) {
    for (const m of list[1]!.matchAll(/"([^"]+)"/g)) {
      const name = m[1]!.toLowerCase();
      if (!name.startsWith("@")) names.add(name);
    }
  }
  return [...names];
}

/** The request as received, for the API's signature check. Never includes secret headers. */
export function buildSignedRequest(req: IncomingMessage, scheme: string): { signed: SignedRequest | null; note: string | null } {
  const signature = header(req, "signature");
  const signatureInput = header(req, "signature-input");
  if (!signature || !signatureInput) return { signed: null, note: null };

  const authority = header(req, ":authority") ?? header(req, "host");
  if (!authority) return { signed: null, note: "No Host header, so the signed URL cannot be rebuilt." };
  const url = `${scheme}://${authority}${req.url ?? "/"}`;
  if (url.length > MAX_SIGNED_URL_BYTES) return { signed: null, note: "The URL is too long to check." };

  const names = new Set([...WBA_HEADERS, ...coveredHeaders(signatureInput)]);
  const headers: Record<string, string> = {};
  let size = 0;
  for (const name of names) {
    // Credential headers (the same list the capture redacts: privacy/redact.ts) are never forwarded,
    // even when a signature covers them. The API then reports the signature unverifiable, never invalid.
    if (name.startsWith(":") || (!WBA_HEADERS.has(name) && isSecretHeader(name))) continue;
    const v = header(req, name);
    if (v === undefined) continue;
    headers[name] = v;
    size += name.length + v.length;
  }
  if (Object.keys(headers).length > MAX_SIGNED_HEADERS || size > MAX_SIGNED_HEADER_BYTES) {
    return { signed: null, note: "The signed headers are too large to check." };
  }
  return { signed: { method: req.method ?? "GET", url, headers }, note: null };
}

export function readVisitor(req: IncomingMessage, config: RuntimeConfig): Visitor {
  const ctx = getRequestContext(req, config);
  const meta = getConnectionMeta(req.socket);
  const rawUa = header(req, "user-agent");
  const userAgent = rawUa === undefined ? null : rawUa;
  const ja4 = meta?.ja4?.ja4 ?? null;
  let ja4Note: string | null = null;
  if (!ja4) {
    ja4Note = ctx.isTls
      ? meta?.tlsParseNote ?? "No TLS ClientHello was captured for this connection."
      : "TLS was terminated before this server (plain-HTTP deployment or a TLS-terminating proxy), so no JA4 is available.";
  }
  const { signed, note } = buildSignedRequest(req, ctx.scheme);
  return {
    userAgent,
    recognizedAgent: userAgent ? matchAgentSignature(userAgent.slice(0, MAX_UA_BYTES)) : null,
    signatureAgent: header(req, "signature-agent") ?? null,
    signed: Boolean(header(req, "signature") && header(req, "signature-input")),
    signedNote: note,
    ip: ctx.clientIp,
    ipSource: ctx.clientIpSource,
    ipScope: ctx.clientIp ? classifyIp(ctx.clientIp).scope : null,
    ja4,
    ja4Note,
    signedRequest: signed,
  };
}

export interface MethodResult {
  method: string;
  outcome: string;
  detail: string;
}

export interface SignalResult {
  signal: string;
  result: string;
  strength: string;
  detail: string;
  code?: string;
  methods?: MethodResult[];
}

/** The parts of the API's response the page shows. Everything else (the full dataset record) is dropped. */
export interface ApiResult {
  verdict: Verdict;
  explanation: string;
  claimedRecordIds: string[];
  matchedRecordId: string | null;
  agentName: string | null;
  operatorName: string | null;
  checks: SignalResult[];
  datasetCommit: string | null;
}

export type CheckOutcome =
  | { status: "ok"; result: ApiResult; note?: string }
  | { status: "not_configured" | "rate_limited" | "unavailable"; reason: string };

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const strOrNull = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/** Validates and trims the API response. Returns null if it is not a check result. */
export function parseApiResult(body: unknown): ApiResult | null {
  if (!body || typeof body !== "object") return null;
  const b = body as Record<string, unknown>;
  if (!VERDICTS.includes(b.verdict as Verdict)) return null;
  const record = b.record && typeof b.record === "object" ? (b.record as Record<string, unknown>) : null;
  const operator = record?.operator && typeof record.operator === "object" ? (record.operator as Record<string, unknown>) : null;
  const dataset = b.dataset && typeof b.dataset === "object" ? (b.dataset as Record<string, unknown>) : null;
  const checks = Array.isArray(b.checks) ? b.checks : [];
  return {
    verdict: b.verdict as Verdict,
    explanation: str(b.explanation),
    claimedRecordIds: Array.isArray(b.claimed_record_ids) ? b.claimed_record_ids.filter((x): x is string => typeof x === "string") : [],
    matchedRecordId: strOrNull(b.matched_record_id),
    agentName: strOrNull(record?.name),
    operatorName: strOrNull(operator?.name),
    checks: checks
      .filter((c): c is Record<string, unknown> => !!c && typeof c === "object")
      .map((c) => {
        const out: SignalResult = { signal: str(c.signal), result: str(c.result), strength: str(c.strength), detail: str(c.detail) };
        if (strOrNull(c.code)) out.code = str(c.code);
        if (Array.isArray(c.methods)) {
          out.methods = c.methods
            .filter((m): m is Record<string, unknown> => !!m && typeof m === "object")
            .map((m) => ({ method: str(m.method), outcome: str(m.outcome), detail: str(m.detail) }));
        }
        return out;
      }),
    datasetCommit: strOrNull(dataset?.commit),
  };
}

type Post = { status: number; body: unknown } | { error: string };

async function post(api: CheckApiConfig, idToken: string | null, payload: unknown, signal: AbortSignal): Promise<Post> {
  const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json" };
  if (api.apiKey) headers["x-api-key"] = api.apiKey;
  if (idToken) headers.authorization = `Bearer ${idToken}`;
  let res: Response;
  try {
    res = await fetch(`${api.baseUrl}/v1/check`, { method: "POST", headers, body: JSON.stringify(payload), redirect: "error", signal });
  } catch (err) {
    return { error: signal.aborted ? `The check did not answer within ${api.timeoutMs} ms.` : "The check could not be reached." };
  }
  const text = await res.text().catch(() => "");
  if (text.length > MAX_RESPONSE_BYTES) return { error: "The check's answer was too large." };
  let body: unknown = null;
  try {
    body = JSON.parse(text);
  } catch {
    // Non-JSON answers are reported by status below.
  }
  return { status: res.status, body };
}

/** A per-visitor limit on API calls, so reloading the page cannot run up the API's bill. */
export function createCheckLimiter(api: CheckApiConfig | null): StorageLimiter {
  return new StorageLimiter([
    { name: "minute", windowMs: 60_000, max: api?.limitPerMinute ?? 0 },
    { name: "hour", windowMs: 3_600_000, max: api?.limitPerHour ?? 0 },
  ]);
}

/** One limit on API calls for all visitors together, so many addresses cannot run up the bill either. */
export function createGlobalCheckLimiter(api: CheckApiConfig | null): StorageLimiter {
  return new StorageLimiter([
    { name: "minute", windowMs: 60_000, max: api?.globalPerMinute ?? 0 },
    { name: "day", windowMs: 86_400_000, max: api?.globalPerDay ?? 0 },
  ]);
}

const GLOBAL_KEY = "all-visitors";

/** Where checkVisitor gets a Google ID token for a private Cloud Run API. */
export interface IdTokenProvider {
  get(): Promise<string>;
}

/** The ID token source for this config, or null when the API is called with the key alone. */
export function createIdTokenProvider(api: CheckApiConfig | null): IdTokenProvider | null {
  if (!api || api.idToken !== "metadata") return null;
  // The token fetch has its own short timeout; the API call's budget starts after it.
  return new MetadataIdTokenSource({ audience: new URL(api.baseUrl).origin, metadataUrls: api.metadataUrls });
}

function busy(tier: string): CheckOutcome {
  const when = tier === "day" ? "today" : "this minute";
  return { status: "unavailable", reason: `The check is busy right now: this server has used all its checks for ${when}, so this one was skipped. Try again later.` };
}

/** Never throws. Any failure is a `status` the page explains. Every API call, the retry included, counts against `global`. */
export async function checkVisitor(
  visitor: Visitor,
  api: CheckApiConfig | null,
  limiter: StorageLimiter,
  global: StorageLimiter,
  idTokens: IdTokenProvider | null = null,
): Promise<CheckOutcome> {
  if (!api) return { status: "not_configured", reason: "This server is not connected to the Agent Fingerprints API, so the claim was not checked." };
  if (limiter.check(limiterKey(visitor.ip))) {
    return { status: "rate_limited", reason: "Too many checks from your address recently, so this one was skipped. Try again in a minute." };
  }

  const query: Record<string, unknown> = {};
  if (visitor.userAgent) query.ua = visitor.userAgent.slice(0, MAX_UA_BYTES);
  if (visitor.ip) query.ip = visitor.ip;
  if (visitor.ja4) query.ja4 = visitor.ja4;
  if (visitor.signedRequest) query.signed_request = visitor.signedRequest;
  if (Object.keys(query).length === 0) return { status: "unavailable", reason: "There was nothing to check: no user agent, address or TLS fingerprint." };

  let idToken: string | null = null;
  if (idTokens) {
    // Any failure is reported in general terms only: no token, no metadata server answer.
    try {
      idToken = await idTokens.get();
    } catch {
      return { status: "unavailable", reason: "This server could not get its Google sign-in for the check, so the claim was not checked." };
    }
  }
  const over = global.check(GLOBAL_KEY);
  if (over) return busy(over);
  // The API's budget starts now, after the token, so a slow token fetch is not reported as the API timing out.
  const signal = AbortSignal.timeout(api.timeoutMs);
  let res = await post(api, idToken, query, signal);
  let note: string | undefined;
  // The API rejects a malformed signed request with 400. Check the rest of the request instead.
  // The retry is a second API call, so it needs room under the global caps too.
  if ("status" in res && res.status === 400 && query.signed_request) {
    delete query.signed_request;
    note = "The API could not read the request's signature, so it was checked without it.";
    if (Object.keys(query).length) {
      const overOnRetry = global.check(GLOBAL_KEY);
      if (overOnRetry) return busy(overOnRetry);
      res = await post(api, idToken, query, signal);
    }
  }
  if ("error" in res) return { status: "unavailable", reason: res.error };
  if (res.status === 401) return { status: "unavailable", reason: "The check was refused: this server's API key is missing or wrong." };
  // A private Cloud Run service answers 403 itself when the Google ID token is missing or not allowed.
  if (res.status === 403) return { status: "unavailable", reason: "The check was refused: this server is not allowed to call the API (its Google sign-in or API key was not accepted)." };
  if (res.status === 429) return { status: "unavailable", reason: "The check is busy (rate limited). Try again later." };
  if (res.status !== 200) return { status: "unavailable", reason: `The check failed (HTTP ${res.status}).` };
  const result = parseApiResult(res.body);
  if (!result) return { status: "unavailable", reason: "The check's answer was not in the expected format." };
  return note ? { status: "ok", result, note } : { status: "ok", result };
}
