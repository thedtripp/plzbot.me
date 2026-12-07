import type { Fingerprint, Observation } from "../../shared/schema/types.js";

/**
 * Removes visitors' secrets from what plzbot records, before anything is stored, returned, logged
 * or exported. Applied in the collectors (so every response, MCP result and stored record is
 * already clean) and again to the whole document just before it is saved.
 *
 * What counts as a secret:
 * - credential-bearing headers: Cookie, Set-Cookie, Authorization, Proxy-Authorization, and any
 *   header whose name says it carries a key, token, secret, password, session or signature
 *   (X-Api-Key, X-Auth-Token, X-Amz-Security-Token, X-Csrf-Token, ...). The header name and its
 *   position are kept, so header order still works as a fingerprint; only the value goes.
 * - query-string values in the request target, the HTTP/2 :path and URL-valued headers such as
 *   Referer: tokens are often passed that way. Parameter names are kept; values are replaced,
 *   except for a few harmless campaign parameters (utm_*, ref, source).
 * - user:password in an absolute URL.
 *
 * Every function here is idempotent: redacting an already-redacted value changes nothing, so the
 * one-off clean-up of old rows (scripts/redact-stored.ts) can be run more than once.
 */

export const REDACTED = "[redacted]";

/** Header names that always carry credentials. Lowercase. */
const SECRET_HEADER_NAMES = new Set([
  "cookie",
  "cookie2",
  "set-cookie",
  "set-cookie2",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "apikey",
  "x-auth-token",
  "x-access-token",
  "x-refresh-token",
  "x-amz-security-token",
  "x-csrf-token",
  "x-csrftoken",
  "x-xsrf-token",
  "x-goog-api-key",
  "private-token",
  "x-vault-token",
]);

/** Any header whose name contains one of these is treated as secret too (case-insensitive). */
const SECRET_NAME_PATTERN = /auth|token|secret|passw|pwd|api-?key|apikey|(^|[-_])key$|csrf|xsrf|session|cookie|jwt|signature|credential|bearer/;

/** Headers whose value is a URL, so their query string is redacted rather than the whole value. */
const URL_HEADER_PATTERN = /^(:path|referer|referrer|location|content-location|x-original-url|x-rewrite-url|x-forwarded-uri|x-original-uri)$/;

/** Query parameters whose values are kept: campaign tags with no secret in them. Lowercase. */
const KEEP_QUERY_PARAM = (name: string) => /^utm_[a-z]+$/.test(name) || name === "ref" || name === "source";

/** A valid auth-scheme token (RFC 9110 §11.1), short enough to be a scheme and not a credential. */
const AUTH_SCHEME = /^[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]{0,31}$/;
/** A cookie name we are willing to show (RFC 6265 token, bounded length). */
const COOKIE_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;

export function isSecretHeader(name: string): boolean {
  const n = name.toLowerCase();
  if (n.startsWith(":")) return false; // pseudo-headers: :method, :authority, :scheme, :path (handled as a URL)
  return SECRET_HEADER_NAMES.has(n) || SECRET_NAME_PATTERN.test(n);
}

/** "Bearer abc" -> "Bearer [redacted]"; a value with no recognizable scheme -> "[redacted]". */
function redactAuthorization(value: string): string {
  const trimmed = value.trim();
  const space = trimmed.search(/\s/);
  if (space > 0) {
    const scheme = trimmed.slice(0, space);
    if (AUTH_SCHEME.test(scheme)) return `${scheme} ${REDACTED}`;
  }
  return REDACTED;
}

/** "a=1; b=2" -> "a=[redacted]; b=[redacted]". Names that don't look like cookie names are dropped to "[redacted]" too. */
function redactCookie(value: string): string {
  if (value.trim() === "") return value;
  return value
    .split(";")
    .map((pair) => pair.trim())
    .filter(Boolean)
    .map((pair) => {
      const name = pair.split("=")[0]!.trim();
      return COOKIE_NAME.test(name) ? `${name}=${REDACTED}` : REDACTED;
    })
    .join("; ");
}

/** Set-Cookie: keep only the cookie name. */
function redactSetCookie(value: string): string {
  if (value.trim() === "") return value;
  const name = value.split(";")[0]!.split("=")[0]!.trim();
  return COOKIE_NAME.test(name) ? `${name}=${REDACTED}` : REDACTED;
}

/**
 * Redacts the secret parts of a URL or request target: user:password in an absolute URL, and every
 * query value except harmless campaign tags. The path and fragment are kept. Not a URL parser on
 * purpose: request targets can be malformed, and this must never throw or drop the value.
 */
export function redactUrl(url: string): string {
  let out = url.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#@]*@/, `$1${REDACTED}@`);
  const q = out.indexOf("?");
  if (q === -1) return out;
  const hash = out.indexOf("#", q);
  const query = hash === -1 ? out.slice(q + 1) : out.slice(q + 1, hash);
  const fragment = hash === -1 ? "" : out.slice(hash);
  const cleaned = query
    .split("&")
    .map((part) => {
      const eq = part.indexOf("=");
      if (eq === -1) return part; // a bare flag like "?debug" has no value
      const name = part.slice(0, eq);
      let decoded = name;
      try {
        decoded = decodeURIComponent(name.replace(/\+/g, " "));
      } catch {
        /* keep the raw name */
      }
      return KEEP_QUERY_PARAM(decoded.toLowerCase()) ? part : `${name}=${REDACTED}`;
    })
    .join("&");
  out = out.slice(0, q + 1) + cleaned + fragment;
  return out;
}

/** The value to record for one header. Non-secret headers come back unchanged. */
export function redactHeaderValue(name: string, value: string): string {
  const n = name.toLowerCase();
  if (URL_HEADER_PATTERN.test(n)) return redactUrl(value);
  if (!isSecretHeader(n)) return value;
  if (n === "authorization" || n === "proxy-authorization") return redactAuthorization(value);
  if (n === "cookie" || n === "cookie2") return redactCookie(value);
  if (n === "set-cookie" || n === "set-cookie2") return redactSetCookie(value);
  return value === "" ? value : REDACTED;
}

/** Node's rawHeaders shape: [name, value, name, value, ...]. Names, order and casing are kept. */
export function redactRawHeaders(raw: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < raw.length; i += 2) {
    const name = raw[i]!;
    out.push(name);
    if (i + 1 < raw.length) out.push(redactHeaderValue(name, String(raw[i + 1])));
  }
  return out;
}

/** Header observations (http.headers.<snake_case>) whose value is a URL. */
const URL_OBSERVATIONS = new Set(["http.target", "http.headers.referer"]);

function redactObservation(o: Observation): Observation {
  if (o.status !== "observed") return o;
  if (o.id === "http.headers_raw" && Array.isArray(o.raw)) {
    return { ...o, raw: redactRawHeaders(o.raw as string[]) };
  }
  if (URL_OBSERVATIONS.has(o.id)) {
    return {
      ...o,
      raw: typeof o.raw === "string" ? redactUrl(o.raw) : o.raw,
      normalized: typeof o.normalized === "string" ? redactUrl(o.normalized) : o.normalized,
    };
  }
  // A single-header observation for a credential header (none are collected today, but older or
  // future collectors might add one): http.headers.x_api_key -> header name x-api-key.
  const m = /^http\.headers\.([a-z0-9_]+)$/.exec(o.id);
  if (m && !o.id.endsWith("_present") && !o.id.endsWith("_names") && isSecretHeader(m[1]!.replace(/_/g, "-"))) {
    const name = m[1]!.replace(/_/g, "-");
    const fix = (v: unknown) => (typeof v === "string" ? redactHeaderValue(name, v) : v === null || v === undefined ? v : REDACTED);
    return { ...o, raw: fix(o.raw), normalized: fix(o.normalized) };
  }
  return o;
}

/**
 * Redacts a whole fingerprint document (as built, or as stored in Postgres). Returns a new
 * object; the input is not modified. Tolerates older or partial documents.
 */
export function redactFingerprint<T extends Fingerprint>(fp: T): T {
  const server = fp.server as Fingerprint["server"] | undefined;
  return {
    ...fp,
    request: fp.request && typeof fp.request.target === "string" ? { ...fp.request, target: redactUrl(fp.request.target) } : fp.request,
    server: server
      ? {
          ...server,
          http: Array.isArray(server.http) ? server.http.map(redactObservation) : server.http,
          http2: Array.isArray(server.http2) ? server.http2.map(redactObservation) : server.http2,
        }
      : server,
  };
}
