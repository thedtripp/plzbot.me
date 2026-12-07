import { describe, it, expect } from "vitest";
import {
  REDACTED,
  isSecretHeader,
  redactFingerprint,
  redactHeaderValue,
  redactRawHeaders,
  redactUrl,
  redactLogText,
  describeErrorForLog,
} from "../../src/server/privacy/redact.js";
import { fingerprintHash } from "../../src/server/storage/dedupe.js";
import { observed, unavailable, SCHEMA_VERSION, type Fingerprint } from "../../src/shared/schema/types.js";

describe("isSecretHeader", () => {
  it("flags credential headers in any casing", () => {
    for (const h of [
      "Cookie", "set-cookie", "AUTHORIZATION", "Proxy-Authorization", "X-Api-Key", "x-auth-token",
      "X-Amz-Security-Token", "X-Csrf-Token", "X-XSRF-TOKEN", "Private-Token", "X-Session-Id",
      "X-Hub-Signature-256", "Sec-WebSocket-Key", "X-Client-Secret", "X-Goog-Api-Key", "apikey",
      "X-Shopify-Hmac-Sha256", "X-Hmac", "X-Paypal-Transmission-Sig", "X-Sig",
    ]) {
      expect(isSecretHeader(h), h).toBe(true);
    }
  });

  it("leaves the headers plzbot fingerprints on alone", () => {
    for (const h of [
      "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Keep-Alive",
      "Referer", "Origin", "DNT", "Upgrade-Insecure-Requests", "Cache-Control", "TE", "Pragma", "Priority",
      "Sec-GPC", "Sec-Purpose", "Save-Data", "Via", "X-Requested-With", "From", "Sec-Fetch-Site",
      "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Sec-CH-UA", "Sec-CH-UA-Platform",
      "Content-Type", "Content-Length", "X-Forwarded-For", "Forwarded", "X-Real-IP", "Mcp-Protocol-Version",
      ":authority", ":method", ":scheme",
    ]) {
      expect(isSecretHeader(h), h).toBe(false);
    }
  });
});

describe("redactHeaderValue", () => {
  it("keeps the Authorization scheme and drops the credential", () => {
    expect(redactHeaderValue("Authorization", "Bearer eyJhbGciOi.secret.sig")).toBe(`Bearer ${REDACTED}`);
    expect(redactHeaderValue("authorization", "Basic dXNlcjpwYXNz")).toBe(`Basic ${REDACTED}`);
    expect(redactHeaderValue("Proxy-Authorization", "Digest username=\"a\", response=\"b\"")).toBe(`Digest ${REDACTED}`);
    expect(redactHeaderValue("Authorization", "rawtokenwithnoscheme")).toBe(REDACTED);
  });

  it("keeps cookie names and count, never values", () => {
    expect(redactHeaderValue("Cookie", "sid=abc123; theme=dark;csrftoken=xyz")).toBe(`sid=${REDACTED}; theme=${REDACTED}; csrftoken=${REDACTED}`);
    // A nameless cookie is sent as its value alone: that value is the secret (review 7).
    expect(redactHeaderValue("Cookie", "justavalue")).toBe(REDACTED);
    expect(redactHeaderValue("Cookie", "a=b; 7f3a9c1e-nameless")).toBe(`a=${REDACTED}; ${REDACTED}`);
    expect(redactHeaderValue("Cookie", "we ird name=1")).toBe(REDACTED);
    expect(redactHeaderValue("Set-Cookie", "sid=abc; Path=/; HttpOnly")).toBe(`sid=${REDACTED}`);
  });

  it("replaces other credential headers outright", () => {
    expect(redactHeaderValue("X-Api-Key", "sk-live-123")).toBe(REDACTED);
    expect(redactHeaderValue("X-Amz-Security-Token", "FQoGZXIvYXdz")).toBe(REDACTED);
    expect(redactHeaderValue("X-Api-Key", "")).toBe("");
  });

  it("redacts query values in URL-valued headers and leaves ordinary headers unchanged", () => {
    expect(redactHeaderValue("Referer", "https://example.com/reset?token=abc&utm_source=x")).toBe(`https://example.com/reset?token=${REDACTED}&utm_source=x`);
    expect(redactHeaderValue(":path", "/api/v1/fingerprint?access_token=abc")).toBe(`/api/v1/fingerprint?access_token=${REDACTED}`);
    expect(redactHeaderValue("User-Agent", "curl/8.7.1")).toBe("curl/8.7.1");
    expect(redactHeaderValue("Accept", "*/*")).toBe("*/*");
  });

  it("redacts the query of any header whose value is a URL or a path, not only the known URL headers", () => {
    expect(redactHeaderValue("X-Envoy-Original-Path", "/a?token=abc")).toBe(`/a?token=${REDACTED}`);
    expect(redactHeaderValue("X-Upload-Url", "https://s.example/o?X-Goog-Signature=abc")).toBe(`https://s.example/o?X-Goog-Signature=${REDACTED}`);
    expect(redactHeaderValue("Origin", "https://example.com")).toBe("https://example.com");
    expect(redactHeaderValue("Accept-Language", "en-US,en;q=0.9")).toBe("en-US,en;q=0.9");
  });

  it("is idempotent", () => {
    for (const [h, v] of [
      ["Authorization", "Bearer abc"],
      ["Cookie", "a=1; b=2"],
      ["X-Api-Key", "k"],
      ["Referer", "https://a.example/?code=1#frag"],
      ["Cookie", "nameless; a=1"],
      ["Referer", "https://a.example/?7f3a9c1e2b&utm_source=x;t=1#access_token=z"],
      ["X-Upload-Url", "https://u:p@ss@a.example/?sig=1"],
    ] as const) {
      const once = redactHeaderValue(h, v);
      expect(redactHeaderValue(h, once)).toBe(once);
    }
  });
});

describe("redactUrl", () => {
  it("redacts every query value except campaign tags", () => {
    expect(redactUrl("/?token=abc&api_key=k&utm_campaign=launch&ref=hn&source=x")).toBe(
      `/?token=${REDACTED}&api_key=${REDACTED}&utm_campaign=launch&ref=hn&source=x`,
    );
    expect(redactUrl("/behavior?debug")).toBe("/behavior?debug");
    expect(redactUrl("/a?x=1#section")).toBe(`/a?x=${REDACTED}#section`);
    expect(redactUrl("/plain/path")).toBe("/plain/path");
    expect(redactUrl("")).toBe("");
  });

  it("redacts user:password in an absolute URL", () => {
    expect(redactUrl("http://user:pass@example.com/x?y=1")).toBe(`http://${REDACTED}@example.com/x?y=${REDACTED}`);
    // An unencoded "@" in the password: everything up to the last one goes (review 7).
    expect(redactUrl("https://user:p@ss@example.com/")).toBe(`https://${REDACTED}@example.com/`);
  });

  it("treats ';' as a separator, and redacts bare tokens and fragment values (review 7)", () => {
    // A server that splits on ';' would read token=... as its own parameter, not part of utm_source.
    expect(redactUrl("/?utm_source=x;token=abc")).toBe(`/?utm_source=x;token=${REDACTED}`);
    // A bare parameter is kept only if it looks like a word; a token passed alone is not.
    expect(redactUrl("/verify?7f3a9c1e2b4d")).toBe(`/verify?${REDACTED}`);
    expect(redactUrl("/a?amp&debug")).toBe("/a?amp&debug");
    // OAuth's implicit flow puts tokens in the fragment; a plain anchor is kept.
    expect(redactUrl("/cb#access_token=abc&state=x")).toBe(`/cb#access_token=${REDACTED}&state=${REDACTED}`);
    expect(redactUrl("/docs#section-2")).toBe("/docs#section-2");
  });

  it("never throws on malformed input", () => {
    expect(redactUrl("/?%E0%A4%A=1&=2&&")).toBe(`/?%E0%A4%A=${REDACTED}&=${REDACTED}&&`);
  });
});

describe("redactRawHeaders", () => {
  it("keeps names, casing and order; replaces only secret values", () => {
    const raw = ["Host", "plzbot.me", "Authorization", "Bearer s3cret", "Cookie", "sid=abc", "User-Agent", "curl/8.7.1", "X-Api-Key", "k1"];
    expect(redactRawHeaders(raw)).toEqual([
      "Host", "plzbot.me", "Authorization", `Bearer ${REDACTED}`, "Cookie", `sid=${REDACTED}`, "User-Agent", "curl/8.7.1", "X-Api-Key", REDACTED,
    ]);
  });
});

describe("redactFingerprint", () => {
  const doc = (): Fingerprint => ({
    schemaVersion: SCHEMA_VERSION,
    fingerprintId: "11111111-1111-4111-8111-111111111111",
    generatedAt: "2026-11-16T00:00:00.000Z",
    request: { method: "GET", httpVersion: "2.0", target: "/?token=abc", scheme: "https", receivedAt: "2026-11-16T00:00:00.000Z" },
    server: {
      network: [],
      tls: [],
      http: [
        observed("http.target", "http", "server", "x", "/?token=abc"),
        observed("http.headers_raw", "http", "server", "x", [":path", "/?token=abc", "authorization", "Bearer abc", "cookie", "a=1", "user-agent", "curl/8"], { count: 4 }),
        observed("http.headers.referer", "http", "server", "x", "https://x.example/?code=1"),
        observed("http.headers.x_api_key", "http", "server", "x", "k1"),
        observed("http.headers.user_agent", "http", "server", "x", "curl/8"),
        observed("http.headers.cookie_names", "http", "server", "x", ["a"]),
        observed("http.headers.authorization_present", "http", "server", "x", true),
        unavailable("http.headers.origin", "http", "server", "x"),
      ],
      http2: [],
      clientHints: [],
      mcp: [],
    },
    client: null,
    derived: [],
    interpretation: { assessments: [] },
  });

  it("removes every secret and nothing else", () => {
    const input = doc();
    const out = redactFingerprint(input);
    const text = JSON.stringify(out);
    for (const secret of ["token=abc", "Bearer abc", "a=1", "code=1", "k1"]) expect(text).not.toContain(secret);
    expect(out.request.target).toBe(`/?token=${REDACTED}`);
    const get = (id: string) => out.server.http.find((o) => o.id === id)!;
    expect(get("http.headers.user_agent").raw).toBe("curl/8");
    expect(get("http.headers.cookie_names").raw).toEqual(["a"]);
    expect(get("http.headers.authorization_present").raw).toBe(true);
    expect(get("http.headers_raw").raw).toEqual([":path", `/?token=${REDACTED}`, "authorization", `Bearer ${REDACTED}`, "cookie", `a=${REDACTED}`, "user-agent", "curl/8"]);
    // The input is not modified.
    expect(JSON.stringify(input)).toContain("Bearer abc");
  });

  it("does not change the fingerprint hash of a real document (the redacted fields are per-request)", () => {
    const input = doc();
    // No collector records a single credential header like this one; it is in the fixture only to test redaction.
    input.server.http = input.server.http.filter((o) => o.id !== "http.headers.x_api_key");
    expect(fingerprintHash(redactFingerprint(input))).toBe(fingerprintHash(input));
  });

  it("is idempotent and tolerates partial documents", () => {
    const once = redactFingerprint(doc());
    expect(redactFingerprint(once)).toEqual(once);
    expect(() => redactFingerprint({ schemaVersion: "1.0.0" } as unknown as Fingerprint)).not.toThrow();
  });
});

describe("redaction of log text (review 8, R-340)", () => {
  it("replaces whole postgres:// and postgresql:// URLs, wherever they appear", () => {
    for (const scheme of ["postgres", "postgresql", "POSTGRESQL"]) {
      const out = redactLogText(`connect failed: ${scheme}://neon_user:s3cr3t-pw@ep-x.example.tech/db?sslmode=require&password=q (retrying)`);
      expect(out).toBe(`connect failed: ${scheme}://${REDACTED} (retrying)`);
    }
    expect(redactLogText('url="postgresql://u:p@h/db"')).toBe(`url="postgresql://${REDACTED}"`);
  });

  it("removes user:password from any other URL, keeping the host", () => {
    expect(redactLogText("GET https://user:pa@ss@api.example/v1 failed")).toBe(`GET https://${REDACTED}@api.example/v1 failed`);
    expect(redactLogText("redis://:token@cache:6379 and mysql://root:pw@db")).toBe(`redis://${REDACTED}@cache:6379 and mysql://${REDACTED}@db`);
    expect(redactLogText("https://api.example/path?q=1 has no credentials")).toBe("https://api.example/path?q=1 has no credentials");
  });

  it("describes an error by its stack only, redacted, without its other fields", () => {
    const err = Object.assign(new TypeError("Invalid URL postgresql://u:SECRET@h/db"), { input: "https://u:SECRET2@x" });
    const text = describeErrorForLog(err);
    expect(text).toContain("TypeError: Invalid URL postgresql://");
    expect(text).not.toContain("SECRET");
    expect(describeErrorForLog("plain postgres://a:SECRET@b")).not.toContain("SECRET");
  });
});
