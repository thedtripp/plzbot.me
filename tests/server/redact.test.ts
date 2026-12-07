import { describe, it, expect } from "vitest";
import {
  REDACTED,
  isSecretHeader,
  redactFingerprint,
  redactHeaderValue,
  redactRawHeaders,
  redactUrl,
} from "../../src/server/privacy/redact.js";
import { fingerprintHash } from "../../src/server/storage/dedupe.js";
import { observed, unavailable, SCHEMA_VERSION, type Fingerprint } from "../../src/shared/schema/types.js";

describe("isSecretHeader", () => {
  it("flags credential headers in any casing", () => {
    for (const h of [
      "Cookie", "set-cookie", "AUTHORIZATION", "Proxy-Authorization", "X-Api-Key", "x-auth-token",
      "X-Amz-Security-Token", "X-Csrf-Token", "X-XSRF-TOKEN", "Private-Token", "X-Session-Id",
      "X-Hub-Signature-256", "Sec-WebSocket-Key", "X-Client-Secret", "X-Goog-Api-Key", "apikey",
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
    expect(redactHeaderValue("Cookie", "justavalue")).toBe(`justavalue=${REDACTED}`);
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

  it("is idempotent", () => {
    for (const [h, v] of [
      ["Authorization", "Bearer abc"],
      ["Cookie", "a=1; b=2"],
      ["X-Api-Key", "k"],
      ["Referer", "https://a.example/?code=1#frag"],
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
