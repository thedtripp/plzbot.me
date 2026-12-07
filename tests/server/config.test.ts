import { describe, it, expect } from "vitest";
import { loadConfig, parseTrustedProxy } from "../../src/server/runtime/config.js";
import { clientFromForwardedFor } from "../../src/server/runtime/requestContext.js";

describe("runtime config", () => {
  it("defaults to TLS mode on 127.0.0.1:8443 with no trusted proxy", () => {
    const c = loadConfig({});
    expect(c.mode).toBe("tls");
    expect(c.port).toBe(8443);
    expect(c.host).toBe("127.0.0.1");
    expect(c.trustedProxy).toEqual({ hops: 0, clientIpHeader: null });
    expect(c.httpPort).toBe(0);
  });

  it("http mode binds 0.0.0.0:8080 by default and honors PaaS-style PORT", () => {
    expect(loadConfig({ PLZBOT_MODE: "http" }).port).toBe(8080);
    expect(loadConfig({ PLZBOT_MODE: "http" }).host).toBe("0.0.0.0");
    expect(loadConfig({ PLZBOT_MODE: "http", PORT: "10000" }).port).toBe(10000);
    expect(loadConfig({ PLZBOT_MODE: "http", PORT: "10000", PLZBOT_PORT: "9" }).port).toBe(9);
  });

  it("rejects unknown modes", () => {
    expect(() => loadConfig({ PLZBOT_MODE: "h3" })).toThrow(/PLZBOT_MODE/);
  });

  it("parses trusted-proxy settings", () => {
    expect(parseTrustedProxy(undefined, undefined)).toEqual({ hops: 0, clientIpHeader: null });
    expect(parseTrustedProxy("true", undefined)).toEqual({ hops: 1, clientIpHeader: null });
    expect(parseTrustedProxy("2", "CF-Connecting-IP")).toEqual({ hops: 2, clientIpHeader: "cf-connecting-ip" });
    expect(parseTrustedProxy("0", "fly-client-ip")).toEqual({ hops: 0, clientIpHeader: "fly-client-ip" });
    expect(() => parseTrustedProxy("lots", undefined)).toThrow();
  });

  it("reads the client as the Nth X-Forwarded-For entry from the right, N = trusted proxies", () => {
    expect(clientFromForwardedFor("74.7.230.29, 203.0.113.50", 1)).toBe("203.0.113.50");
    expect(clientFromForwardedFor("74.7.230.29, 203.0.113.50, 10.0.0.2", 2)).toBe("203.0.113.50");
    expect(clientFromForwardedFor(" 203.0.113.50 ", 1)).toBe("203.0.113.50");
    // Fewer entries than trusted proxies: nothing trustworthy, the caller keeps the TCP peer.
    expect(clientFromForwardedFor("203.0.113.50", 2)).toBeNull();
    expect(clientFromForwardedFor(undefined, 1)).toBeNull();
    expect(clientFromForwardedFor("", 1)).toBeNull();
    expect(clientFromForwardedFor("203.0.113.50", 0)).toBeNull();
  });
});
