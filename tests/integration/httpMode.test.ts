import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";

/**
 * PLZBOT_MODE=http: the app behind a TLS-terminating proxy. No front proxy, no TLS socket —
 * the TLS category must be reported as unavailable (not omitted), proxy headers must be shown
 * but only *trusted* when configured, and everything else must keep working.
 */
function startServer(env: NodeJS.ProcessEnv): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http", ...env })));
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    }),
  );
}

function getJson(port: number, pathname: string, headers: Record<string, string> = {}): Promise<{ status: number; body: any }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: "127.0.0.1", port, path: pathname, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      })
      .on("error", reject);
  });
}

const obs = (fp: any, id: string) =>
  [...Object.values(fp.server)].flatMap((g: any) => g).find((o: any) => o.id === id);

describe("HTTP mode (behind a TLS-terminating proxy)", () => {
  describe("without a trusted proxy", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({})));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("serves /healthz with the mode", async () => {
      const { status, body } = await getJson(port, "/healthz");
      expect(status).toBe(200);
      expect(body.mode).toBe("http");
    });

    it("reports every TLS signal as unavailable with an upstream-termination reason", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint");
      expect(fp.request.scheme).toBe("http");
      expect(fp.server.tls.length).toBeGreaterThanOrEqual(10);
      for (const o of fp.server.tls) {
        expect(o.status).toBe("unavailable");
        expect(o.collectionMethod).toBe("tls_terminated_upstream");
      }
      expect(fp.derived.find((d: any) => d.id === "derived.ja4").status).toBe("unavailable");
    });

    it("shows X-Forwarded-For but does NOT use it for client_ip", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "x-forwarded-for": "203.0.113.9", "x-forwarded-proto": "https" });
      expect(obs(fp, "network.x_forwarded_for").normalized.trust).toBe("untrusted_client_suppliable");
      expect(obs(fp, "network.client_ip").raw).toBe("127.0.0.1");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("tcp_peer");
      expect(fp.request.scheme).toBe("http");
    });
  });

  describe("with one trusted proxy", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({ PLZBOT_TRUST_PROXY: "1" })));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("takes client_ip from the last X-Forwarded-For entry (the one the proxy appended) and scheme from X-Forwarded-Proto", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", {
        "x-forwarded-for": "198.51.100.4, 203.0.113.9, 10.0.0.2",
        "x-forwarded-proto": "https",
      });
      expect(obs(fp, "network.client_ip").raw).toBe("10.0.0.2");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("x_forwarded_for:trusted_hops=1");
      expect(obs(fp, "network.remote_ip").raw).toBe("127.0.0.1");
      expect(fp.request.scheme).toBe("https");
    });

    it("ignores an address the client wrote into X-Forwarded-For itself (review 7, R-328)", async () => {
      // The client sent "X-Forwarded-For: 74.7.230.29" (a GPTBot address); the proxy appended the
      // address it really came from.
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "x-forwarded-for": "74.7.230.29, 203.0.113.50" });
      expect(obs(fp, "network.client_ip").raw).toBe("203.0.113.50");
    });

    it("falls back to the TCP peer when the header is absent", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint");
      expect(obs(fp, "network.client_ip").raw).toBe("127.0.0.1");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("tcp_peer");
    });
  });

  describe("with two trusted proxies", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({ PLZBOT_TRUST_PROXY: "2" })));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("takes client_ip from the second entry from the right", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "x-forwarded-for": "74.7.230.29, 198.51.100.4, 10.0.0.2" });
      expect(obs(fp, "network.client_ip").raw).toBe("198.51.100.4");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("x_forwarded_for:trusted_hops=2");
    });

    it("uses the TCP peer when there are fewer entries than trusted proxies", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "x-forwarded-for": "74.7.230.29" });
      expect(obs(fp, "network.client_ip").raw).toBe("127.0.0.1");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("tcp_peer");
    });
  });

  describe("/whoami with one trusted proxy and a forged X-Forwarded-For (review 7, R-328)", () => {
    const GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot";
    let api: http.Server;
    let server: http.Server;
    let port: number;
    const sent: any[] = [];
    beforeAll(async () => {
      // A fake Agent Fingerprints API: GPTBot's claim holds only from GPTBot's address.
      api = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          sent.push(body);
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify({ verdict: body.ip === "74.7.230.29" ? "verified" : "contradicted", explanation: "", checks: [] }));
        });
      });
      await new Promise<void>((r) => api.listen(0, "127.0.0.1", () => r()));
      const apiPort = (api.address() as { port: number }).port;
      ({ server, port } = await startServer({ PLZBOT_TRUST_PROXY: "1", PLZBOT_CHECK_API_URL: `http://127.0.0.1:${apiPort}` }));
    });
    afterAll(async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await new Promise<void>((r) => api.close(() => r()));
    });

    it("checks the address the proxy appended, so a forged GPTBot is not verified", async () => {
      const { body } = await getJson(port, "/whoami?format=json", { "user-agent": GPTBOT, "x-forwarded-for": "74.7.230.29, 203.0.113.50" });
      expect(sent.at(-1).ip).toBe("203.0.113.50");
      expect(body.check.verdict).not.toBe("verified");
    });
  });

  describe("with a platform client-IP header", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({ PLZBOT_CLIENT_IP_HEADER: "fly-client-ip" })));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("prefers the configured header", async () => {
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "fly-client-ip": "2001:db8::7", "x-forwarded-for": "1.2.3.4" });
      expect(obs(fp, "network.client_ip").raw).toBe("2001:db8::7");
      expect(obs(fp, "network.client_ip").collectionMethod).toBe("trusted_proxy_header:fly-client-ip");
    });

    it("uses the last value when the client sent the header too", async () => {
      // Node joins a repeated header with ", "; the proxy's value comes after the client's.
      const { body: fp } = await getJson(port, "/api/v1/fingerprint", { "fly-client-ip": "74.7.230.29, 203.0.113.50" });
      expect(obs(fp, "network.client_ip").raw).toBe("203.0.113.50");
    });
  });
});
