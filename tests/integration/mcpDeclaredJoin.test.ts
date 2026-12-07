import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";
import { FrontProxy } from "../../src/server/tls-capture/frontProxy.js";

/**
 * fingerprint_me's declared block: joining a tool call to the initialize handshake that declared
 * the caller. Reproduces the miss found live on Nov 28, 2026 (agent-fingerprints-api
 * docs/mcp-declared-join-fix-2026-11-28.md): a non-SDK client, a new connection per request, the
 * egress IP rotating inside a pool, and TLS session resumption changing the JA4 extension hash.
 *
 * The client IP comes from a trusted header (as behind a real proxy) so a test can rotate it, and a
 * small offline ip2asn table puts the pool's addresses in one AS.
 */

const POOL_A = "87.81.243.124"; // the two addresses from the live miss: same AS, different /24s
const POOL_B = "87.81.235.7";
const OTHER_NET = "203.0.113.9";
const UA = "agent-backend/1.0";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const asnFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "plzbot-asn-")), "ip2asn.tsv");
fs.writeFileSync(asnFile, ["87.81.0.0\t87.81.255.255\t64500\tGB\tEXAMPLE-POOL", "203.0.113.0\t203.0.113.255\t64501\tUS\tEXAMPLE-OTHER", ""].join("\n"));
const env = { PLZBOT_CLIENT_IP_HEADER: "x-test-client-ip", PLZBOT_IP2ASN_PATH: asnFile };

interface Declared {
  name: string | null;
  version: string | null;
}
interface Join {
  method: string;
  confidence: string;
  evidence: string[];
  note: string;
}
interface FingerprintResult {
  derived: { id: string; value: string }[];
  observations: { id: string; value: string }[];
  declared?: Declared;
  match?: string;
  join?: Join;
}

const initialize = (name: string, id = 1) => ({
  jsonrpc: "2.0",
  id,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name, version: "1.2.3" } },
});
const fingerprintMe = { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "fingerprint_me", arguments: {} } };

const parse = (text: string) => JSON.parse(text.startsWith("{") ? text : text.split("\n").find((l) => l.startsWith("data: "))!.slice(6));

describe("MCP declared join over TLS + HTTP/2, a new connection per request", () => {
  let internal: http2.Http2SecureServer;
  let proxy: FrontProxy;
  let port: number;

  beforeAll(async () => {
    const cert = fs.readFileSync(path.join(repoRoot, "certs", "dev-cert.pem"));
    const key = fs.readFileSync(path.join(repoRoot, "certs", "dev-key.pem"));
    internal = http2.createSecureServer({ cert, key, allowHTTP1: true, ALPNProtocols: ["h2", "http/1.1"] });
    internal.on("request", createApp(loadConfig(env)));
    await new Promise<void>((r) => internal.listen(0, "127.0.0.1", r));
    const addr = internal.address();
    if (!addr || typeof addr === "string") throw new Error("bad address");
    port = await new Promise<number>((resolve) => {
      const s = net.createServer().listen(0, "127.0.0.1", () => {
        const a = s.address();
        s.close(() => resolve(typeof a === "object" && a ? a.port : 0));
      });
    });
    proxy = new FrontProxy({ publicPort: port, publicHost: "127.0.0.1", internalHost: "127.0.0.1", internalPort: addr.port, internalTlsServer: internal });
    await proxy.listen();
  });
  afterAll(async () => {
    await proxy.close();
    await new Promise<void>((r) => internal.close(() => r()));
  });

  /**
   * One JSON-RPC request on its own new TLS connection, like curl. `resume` offers a saved TLS
   * session (resumption), which adds pre_shared_key to the ClientHello and so changes the JA4.
   * `ocsp` adds status_request. The live miss kept the extension count (JA4 section a) and changed
   * only the extension hash (section c); offering OCSP on the first connection and resuming
   * without it on the second does the same here.
   */
  function rpc(
    body: unknown,
    opts: { ip: string; ua?: string; sessionId?: string; resume?: Buffer; ocsp?: boolean; ciphers?: string },
  ): Promise<{ status: number; text: string; sessionId: string | undefined; tlsSession: Buffer | undefined }> {
    return new Promise((resolve, reject) => {
      let tlsSession: Buffer | undefined;
      // requestOCSP is a real tls.connect option that @types/node does not list.
      const tlsOpts = { host: "127.0.0.1", port, rejectUnauthorized: false, ALPNProtocols: ["h2"], session: opts.resume, requestOCSP: opts.ocsp, ciphers: opts.ciphers, maxVersion: opts.ciphers ? "TLSv1.2" : undefined };
      const socket = tls.connect(tlsOpts as tls.ConnectionOptions);
      socket.on("session", (s: Buffer) => (tlsSession = s));
      const session = http2.connect(`https://127.0.0.1:${port}`, { createConnection: () => socket });
      session.on("error", reject);
      const headers: http2.OutgoingHttpHeaders = {
        ":method": "POST",
        ":path": "/mcp",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
        "x-test-client-ip": opts.ip,
        "user-agent": opts.ua ?? UA,
      };
      if (opts.sessionId) headers["mcp-session-id"] = opts.sessionId;
      const req = session.request(headers);
      let status = 0;
      let sessionId: string | undefined;
      let text = "";
      req.on("response", (h) => {
        status = Number(h[":status"]);
        sessionId = h["mcp-session-id"] as string | undefined;
      });
      req.setEncoding("utf8");
      req.on("data", (c: string) => (text += c));
      req.on("end", () => {
        // Give the TLS 1.3 session ticket a moment to arrive before closing.
        setTimeout(() => {
          session.close();
          resolve({ status, text, sessionId, tlsSession });
        }, 20);
      });
      req.on("error", reject);
      req.end(JSON.stringify(body));
    });
  }

  const call = async (opts: Parameters<typeof rpc>[1]): Promise<FingerprintResult> => {
    const r = await rpc(fingerprintMe, opts);
    expect(r.status).toBe(200);
    return parse(r.text).result.structuredContent as FingerprintResult;
  };
  const ja4 = (s: FingerprintResult) => s.derived.find((d) => d.id === "derived.ja4")!.value;

  it("joins the live miss: new connection, rotated egress IP, changed JA4 extension hash", async () => {
    const init = await rpc(initialize("pool-agent"), { ip: POOL_A, ocsp: true });
    expect(init.status).toBe(200);
    expect(init.tlsSession).toBeDefined();
    // The client ignores Mcp-Session-Id, like the curl run: only the scored join can work.
    const before = await call({ ip: OTHER_NET, ua: "probe/0", ocsp: true }); // the same full handshake, to read the initialize connection's JA4
    const s = await call({ ip: POOL_B, resume: init.tlsSession });

    // The reproduction holds: JA4 sections a+b match, the extension hash does not, and the IPs share no /24.
    const [a1, b1, c1] = ja4(before).split("_");
    const [a2, b2, c2] = ja4(s).split("_");
    expect(`${a2}_${b2}`).toBe(`${a1}_${b1}`);
    expect(c2).not.toBe(c1);

    expect(s.declared).toMatchObject({ name: "pool-agent", version: "1.2.3" });
    expect(s.match).toBe("inferred");
    expect(s.join?.method).toBe("fingerprint_score");
    expect(s.join?.confidence).toBe("consistent"); // never "verified" for a scored join
    expect(s.join?.evidence).toEqual(expect.arrayContaining(["ja4_ab", "same_asn", "same_user_agent"]));
    expect(s.join?.evidence).not.toContain("ja4_full");
    expect(s.join?.evidence).not.toContain("same_ip");
  });

  it("joins by Mcp-Session-Id when the client echoes it, whatever the network did", async () => {
    const init = await rpc(initialize("session-agent"), { ip: POOL_A });
    expect(init.sessionId).toMatch(/^[A-Za-z0-9_-]{32}$/);
    const s = await call({ ip: OTHER_NET, ua: "something-else/2", sessionId: init.sessionId });
    expect(s.declared).toMatchObject({ name: "session-agent" });
    expect(s.match).toBe("session");
    expect(s.join).toMatchObject({ method: "mcp_session_id", confidence: "verified", evidence: ["mcp_session_id"] });
    // The session id is a bearer value: it is never echoed back in the observations.
    expect(JSON.stringify(s)).not.toContain(init.sessionId!);
  });

  it("does not join a different client behind the same NAT (different User-Agent)", async () => {
    await rpc(initialize("nat-client-one"), { ip: POOL_A, ua: "client-one/1" });
    const s = await call({ ip: POOL_A, ua: "client-two/1" });
    expect(s.declared).toBeUndefined();
    expect(s.match).toBeUndefined();
    expect(s.join?.method).toBe("none");
  });

  it("does not join a client whose JA4 a/b sections differ", async () => {
    await rpc(initialize("tls13-client"), { ip: OTHER_NET, ua: "same-ua/1" });
    // TLS 1.2 with a narrow cipher list: different JA4 sections a and b, same IP and User-Agent.
    const s = await call({ ip: OTHER_NET, ua: "same-ua/1", ciphers: "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256" });
    expect(ja4(s).startsWith("t12")).toBe(true);
    expect(s.declared).toBeUndefined();
    expect(s.join?.method).toBe("none");
  });

  it("refuses to guess between concurrent sessions that look the same", async () => {
    const ua = "twin-stack/1";
    const one = await rpc(initialize("twin-one"), { ip: POOL_A, ua });
    const two = await rpc(initialize("twin-two"), { ip: POOL_B, ua });
    const guess = await call({ ip: POOL_A, ua });
    expect(guess.declared).toBeUndefined();
    expect(guess.join?.method).toBe("none");
    expect(guess.join?.note).toMatch(/2 recent handshakes/);
    // With their session ids, each gets its own.
    expect((await call({ ip: POOL_A, ua, sessionId: one.sessionId })).declared?.name).toBe("twin-one");
    expect((await call({ ip: POOL_A, ua, sessionId: two.sessionId })).declared?.name).toBe("twin-two");
  });
});

describe("MCP declared join with the official client (plain HTTP)", () => {
  let server: http.Server;
  let base: string;

  beforeAll(async () => {
    server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http" })));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("joins two concurrent SDK sessions from one address each to its own handshake", async () => {
    const clients = [new Client({ name: "concurrent-a", version: "1.0.0" }), new Client({ name: "concurrent-b", version: "2.0.0" })];
    await Promise.all(clients.map((c) => c.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)))));
    try {
      const results = await Promise.all(clients.map((c) => c.callTool({ name: "fingerprint_me", arguments: {} })));
      const [a, b] = results.map((r) => r.structuredContent as FingerprintResult);
      expect(a!.declared).toMatchObject({ name: "concurrent-a", version: "1.0.0" });
      expect(b!.declared).toMatchObject({ name: "concurrent-b", version: "2.0.0" });
      for (const s of [a!, b!]) expect(s.join).toMatchObject({ method: "mcp_session_id", confidence: "verified" });
    } finally {
      await Promise.all(clients.map((c) => c.close()));
    }
  });
});
