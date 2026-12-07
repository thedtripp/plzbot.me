import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";
import { FrontProxy } from "../../src/server/tls-capture/frontProxy.js";
import type { FingerprintStore, FingerprintKind } from "../../src/server/storage/postgres.js";
import type { Fingerprint } from "../../src/shared/schema/types.js";

/**
 * MCP collection: an initialize handshake is a specimen. The route must store it (kind
 * "mcp_initialize") as the client's declared identity joined with the fingerprint of the very
 * connection that carried it, and fingerprint_me must then be able to show both halves.
 * Driven against an in-memory store so the stored documents can be asserted directly.
 */

class FakeStore implements FingerprintStore {
  saves: { fp: Fingerprint; kind: FingerprintKind }[] = [];
  save(fp: Fingerprint, kind: FingerprintKind): void {
    this.saves.push({ fp, kind });
  }
  async query<T = Record<string, unknown>>(): Promise<T[]> {
    return [];
  }
  async flushSuppressed(): Promise<void> {}
  async close(): Promise<void> {}
  byKind(kind: FingerprintKind): Fingerprint[] {
    return this.saves.filter((s) => s.kind === kind).map((s) => s.fp);
  }
}

const initializeBody = (name: string, version: string) => ({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-03-26",
    capabilities: { roots: { listChanged: true }, sampling: {}, experimental: { foo: {} } },
    clientInfo: { name, version, title: "Fixture Client" },
  },
});

const mcpObs = (fp: Fingerprint, id: string) => fp.server.mcp.find((o) => o.id === id);

describe("MCP collection over plain HTTP", () => {
  let server: http.Server;
  let base: string;
  const store = new FakeStore();

  beforeAll(async () => {
    server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http" }), store));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  const rpc = (body: unknown) =>
    fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify(body),
    });

  it("stores an initialize handshake joined with its own connection's fingerprint", async () => {
    const res = await rpc(initializeBody("collection-fixture", "2.3.4"));
    expect(res.status).toBe(200);
    const text = await res.text();
    // The answer may be plain JSON or one SSE `data:` frame, depending on the protocol era.
    const payload = JSON.parse(text.startsWith("{") ? text : text.split("\n").find((l) => l.startsWith("data: "))!.slice(6)) as { result?: { serverInfo?: { name?: string } } };
    expect(payload.result?.serverInfo?.name).toBe("plzbot"); // the SDK still answers normally

    const captures = store.byKind("mcp_initialize");
    expect(captures).toHaveLength(1);
    const fp = captures[0]!;
    expect(mcpObs(fp, "mcp.client_info.name")?.normalized).toBe("collection-fixture");
    expect(mcpObs(fp, "mcp.client_info.version")?.normalized).toBe("2.3.4");
    expect(mcpObs(fp, "mcp.client_info.title")?.normalized).toBe("Fixture Client");
    expect(mcpObs(fp, "mcp.protocol_version")?.normalized).toBe("2025-03-26");
    expect(mcpObs(fp, "mcp.capabilities")?.normalized).toEqual(["experimental.foo", "roots", "sampling"]);
    expect(mcpObs(fp, "mcp.transport")?.normalized).toBe("streamable-http");
    // The observed half of the same document is the initialize request's own connection.
    expect(fp.server.http.find((o) => o.id === "http.headers.user_agent")?.status).toBe("observed");
    expect(fp.request.target).toBe("/mcp");
  });

  it("stores nothing new for non-initialize requests", async () => {
    const before = store.byKind("mcp_initialize").length;
    expect((await rpc({ jsonrpc: "2.0", id: 2, method: "ping" })).status).toBe(200);
    expect((await rpc({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} })).status).toBe(200);
    expect((await rpc({ jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202); // notifications are accepted, not answered
    expect(store.byKind("mcp_initialize")).toHaveLength(before);
  });

  it("fingerprint_me shows the declared half next to the observed half, joined by session id", async () => {
    const client = new Client({ name: "declared-client", version: "9.9.9" });
    const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`));
    await client.connect(transport);
    try {
      // The connect itself was a collection event.
      const own = store.byKind("mcp_initialize").find((fp) => mcpObs(fp, "mcp.client_info.name")?.normalized === "declared-client");
      expect(own).toBeDefined();

      const r = await client.callTool({ name: "fingerprint_me", arguments: {} });
      const s = r.structuredContent as { declared?: { name: string; version: string }; match?: string; join?: { method: string; confidence: string }; observations: { id: string }[] };
      expect(s.declared).toMatchObject({ name: "declared-client", version: "9.9.9" });
      // The SDK client echoes the Mcp-Session-Id issued at initialize, so the join is certain.
      expect(s.match).toBe("session");
      expect(s.join).toMatchObject({ method: "mcp_session_id", confidence: "verified" });
      expect(s.observations.length).toBeGreaterThan(0);
      expect((r.content as { type: string; text: string }[])[0]!.text).toContain("Declared at initialize");

      // The session id is a bearer value: redacted in the stored call and absent from the result.
      const sessionId = transport.sessionId;
      expect(sessionId).toBeTruthy();
      const call = store.byKind("mcp").at(-1)!;
      const raw = call.server.http.find((o) => o.id === "http.headers_raw")!.raw as string[];
      expect(raw[raw.findIndex((h) => h.toLowerCase() === "mcp-session-id") + 1]).toBe("[redacted]");
      expect(JSON.stringify(call)).not.toContain(sessionId!);
      expect(JSON.stringify(r)).not.toContain(sessionId!);
    } finally {
      await client.close();
    }
  });
});

describe("MCP collection over TLS + HTTP/2 (production path)", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  let internal: http2.Http2SecureServer;
  let proxy: FrontProxy;
  let port: number;
  const store = new FakeStore();

  beforeAll(async () => {
    const cert = fs.readFileSync(path.join(repoRoot, "certs", "dev-cert.pem"));
    const key = fs.readFileSync(path.join(repoRoot, "certs", "dev-key.pem"));
    internal = http2.createSecureServer({ cert, key, allowHTTP1: true, ALPNProtocols: ["h2", "http/1.1"] });
    internal.on("request", createApp(undefined, store));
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

  function rpc(body: unknown): Promise<{ status: number; text: string }> {
    return new Promise((resolve, reject) => {
      const session = http2.connect(`https://127.0.0.1:${port}`, { rejectUnauthorized: false });
      session.on("error", reject);
      const req = session.request({ ":method": "POST", ":path": "/mcp", "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-06-18" });
      let status = 0;
      let text = "";
      req.on("response", (h) => (status = Number(h[":status"])));
      req.setEncoding("utf8");
      req.on("data", (c: string) => (text += c));
      req.on("end", () => {
        session.close();
        resolve({ status, text });
      });
      req.on("error", reject);
      req.end(JSON.stringify(body));
    });
  }

  it("captures the handshake with the JA4 of the connection that carried it", async () => {
    const { status } = await rpc(initializeBody("h2-fixture", "0.1.0"));
    expect(status).toBe(200);
    const captures = store.byKind("mcp_initialize");
    expect(captures).toHaveLength(1);
    const fp = captures[0]!;
    expect(mcpObs(fp, "mcp.client_info.name")?.normalized).toBe("h2-fixture");
    // "t13i...h2": TLS 1.3, no SNI (we connect to an IP), HTTP/2 negotiated — from THIS connection.
    expect(fp.derived.find((d) => d.id === "derived.ja4")?.value).toMatch(/^t13[di]\d{4}h2_/);
  });
});
