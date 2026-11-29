import { describe, it, expect } from "vitest";
import { collectMcpHandshake, summarizeMcpHandshake } from "../../src/server/collectors/mcp.js";

const PARAMS = {
  protocolVersion: "2025-06-18",
  capabilities: { roots: { listChanged: true }, sampling: {}, experimental: { foo: {} } },
  clientInfo: { name: "fixture-client", version: "2.3.4", title: "Fixture Client" },
};

const byId = (params: unknown, id: string) => collectMcpHandshake(params).find((o) => o.id === id);

describe("collectMcpHandshake", () => {
  it("records the declared identity from a well-formed initialize", () => {
    const obs = collectMcpHandshake(PARAMS);
    expect(byId(PARAMS, "mcp.client_info.name")?.normalized).toBe("fixture-client");
    expect(byId(PARAMS, "mcp.client_info.version")?.normalized).toBe("2.3.4");
    expect(byId(PARAMS, "mcp.client_info.title")?.normalized).toBe("Fixture Client");
    expect(byId(PARAMS, "mcp.protocol_version")?.normalized).toBe("2025-06-18");
    expect(obs.every((o) => o.category === "mcp" && o.source === "server")).toBe(true);
  });

  it("normalizes capabilities to a sorted key list, experimental keys included", () => {
    const caps = byId(PARAMS, "mcp.capabilities");
    expect(caps?.normalized).toEqual(["experimental.foo", "roots", "sampling"]);
    expect(caps?.raw).toEqual(PARAMS); // raw keeps the handshake verbatim
  });

  it("always records the transport, and the bridge only when one is declared", () => {
    expect(byId(PARAMS, "mcp.transport")?.normalized).toBe("streamable-http");
    expect(byId(PARAMS, "mcp.bridge")).toBeUndefined();
    expect(collectMcpHandshake(PARAMS, "mcp-remote").find((o) => o.id === "mcp.bridge")?.normalized).toBe("mcp-remote");
  });

  it("omits the title when the client sends none", () => {
    const noTitle = { ...PARAMS, clientInfo: { name: "x", version: "1" } };
    expect(byId(noTitle, "mcp.client_info.title")).toBeUndefined();
  });

  it("marks missing claims unavailable instead of inventing them", () => {
    const obs = collectMcpHandshake({ protocolVersion: "2025-06-18" });
    expect(byId({ protocolVersion: "2025-06-18" }, "mcp.client_info.name")?.status).toBe("unavailable");
    expect(obs.find((o) => o.id === "mcp.capabilities")?.normalized).toEqual([]);
    expect(collectMcpHandshake(undefined).find((o) => o.id === "mcp.protocol_version")?.status).toBe("unavailable");
    expect(collectMcpHandshake("junk").find((o) => o.id === "mcp.client_info.name")?.status).toBe("unavailable");
  });
});

describe("summarizeMcpHandshake", () => {
  it("extracts the plain declared identity", () => {
    expect(summarizeMcpHandshake(PARAMS)).toEqual({
      name: "fixture-client",
      version: "2.3.4",
      protocolVersion: "2025-06-18",
      capabilities: ["experimental.foo", "roots", "sampling"],
    });
  });

  it("returns null for non-object params and tolerates a missing clientInfo", () => {
    expect(summarizeMcpHandshake(undefined)).toBeNull();
    expect(summarizeMcpHandshake([1, 2])).toBeNull();
    expect(summarizeMcpHandshake({ protocolVersion: "2025-06-18" })).toMatchObject({ name: null, version: null, capabilities: [] });
  });
});
