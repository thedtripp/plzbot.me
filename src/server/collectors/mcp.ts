import type { Observation } from "../../shared/schema/types.js";
import { observed, unavailable } from "../../shared/schema/types.js";

/**
 * The declared half of an MCP connection: what the client claims in its `initialize` handshake.
 * Unlike every other collector these values are not measured on the wire — the client states them,
 * and they can be lied about. They are kept in their own `server.mcp` group so declared identity is
 * never confused with observed identity.
 */

const METHOD = "mcp_initialize_handshake";

/** The handshake claims, in the plain shape the join map and `fingerprint_me`'s declared block use. */
export interface McpDeclaredIdentity {
  name: string | null;
  version: string | null;
  protocolVersion: string | null;
  /** Sorted capability keys the client advertised; experimental keys appear as `experimental.<key>`. */
  capabilities: string[];
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function asString(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 ? v : null;
}

function capabilityKeys(capabilities: unknown): string[] {
  const caps = asRecord(capabilities);
  if (!caps) return [];
  const keys = Object.keys(caps).filter((k) => k !== "experimental");
  const experimental = asRecord(caps.experimental);
  if (experimental) keys.push(...Object.keys(experimental).map((k) => `experimental.${k}`));
  return keys.sort();
}

/** Summarize an `initialize` request's params. Returns null when params is not an object at all. */
export function summarizeMcpHandshake(params: unknown): McpDeclaredIdentity | null {
  const p = asRecord(params);
  if (!p) return null;
  const clientInfo = asRecord(p.clientInfo);
  return {
    name: asString(clientInfo?.name),
    version: asString(clientInfo?.version),
    protocolVersion: asString(p.protocolVersion),
    capabilities: capabilityKeys(p.capabilities),
  };
}

/**
 * Turn an `initialize` request's params into observations for the `server.mcp` group.
 * `bridge` is set when the run is known to arrive through a bridge (e.g. "mcp-remote"): the
 * observed network stack is then the bridge's, not the client's, and the capture must say so.
 * There is currently no channel that declares a bridge to the route, so it passes none.
 */
export function collectMcpHandshake(params: unknown, bridge?: string): Observation[] {
  const out: Observation[] = [];
  const p = asRecord(params);
  const clientInfo = asRecord(p?.clientInfo);
  const summary = summarizeMcpHandshake(params);

  const stringObs = (id: string, value: string | null): Observation =>
    value !== null ? observed(id, "mcp", "server", METHOD, value) : unavailable(id, "mcp", "server", METHOD);

  out.push(stringObs("mcp.client_info.name", summary?.name ?? null));
  out.push(stringObs("mcp.client_info.version", summary?.version ?? null));
  const title = asString(clientInfo?.title);
  if (title !== null) out.push(observed("mcp.client_info.title", "mcp", "server", METHOD, title));
  out.push(stringObs("mcp.protocol_version", summary?.protocolVersion ?? null));
  // Raw keeps the full handshake params verbatim; normalized is the comparable form (sorted keys).
  out.push(observed("mcp.capabilities", "mcp", "server", METHOD, params ?? null, summary?.capabilities ?? []));
  out.push(observed("mcp.transport", "mcp", "server", METHOD, "streamable-http"));
  if (bridge) out.push(observed("mcp.bridge", "mcp", "server", METHOD, bridge));
  return out;
}
