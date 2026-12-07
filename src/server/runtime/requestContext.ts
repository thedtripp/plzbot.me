import type { IncomingMessage } from "node:http";
import type { TLSSocket } from "node:tls";
import type { RuntimeConfig } from "./config.js";
import { getConnectionMeta } from "../tls-capture/frontProxy.js";

/**
 * Per-request facts that depend on *how this server is deployed* rather than on the client:
 * whether we terminated TLS ourselves, what the effective scheme is, and which address we
 * consider the client's. Everything here is explicit about its provenance, because a reverse
 * proxy in front of us changes what "the remote address" even means.
 */
export interface RequestContext {
  /** True when this process terminated TLS for this connection (so raw handshake data is ours). */
  isTls: boolean;
  scheme: "http" | "https";
  /** Where `scheme` came from: `tls_socket`, `x-forwarded-proto` (trusted), or `plain_listener`. */
  schemeSource: string;
  /** The TCP peer we actually accepted (behind a proxy, this is the proxy). */
  tcpPeerIp: string | null;
  tcpPeerPort: number | null;
  tcpPeerFamily: string | null;
  /** Our best-supported notion of the end client's IP. Equals tcpPeerIp unless a trusted proxy is configured. */
  clientIp: string | null;
  /** Provenance of clientIp: `tcp_peer`, `trusted_proxy_header:<name>`, `x_forwarded_for:trusted_hops=<n>`. */
  clientIpSource: string;
  trustedProxyConfigured: boolean;
}

export function isTlsSocket(req: IncomingMessage): boolean {
  const s = req.socket as Partial<TLSSocket> | undefined;
  return Boolean(s && (s as { encrypted?: boolean }).encrypted && typeof s.getProtocol === "function");
}

function firstHeader(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  if (Array.isArray(v)) return v[0];
  return v;
}

function splitList(v: string | undefined): string[] {
  return (v ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function lastEntry(v: string | undefined): string | undefined {
  return splitList(v).at(-1);
}

/**
 * The client address from X-Forwarded-For, given `hops` trusted proxies in front of this server.
 * Each proxy appends the address it received the request from, so the last entry was written by
 * the proxy nearest us, and the `hops`-th entry from the right by the outermost trusted proxy: the
 * address it saw connecting, the client. Anything to the left of it was written by the client and
 * is never used. With fewer than `hops` entries the request did not pass through every trusted
 * proxy (it reached us some other way), so there is no trustworthy entry: returns null and the
 * caller keeps the TCP peer, the one address nobody can forge.
 */
export function clientFromForwardedFor(xff: string | undefined, hops: number): string | null {
  const chain = splitList(xff);
  if (hops < 1 || chain.length < hops) return null;
  return chain[chain.length - hops] ?? null;
}

export function getRequestContext(req: IncomingMessage, config: RuntimeConfig): RequestContext {
  const meta = getConnectionMeta(req.socket);
  const isTls = isTlsSocket(req);
  const tcpPeerIp = meta?.realIp ?? req.socket.remoteAddress ?? null;
  const tcpPeerPort = meta?.realPort ?? req.socket.remotePort ?? null;
  const tcpPeerFamily = meta?.family ?? req.socket.remoteFamily ?? null;
  const trusted = config.trustedProxy;
  const trustedProxyConfigured = trusted.hops > 0 || trusted.clientIpHeader !== null;

  let scheme: "http" | "https" = isTls ? "https" : "http";
  let schemeSource = isTls ? "tls_socket" : "plain_listener";
  if (!isTls && trusted.hops > 0) {
    const xfp = firstHeader(req, "x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (xfp === "https" || xfp === "http") {
      scheme = xfp;
      schemeSource = "x-forwarded-proto";
    }
  }

  let clientIp = tcpPeerIp;
  let clientIpSource = "tcp_peer";
  if (trusted.clientIpHeader) {
    // The proxy sets this header. If the client also sent one, Node joins the two with ", " and
    // the proxy's value is the last one; never take an earlier, client-written value.
    const v = lastEntry(firstHeader(req, trusted.clientIpHeader));
    if (v) {
      clientIp = v;
      clientIpSource = `trusted_proxy_header:${trusted.clientIpHeader}`;
    }
  } else if (trusted.hops > 0) {
    const candidate = clientFromForwardedFor(firstHeader(req, "x-forwarded-for"), trusted.hops);
    if (candidate) {
      clientIp = candidate;
      clientIpSource = `x_forwarded_for:trusted_hops=${trusted.hops}`;
    }
  }

  return {
    isTls,
    scheme,
    schemeSource,
    tcpPeerIp,
    tcpPeerPort,
    tcpPeerFamily,
    clientIp,
    clientIpSource,
    trustedProxyConfigured,
  };
}
