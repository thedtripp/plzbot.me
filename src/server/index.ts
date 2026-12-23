import http from "node:http";
import http2 from "node:http2";
import fs from "node:fs";
import { createApp } from "./app.js";
import { FrontProxy } from "./tls-capture/frontProxy.js";
import { loadConfig, type RuntimeConfig } from "./runtime/config.js";
import { startAcmeHttpServer, watchCertificates } from "./runtime/acmeHttp.js";
import { createStore, type FingerprintStore } from "./storage/postgres.js";
import { describeErrorForLog, redactLogText } from "./privacy/redact.js";

const log = (msg: string) => console.log(msg);

function requireCerts(config: RuntimeConfig): { cert: Buffer; key: Buffer } {
  if (!fs.existsSync(config.certPath) || !fs.existsSync(config.keyPath)) {
    console.error(
      `TLS certificate not found at ${config.certPath} / ${config.keyPath}.\n` +
        `Run 'npm run certs' to generate a local development certificate, set\n` +
        `PLZBOT_TLS_CERT / PLZBOT_TLS_KEY to point at your own, or run with PLZBOT_MODE=http\n` +
        `behind a TLS-terminating proxy (see deploy/README.md).`,
    );
    process.exit(1);
  }
  return { cert: fs.readFileSync(config.certPath), key: fs.readFileSync(config.keyPath) };
}

/** Writes the visits still in memory, then exits. Gives up before Docker's 10-second limit. */
async function saveAndExit(store: FingerprintStore | null): Promise<void> {
  setTimeout(() => process.exit(0), 8000).unref();
  await store?.close();
  process.exit(0);
}

/**
 * PLZBOT_MODE=http — plain HTTP/1.1 listener for PaaS-style deployments where the platform
 * terminates TLS and proxies to us. The TLS/JA3/JA4 half of the fingerprint is reported as
 * unavailable in this mode; everything else (headers, Client Hints, browser signals) works.
 */
async function startHttpMode(config: RuntimeConfig, store: FingerprintStore | null): Promise<void> {
  const app = createApp(config, store);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(config.port, config.host, resolve));
  log(`plzbot.me listening in HTTP mode on http://${config.host}:${config.port}`);
  log(
    config.trustedProxy.hops > 0 || config.trustedProxy.clientIpHeader
      ? `Trusting proxy: hops=${config.trustedProxy.hops} clientIpHeader=${config.trustedProxy.clientIpHeader ?? "(none)"}`
      : `No trusted proxy configured — X-Forwarded-* will be shown but not trusted (set PLZBOT_TRUST_PROXY).`,
  );
  log(`TLS handshake signals (JA3/JA4) are unavailable in this mode; run PLZBOT_MODE=tls to self-terminate TLS.`);

  const shutdown = () => {
    log("\nShutting down...");
    server.close();
    void saveAndExit(store);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

/**
 * PLZBOT_MODE=tls (default) — we terminate TLS ourselves behind the raw-socket front proxy so
 * the ClientHello is observable (docs/TLS_CAPTURE.md). Optionally also runs a plain-HTTP
 * helper (PLZBOT_HTTP_PORT) for ACME challenges + redirects, and hot-reloads renewed certs.
 */
async function startTlsMode(config: RuntimeConfig, store: FingerprintStore | null): Promise<void> {
  const { cert, key } = requireCerts(config);
  const app = createApp(config, store);

  const internalServer = http2.createSecureServer({
    cert,
    key,
    allowHTTP1: true,
    ALPNProtocols: ["h2", "http/1.1"],
  });
  internalServer.on("request", app);

  await new Promise<void>((resolve) => internalServer.listen(0, "127.0.0.1", resolve));
  const internalAddress = internalServer.address();
  if (!internalAddress || typeof internalAddress === "string") {
    throw new Error("internal server did not bind to a TCP address");
  }

  const frontProxy = new FrontProxy({
    publicPort: config.port,
    publicHost: config.host,
    internalHost: "127.0.0.1",
    internalPort: internalAddress.port,
    internalTlsServer: internalServer,
    logger: (event, detail) => console.error(`[front-proxy] ${event}`, detail ?? ""),
  });

  await frontProxy.listen();
  log(`plzbot.me fingerprinting engine listening on https://${config.host}:${config.port}`);
  log(`(internal TLS-terminating server on loopback port ${internalAddress.port}, not directly reachable)`);
  if (config.certPath.includes("dev-cert")) {
    log(`Self-signed dev certificate — browsers will show a warning; curl needs -k / --insecure.`);
  }

  let acmeServer: http.Server | null = null;
  if (config.httpPort > 0) acmeServer = startAcmeHttpServer(config, log);
  const stopWatching = watchCertificates(config, (opts) => internalServer.setSecureContext(opts), log);

  const shutdown = () => {
    log("\nShutting down...");
    stopWatching();
    acmeServer?.close();
    // Not awaited: closing waits for every open connection, and the waiting visits must be saved first.
    void frontProxy.close();
    internalServer.close();
    void saveAndExit(store);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function main(): Promise<void> {
  const config = loadConfig();
  const store = createStore(config, (m) => console.error(redactLogText(m)));
  if (!store) log("No PLZBOT_DATABASE_URL set: fingerprints are NOT being saved.");
  if (config.mode === "http") await startHttpMode(config, store);
  else await startTlsMode(config, store);
}

main().catch((err) => {
  // Only the stack, credentials redacted: an error's other fields (a bad URL's `input`) can hold a setting.
  console.error(`Fatal startup error: ${describeErrorForLog(err)}`);
  process.exit(1);
});
