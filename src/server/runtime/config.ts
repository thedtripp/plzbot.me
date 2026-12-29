import path from "node:path";
import { REPO_ROOT } from "./paths.js";
import { redactLogText } from "../privacy/redact.js";

/**
 * Runtime configuration, all from environment variables so the same build runs unchanged in
 * local dev, in a container on a VM (self-terminated TLS, full JA3/JA4), or behind a PaaS
 * reverse proxy (plain HTTP in, TLS fingerprint unavailable). See deploy/README.md.
 */
export type ServerMode = "tls" | "http";

export interface TrustedProxyConfig {
  /** Number of trusted proxies in front of this server (0 = none). Each appends the address it
   * received from to X-Forwarded-For, so the client is the `hops`-th entry from the right. */
  hops: number;
  /** A single header that the trusted proxy guarantees to set to the real client IP
   * (e.g. `cf-connecting-ip`, `fly-client-ip`, `true-client-ip`). Takes precedence over XFF.
   * If it holds a list, the last entry (the one the proxy wrote) is used. */
  clientIpHeader: string | null;
}

export interface RuntimeConfig {
  mode: ServerMode;
  host: string;
  port: number;
  /** In TLS mode: optional plain-HTTP listener for ACME HTTP-01 challenges + https redirect. 0 = disabled. */
  httpPort: number;
  certPath: string;
  keyPath: string;
  /** Directory certbot (or any ACME client) writes HTTP-01 challenge files into. */
  acmeWebroot: string;
  trustedProxy: TrustedProxyConfig;
  /** Public origin used in docs/text output, e.g. https://plzbot.example. Optional. */
  publicOrigin: string | null;
  /** Optional path to an iptoasn.com-style TSV (range_start range_end AS_number country AS_description). */
  ip2asnPath: string | null;
  /** Postgres connection string. Unset = fingerprints are not stored. Treat as a secret. */
  databaseUrl: string | null;
  /** Password for the private analysis page (/admin). Unset = the page and its API do not exist (404). */
  /** Every password the admin page accepts: two while one is being replaced, none when the page is off. */
  adminPasswords: string[];
  /** Max fingerprints SAVED per visitor (IPv4 address / IPv6 /64) per minute, hour and day. 0 disables a tier.
   * Over the limit, the record is counted (see the admin page) instead of stored. */
  storeLimitPerMinute: number;
  storeLimitPerHour: number;
  storeLimitPerDay: number;
  /** Stop saving full records once the fingerprints table passes this many MB (0 = no cap). Protects a small free-tier database. */
  storeMaxTableMb: number;
  /** How long saved visits may wait in memory before they are written together. 0 = write each at once. */
  storeFlushMinutes: number;
  /** Agent Fingerprints API used by the "Who are you?" page (/whoami). Null = the page says the check is unavailable. */
  checkApi: CheckApiConfig | null;
}

export interface CheckApiConfig {
  /** Base URL, e.g. https://api.example (POST {baseUrl}/v1/check). */
  baseUrl: string;
  /** Sent as X-API-Key. Null when the API runs without keys (DEV_OPEN=1, local only). A secret. */
  apiKey: string | null;
  /** Abort the check after this long; the page then says the check is unavailable. */
  timeoutMs: number;
  /** Max checks per visitor (IPv4 address / IPv6 /64) per minute and per hour. 0 disables a tier. */
  limitPerMinute: number;
  limitPerHour: number;
  /** Max API calls from this server, all visitors together, per minute and per day. 0 disables a tier.
   * Over a cap the page still loads and says the check is busy. A retry (see checkVisitor) counts. */
  globalPerMinute: number;
  globalPerDay: number;
  /** "metadata": also send a Google ID token (Authorization: Bearer) from the cloud VM's metadata server, for an API
   * on a private Cloud Run service. "off": send only the API key. */
  idToken: "metadata" | "off";
  /** Metadata server base URLs, tried in order until one answers (the hostname may not resolve inside a container). */
  metadataUrls: string[];
}

/** Google's metadata server, by name and by address. */
export const DEFAULT_METADATA_URLS = ["http://metadata.google.internal", "http://169.254.169.254"];

/** PLZBOT_CHECK_API_ID_TOKEN: metadata, off, or auto (the default: metadata for a Cloud Run URL, *.run.app, else off). */
export function parseIdTokenMode(raw: string | undefined, apiUrl: URL): "metadata" | "off" {
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "metadata" || v === "off") return v;
  if (v === "" || v === "auto") return apiUrl.hostname.endsWith(".run.app") ? "metadata" : "off";
  throw new Error(`PLZBOT_CHECK_API_ID_TOKEN must be "auto", "metadata" or "off", got "${raw}"`);
}

function parseMetadataUrl(raw: string | undefined): string[] {
  const v = raw?.trim();
  if (!v) return DEFAULT_METADATA_URLS;
  let url: URL;
  try {
    url = new URL(v);
  } catch {
    throw new Error(`PLZBOT_CHECK_API_METADATA_URL must be an http URL, got "${raw}"`);
  }
  if (url.protocol !== "http:" || url.username || url.password || url.search || url.hash) {
    throw new Error(`PLZBOT_CHECK_API_METADATA_URL must be a plain http base URL, got "${raw}"`);
  }
  return [url.href.replace(/\/+$/, "")];
}

/** A setting's value as it may appear in an error message: short, credentials redacted. */
function shown(raw: string): string {
  const v = redactLogText(raw);
  return v.length > 40 ? `${v.slice(0, 40)}...` : v;
}

function envInt(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${name} must be a non-negative integer, got "${shown(raw)}"`);
  return n;
}

export function parseTrustedProxy(raw: string | undefined, headerRaw: string | undefined): TrustedProxyConfig {
  const header = headerRaw?.trim().toLowerCase() || null;
  if (raw === undefined || raw === "" || raw === "0" || raw.toLowerCase() === "false") {
    return { hops: 0, clientIpHeader: header };
  }
  if (raw.toLowerCase() === "true") return { hops: 1, clientIpHeader: header };
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) throw new Error(`PLZBOT_TRUST_PROXY must be a hop count or true/false, got "${shown(raw)}"`);
  return { hops: n, clientIpHeader: header };
}

export function parseCheckApi(env: NodeJS.ProcessEnv): CheckApiConfig | null {
  const raw = env.PLZBOT_CHECK_API_URL?.trim();
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    // The value is not repeated: it may hold credentials, and startup errors end up in logs.
    throw new Error("PLZBOT_CHECK_API_URL must be an http or https URL.");
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || url.search || url.hash) {
    throw new Error("PLZBOT_CHECK_API_URL must be an http or https base URL without credentials, query or fragment.");
  }
  return {
    baseUrl: url.href.replace(/\/+$/, ""),
    apiKey: env.PLZBOT_CHECK_API_KEY || null,
    timeoutMs: envInt(env, "PLZBOT_CHECK_API_TIMEOUT_MS", 2500) || 2500,
    limitPerMinute: envInt(env, "PLZBOT_CHECK_LIMIT_PER_MINUTE", 10),
    limitPerHour: envInt(env, "PLZBOT_CHECK_LIMIT_PER_HOUR", 60),
    globalPerMinute: envInt(env, "PLZBOT_CHECK_GLOBAL_PER_MINUTE", 20),
    globalPerDay: envInt(env, "PLZBOT_CHECK_GLOBAL_PER_DAY", 500),
    idToken: parseIdTokenMode(env.PLZBOT_CHECK_API_ID_TOKEN, url),
    metadataUrls: parseMetadataUrl(env.PLZBOT_CHECK_API_METADATA_URL),
  };
}

const MIN_ADMIN_PASSWORD = 12;

/** A typo in one line must not stop the site while the other password works, so a short one is only fatal when it's the only one. */
function parseAdminPasswords(env: NodeJS.ProcessEnv): string[] {
  const set = ["PLZBOT_ADMIN_PASSWORD", "PLZBOT_ADMIN_PASSWORD_2"].filter((name) => env[name]);
  const short = set.filter((name) => env[name]!.length < MIN_ADMIN_PASSWORD);
  const problem = `${short.join(" and ")} must be at least ${MIN_ADMIN_PASSWORD} characters (generate one with: openssl rand -base64 18)`;
  if (short.length > 0 && short.length === set.length) throw new Error(problem);
  if (short.length > 0) console.warn(`[config] ${problem}. Ignored: only the other admin password works.`);
  return set.filter((name) => !short.includes(name)).map((name) => env[name]!);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): RuntimeConfig {
  const modeRaw = (env.PLZBOT_MODE ?? "tls").toLowerCase();
  if (modeRaw !== "tls" && modeRaw !== "http") throw new Error(`PLZBOT_MODE must be "tls" or "http", got "${shown(modeRaw)}"`);
  const mode = modeRaw as ServerMode;

  // PaaS platforms conventionally inject PORT; honor it when PLZBOT_PORT isn't set.
  const port = env.PLZBOT_PORT ? envInt(env, "PLZBOT_PORT", 0) : env.PORT ? envInt(env, "PORT", 0) : mode === "tls" ? 8443 : 8080;

  const adminPasswords = parseAdminPasswords(env);

  return {
    mode,
    host: env.PLZBOT_HOST ?? (mode === "tls" ? "127.0.0.1" : "0.0.0.0"),
    port,
    httpPort: envInt(env, "PLZBOT_HTTP_PORT", 0),
    certPath: env.PLZBOT_TLS_CERT ?? path.join(REPO_ROOT, "certs", "dev-cert.pem"),
    keyPath: env.PLZBOT_TLS_KEY ?? path.join(REPO_ROOT, "certs", "dev-key.pem"),
    acmeWebroot: env.PLZBOT_ACME_WEBROOT ?? path.join(REPO_ROOT, "acme-webroot"),
    trustedProxy: parseTrustedProxy(env.PLZBOT_TRUST_PROXY, env.PLZBOT_CLIENT_IP_HEADER),
    publicOrigin: env.PLZBOT_PUBLIC_ORIGIN?.replace(/\/+$/, "") || null,
    ip2asnPath: env.PLZBOT_IP2ASN_PATH || null,
    databaseUrl: env.PLZBOT_DATABASE_URL || env.DATABASE_URL || null,
    adminPasswords,
    storeLimitPerMinute: envInt(env, "PLZBOT_STORE_LIMIT_PER_MINUTE", 10),
    storeLimitPerHour: envInt(env, "PLZBOT_STORE_LIMIT_PER_HOUR", 30),
    storeLimitPerDay: envInt(env, "PLZBOT_STORE_LIMIT_PER_DAY", 100),
    storeMaxTableMb: envInt(env, "PLZBOT_STORE_MAX_TABLE_MB", 800),
    storeFlushMinutes: envInt(env, "PLZBOT_STORE_FLUSH_MINUTES", 30),
    checkApi: parseCheckApi(env),
  };
}
