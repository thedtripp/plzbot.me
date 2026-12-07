/**
 * Google ID tokens for calling a private Cloud Run service (the Agent Fingerprints API). Google
 * refuses a request to a private service with 403, before it reaches the app, unless it carries
 * `Authorization: Bearer <ID token>` from an account allowed to invoke it.
 *
 * On a Google Compute Engine VM the metadata server mints a token for the VM's service account:
 *   GET {metadata}/computeMetadata/v1/instance/service-accounts/default/identity?audience=...&format=full
 *   Metadata-Flavor: Google
 * A token lasts one hour. It is cached and fetched again shortly before it expires.
 *
 * The fetch has its own short timeout per metadata address, apart from the API call's budget. After
 * a failed fetch, get() fails at once for a while (FAILURE_BACKOFF_MS) instead of asking again, so a
 * host without a reachable metadata server does not make every /whoami visit or harvest claim wait.
 *
 * The token is a credential: it is never logged, never shown on a page, and errors never include it
 * or the metadata server's answer.
 */

/** Fetch a new token this long before the cached one expires. */
const REFRESH_BEFORE_MS = 5 * 60_000;
const MAX_TOKEN_BYTES = 8 * 1024;
/** Give up on one metadata request after this long. The metadata server answers in milliseconds. */
export const TOKEN_FETCH_TIMEOUT_MS = 1000;
/** After a failed fetch, fail at once for this long before asking the metadata server again. */
export const FAILURE_BACKOFF_MS = 60_000;
/** A JWT: three base64url parts. Also keeps anything that could break an HTTP header out. */
const JWT_RE = /^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+$/;

/** Thrown when no token could be had. The message is safe to show: it never holds the token or the server's answer. */
export class IdTokenError extends Error {}

/** The `exp` claim of a JWT, in ms since the epoch, or null if the token is not a JWT with one. Does not verify the signature. */
export function jwtExpiryMs(token: string): number | null {
  const m = JWT_RE.exec(token);
  if (!m) return null;
  try {
    const payload = JSON.parse(Buffer.from(m[1]!, "base64url").toString("utf8")) as { exp?: unknown };
    return typeof payload.exp === "number" && Number.isFinite(payload.exp) ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

export interface IdTokenSourceOptions {
  /** The audience the token is for: the API's origin, e.g. https://service-xyz-uc.a.run.app. */
  audience: string;
  /** Metadata server base URLs, tried in order until one answers. */
  metadataUrls: string[];
  /** Give up on one metadata request after this long. Default TOKEN_FETCH_TIMEOUT_MS. */
  timeoutMs?: number;
  /** After a failure, fail at once for this long. Default FAILURE_BACKOFF_MS. */
  failureBackoffMs?: number;
  now?: () => number;
}

export class MetadataIdTokenSource {
  private token: string | null = null;
  private expiresAt = 0;
  private inflight: Promise<string> | null = null;
  /** The last failure, and until when get() repeats it without asking again. */
  private failure: IdTokenError | null = null;
  private failedUntil = 0;
  private readonly now: () => number;
  private readonly timeoutMs: number;
  private readonly failureBackoffMs: number;

  constructor(private readonly opts: IdTokenSourceOptions) {
    this.now = opts.now ?? Date.now;
    this.timeoutMs = opts.timeoutMs ?? TOKEN_FETCH_TIMEOUT_MS;
    this.failureBackoffMs = opts.failureBackoffMs ?? FAILURE_BACKOFF_MS;
  }

  /**
   * A token valid for at least a few more minutes. Throws IdTokenError on any failure; no token is
   * cached then, but the failure is, for failureBackoffMs.
   */
  async get(): Promise<string> {
    if (this.token && this.now() < this.expiresAt - REFRESH_BEFORE_MS) return this.token;
    if (this.failure && this.now() < this.failedUntil) throw this.failure;
    // Concurrent page loads share one fetch.
    if (!this.inflight) {
      this.inflight = this.fetchToken()
        .then(
          (token) => {
            this.failure = null;
            return token;
          },
          (err: unknown) => {
            this.failure = err instanceof IdTokenError ? err : new IdTokenError("Could not get an ID token.");
            this.failedUntil = this.now() + this.failureBackoffMs;
            throw this.failure;
          },
        )
        .finally(() => {
          this.inflight = null;
        });
    }
    return this.inflight;
  }

  private async fetchToken(): Promise<string> {
    const query = new URLSearchParams({ audience: this.opts.audience, format: "full" });
    for (const base of this.opts.metadataUrls) {
      let res: Response;
      try {
        res = await fetch(`${base}/computeMetadata/v1/instance/service-accounts/default/identity?${query}`, {
          headers: { "metadata-flavor": "Google" },
          redirect: "error",
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch {
        continue; // Not reachable by this name or address: try the next one.
      }
      const text = (await res.text().catch(() => "")).trim();
      // The metadata server answered, so another address would not do better.
      if (res.status !== 200) throw new IdTokenError(`The metadata server refused an ID token (HTTP ${res.status}).`);
      const exp = text.length <= MAX_TOKEN_BYTES ? jwtExpiryMs(text) : null;
      if (exp === null) throw new IdTokenError("The metadata server's ID token was not in the expected format.");
      if (exp <= this.now()) throw new IdTokenError("The metadata server's ID token had already expired.");
      this.token = text;
      this.expiresAt = exp;
      return text;
    }
    throw new IdTokenError("The metadata server could not be reached.");
  }
}
