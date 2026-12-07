import { describe, it, expect } from "vitest";
import type { IncomingMessage } from "node:http";
import { buildSignedRequest, coveredHeaders, parseApiResult, VERDICTS } from "../../src/server/whoami/check.js";
import { VERDICT_TEXT } from "../../src/server/whoami/page.js";
import { parseCheckApi } from "../../src/server/runtime/config.js";

describe("whoami: Agent Fingerprints API config", () => {
  it("is off without a URL", () => {
    expect(parseCheckApi({})).toBeNull();
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: " " })).toBeNull();
  });

  it("reads the URL, key, timeout and limits", () => {
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example/", PLZBOT_CHECK_API_KEY: "k", PLZBOT_CHECK_API_TIMEOUT_MS: "900" })).toEqual({
      baseUrl: "https://api.example",
      apiKey: "k",
      timeoutMs: 900,
      limitPerMinute: 10,
      limitPerHour: 60,
      globalPerMinute: 20,
      globalPerDay: 500,
      idToken: "off",
      metadataUrls: ["http://metadata.google.internal", "http://169.254.169.254"],
    });
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "https://api.example", PLZBOT_CHECK_GLOBAL_PER_MINUTE: "0", PLZBOT_CHECK_GLOBAL_PER_DAY: "7" })).toMatchObject({
      globalPerMinute: 0,
      globalPerDay: 7,
    });
    expect(parseCheckApi({ PLZBOT_CHECK_API_URL: "http://127.0.0.1:8080" })?.timeoutMs).toBe(2500);
  });

  it("refuses URLs that are not plain http(s) base URLs", () => {
    for (const bad of ["ftp://x", "not a url", "https://user:pw@api.example", "https://api.example/?k=1"]) {
      expect(() => parseCheckApi({ PLZBOT_CHECK_API_URL: bad }), bad).toThrow(/PLZBOT_CHECK_API_URL/);
    }
  });
});

describe("whoami: signed request", () => {
  it("lists the header names a signature covers, without derived components", () => {
    expect(coveredHeaders('sig1=("@authority" "Signature-Agent" "content-type");created=1;tag="web-bot-auth"')).toEqual(["signature-agent", "content-type"]);
    expect(coveredHeaders("garbage")).toEqual([]);
  });

  it("forwards the signature headers but no credential header, even when the signature covers it", () => {
    const req = {
      method: "GET",
      url: "/whoami?format=json",
      headers: {
        host: "plzbot.example",
        signature: "sig1=:AAAA:",
        "signature-input": 'sig1=("@authority" "signature-agent" "x-goog-api-key" "x-hub-signature" "cookie" "accept");created=1;tag="web-bot-auth"',
        "signature-agent": '"https://chatgpt.com"',
        "x-goog-api-key": "AIza-SECRET",
        "x-hub-signature": "sha1=SECRET",
        cookie: "sid=SECRET",
        accept: "*/*",
      },
    } as unknown as IncomingMessage;
    const { signed } = buildSignedRequest(req, "https");
    expect(Object.keys(signed!.headers).sort()).toEqual(["accept", "signature", "signature-agent", "signature-input"]);
    expect(JSON.stringify(signed)).not.toContain("SECRET");
  });
});

describe("whoami: API response", () => {
  it("rejects anything that is not a check result", () => {
    for (const bad of [null, "x", {}, { verdict: "maybe" }]) expect(parseApiResult(bad)).toBeNull();
  });

  it("keeps the fields the page shows and drops the rest", () => {
    const r = parseApiResult({
      verdict: "consistent",
      explanation: "e",
      claimed_record_ids: ["a", 1],
      matched_record_id: "a",
      checks: [{ signal: "ja4", result: "matches", strength: "observed_fingerprint", detail: "d", extra: "dropped" }, "junk"],
      record: { name: "A", operator: { name: "Op" }, identity: {} },
    });
    expect(r).toEqual({
      verdict: "consistent",
      explanation: "e",
      claimedRecordIds: ["a"],
      matchedRecordId: "a",
      agentName: "A",
      operatorName: "Op",
      checks: [{ signal: "ja4", result: "matches", strength: "observed_fingerprint", detail: "d" }],
      datasetCommit: null,
    });
  });

  it("explains every verdict, including what it does not prove", () => {
    for (const v of VERDICTS) {
      expect(VERDICT_TEXT[v].means.length, v).toBeGreaterThan(20);
      expect(VERDICT_TEXT[v].doesNotProve.length, v).toBeGreaterThan(20);
    }
  });
});
