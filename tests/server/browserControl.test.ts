import { describe, it, expect } from "vitest";
import { deriveBrowserControl } from "../../src/server/derive/browserControl.js";
import { deriveClientSignature } from "../../src/server/derive/agentSignatures.js";
import { runInterpretation } from "../../src/server/interpret/engine.js";
import { SCHEMA_VERSION, observed, unsupported, type ClientSignals, type Fingerprint } from "../../src/shared/schema/types.js";

const client = (values: Record<string, unknown>): ClientSignals => ({
  status: "submitted", navigator: [], screen: [], hardware: [], graphics: [], audio: [], fonts: [], media: [], storage: [], apis: [],
  automation: Object.entries(values).map(([k, v]) =>
    v === "unsupported"
      ? unsupported(`browser.automation.${k}`, "browser.automation", "client", "t")
      : observed(`browser.automation.${k}`, "browser.automation", "client", "t", v),
  ),
});
const clean = { navigator_webdriver: false, console_inspector: false, webdriver_overridden: false, tool_globals: [] as string[] };
const control = (v: Record<string, unknown>) => deriveBrowserControl(client(v))[0]!.value!;
const assess = (v: Record<string, unknown>, ua = "Mozilla/5.0") => {
  const http = [observed("http.headers.user_agent", "http", "server", "http_header", ua)];
  const c = client(v);
  const fp: Fingerprint = {
    schemaVersion: SCHEMA_VERSION, fingerprintId: "x", generatedAt: "", client: c, interpretation: { assessments: [] },
    request: { method: "GET", httpVersion: "2.0", target: "/", scheme: "https", receivedAt: "" },
    server: { network: [], tls: [], http, http2: [], clientHints: [], mcp: [] },
    derived: [...deriveClientSignature(http), ...deriveBrowserControl(c)],
  };
  return runInterpretation(fp);
};
const automationIds = (list: ReturnType<typeof assess>) => list.filter((a) => a.category === "automation").map((a) => a.id);

describe("browser control", () => {
  it("adds nothing when no browser signals were submitted", () => {
    expect(deriveBrowserControl(null)).toEqual([]);
  });

  it("reports no known signals for a clean browser", () => {
    expect(control(clean)).toEqual({
      automation: "not_detected", instrumentation: "not_detected", inspectorAttached: "not_detected",
      conclusion: "no_known_signals", probableTools: [], signals: [],
    });
  });

  it("is inconclusive, not automated, when only an inspector is attached", () => {
    const v = { ...clean, console_inspector: true };
    expect(control(v)).toMatchObject({ automation: "not_detected", inspectorAttached: "detected", conclusion: "inconclusive" });
    expect(automationIds(assess(v))).toEqual([]);
    expect(assess(v).find((a) => a.id === "inspector.console_attached")?.category).toBe("general");
  });

  it("keeps the confirmed signal apart from the guess at the tool", () => {
    const c = control({ ...clean, navigator_webdriver: true, console_inspector: true, tool_globals: ["ChromeDriver"] });
    expect(c).toMatchObject({ automation: "detected", conclusion: "automation", probableTools: ["ChromeDriver"] });
    expect(c.signals.map((s) => [s.observationId.split(".").pop(), s.basis])).toEqual([
      ["navigator_webdriver", "confirmed"], ["console_inspector", "confirmed"], ["tool_globals", "heuristic"],
    ]);
  });

  it("flags a replaced navigator.webdriver as a heuristic, not as automation", () => {
    const v = { ...clean, webdriver_overridden: true };
    expect(control(v)).toMatchObject({ automation: "not_detected", instrumentation: "detected", conclusion: "instrumentation" });
    expect(assess(v).find((a) => a.id === "instrumentation.page_modified")).toMatchObject({ category: "general", confidence: "medium" });
    expect(automationIds(assess({ ...v, console_inspector: true }))).toEqual([]);
    expect(assess(v).filter((a) => a.id.startsWith("automation."))).toEqual([]);
  });

  it("does not turn unsupported, missing or made-up values into findings", () => {
    expect(control({})).toMatchObject({ automation: "unknown", inspectorAttached: "unknown", conclusion: "unknown" });
    expect(control({ ...clean, console_inspector: "unsupported" })).toMatchObject({ inspectorAttached: "unknown", conclusion: "no_known_signals" });
    expect(control({ ...clean, console_inspector: "yes", tool_globals: ["<b>Evil</b>"] })).toMatchObject({ inspectorAttached: "unknown", probableTools: [], signals: [] });
  });

  it("does not call the VS Code browser automated", () => {
    const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Code/1.106.0 Chrome/142.0.0.0 Electron/39.0.0 Safari/537.36";
    const list = assess({ ...clean, console_inspector: true }, ua);
    expect(automationIds(list)).toEqual([]);
    expect(list.find((a) => a.id === "agent.embedded_browser")?.category).toBe("general");
  });
});
