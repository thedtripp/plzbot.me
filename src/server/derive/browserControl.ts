import type { ClientSignals, DerivedAttribute, Observation } from "../../shared/schema/types.js";

/**
 * Is something controlling, instrumenting or inspecting the browser? Kept as separate answers,
 * because they are not the same thing: a person with DevTools open is inspected, not automated.
 *
 * What a page cannot see, and so is never reported: a debug port that is open but unused, launch
 * flags, DevTools Protocol clients that never enable the console, and whether an attached inspector
 * is DevTools or an automation tool. See docs/BROWSER_CONTROL.md for how each probe was tested.
 */
export type Finding = "detected" | "not_detected" | "unknown";

export interface BrowserControl {
  automation: Finding;
  instrumentation: Finding;
  inspectorAttached: Finding;
  /** "inconclusive": something is attached, but nothing says whether it is DevTools or automation. */
  conclusion: "automation" | "instrumentation" | "inconclusive" | "no_known_signals" | "unknown";
  /** Tools whose leftovers were found. A guess from names on `window`, which any script can create. */
  probableTools: string[];
  signals: { observationId: string; indicates: "automation" | "instrumentation" | "inspector"; basis: "confirmed" | "heuristic" }[];
}

const P = "browser.automation.";
/** Labels the collector may send in tool_globals. Anything else in a submission is ignored. */
const KNOWN_TOOLS = ["ChromeDriver", "Playwright", "Puppeteer"];
const MARKERS: [string, string][] = [
  [`${P}selenium_markers`, "Selenium"],
  [`${P}phantomjs_markers`, "PhantomJS"],
  [`${P}cypress_marker`, "Cypress"],
];

export function deriveBrowserControl(client: ClientSignals | null): DerivedAttribute<BrowserControl>[] {
  if (!client) return [];
  const value = (id: string): unknown => {
    const o: Observation | undefined = client.automation.find((x) => x.id === id);
    return o?.status === "observed" ? o.raw : undefined;
  };
  const finding = (v: unknown): Finding => (v === true ? "detected" : v === false ? "not_detected" : "unknown");
  const signals: BrowserControl["signals"] = [];

  const webdriver = value(`${P}navigator_webdriver`);
  const overridden = value(`${P}webdriver_overridden`);
  const inspector = value(`${P}console_inspector`);
  if (webdriver === true) signals.push({ observationId: `${P}navigator_webdriver`, indicates: "automation", basis: "confirmed" });
  if (inspector === true) signals.push({ observationId: `${P}console_inspector`, indicates: "inspector", basis: "confirmed" });
  if (overridden === true) signals.push({ observationId: `${P}webdriver_overridden`, indicates: "instrumentation", basis: "heuristic" });

  const sent = value(`${P}tool_globals`);
  const probableTools = Array.isArray(sent) ? KNOWN_TOOLS.filter((t) => sent.includes(t)) : [];
  if (probableTools.length > 0) signals.push({ observationId: `${P}tool_globals`, indicates: "instrumentation", basis: "heuristic" });
  for (const [id, tool] of MARKERS) {
    if (value(id) !== true) continue;
    probableTools.push(tool);
    signals.push({ observationId: id, indicates: "instrumentation", basis: "heuristic" });
  }

  const automation = finding(webdriver);
  const inspectorAttached = finding(inspector);
  const instrumentation: Finding = overridden === true || probableTools.length > 0 ? "detected" : finding(overridden);
  const conclusion: BrowserControl["conclusion"] =
    automation === "detected" ? "automation"
    : instrumentation === "detected" ? "instrumentation"
    : inspectorAttached === "detected" ? "inconclusive"
    : automation === "unknown" ? "unknown"
    : "no_known_signals";

  return [
    {
      id: "derived.browser_control",
      derivedFrom: [`${P}navigator_webdriver`, `${P}console_inspector`, `${P}webdriver_overridden`, `${P}tool_globals`, ...MARKERS.map(([id]) => id)],
      value: { automation, instrumentation, inspectorAttached, conclusion, probableTools, signals },
      method: "combines the browser.automation.* probes; only a true navigator.webdriver counts as automation",
      status: "computed",
    },
  ];
}
