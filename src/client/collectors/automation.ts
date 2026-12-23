import type { Observation } from "../../shared/schema/types.js";
import { observeIfSupported, safeObserve } from "../util.js";

/** Runs `use` with Error.prepareStackTrace replaced, and says whether the engine called it. */
function formatsStack(use: () => void): boolean {
  const E = Error as unknown as { prepareStackTrace?: unknown };
  const had = Object.prototype.hasOwnProperty.call(E, "prepareStackTrace");
  const old = E.prepareStackTrace;
  let called = false;
  E.prepareStackTrace = () => {
    called = true;
    return "";
  };
  try {
    use();
  } finally {
    if (had) E.prepareStackTrace = old;
    else delete E.prepareStackTrace;
  }
  return called;
}

/**
 * Established, publicly-documented automation-detection heuristics. None of these are
 * conclusive on their own — see docs (Phase 4) and the server-side interpretation layer
 * (src/server/interpret/rules/automation.ts), which turns these observations into hedged,
 * evidence-cited assessments rather than a single "is a bot" verdict. Collected here as plain
 * observations only; no judgment is made client-side.
 */
export function collectAutomation(): Observation[] {
  const out: Observation[] = [];
  const w = window as unknown as Record<string, unknown>;

  out.push(
    safeObserve("browser.automation.navigator_webdriver", "browser.automation", "navigator_property", () => navigator.webdriver),
  );

  out.push(
    safeObserve(
      "browser.automation.window_chrome_present",
      "browser.automation",
      "window_property_probe",
      () => "chrome" in window,
    ),
  );

  out.push(
    safeObserve(
      "browser.automation.plugins_length",
      "browser.automation",
      "navigator_property",
      () => navigator.plugins?.length ?? 0,
    ),
  );

  out.push(
    safeObserve(
      "browser.automation.languages_length",
      "browser.automation",
      "navigator_property",
      () => navigator.languages?.length ?? 0,
    ),
  );

  out.push(
    safeObserve(
      "browser.automation.outer_dimensions_zero",
      "browser.automation",
      "window_property_probe",
      () => window.outerWidth === 0 && window.outerHeight === 0,
    ),
  );

  out.push(
    safeObserve(
      "browser.automation.phantomjs_markers",
      "browser.automation",
      "window_property_probe",
      () => Boolean(w.callPhantom) || Boolean(w._phantom),
    ),
  );

  out.push(
    safeObserve(
      "browser.automation.selenium_markers",
      "browser.automation",
      "window_property_probe",
      () =>
        Boolean(w.__selenium_unwrapped) ||
        Boolean(w.__webdriver_evaluate) ||
        Boolean(w.__driver_evaluate) ||
        Boolean(document.documentElement.getAttribute("selenium")) ||
        Boolean(document.documentElement.getAttribute("webdriver")) ||
        Boolean(document.documentElement.getAttribute("driver")),
    ),
  );

  out.push(safeObserve("browser.automation.cypress_marker", "browser.automation", "window_property_probe", () => Boolean(w.Cypress)));

  // Classic headless-Chrome permission-state inconsistency (documented in public research on
  // headless detection): in some headless configurations, the Permissions API and the
  // synchronous Notification.permission property disagree about notification permission state.
  out.push(
    safeObserve(
      "browser.automation.notification_permission",
      "browser.automation",
      "notification_api",
      () => (typeof Notification !== "undefined" ? Notification.permission : "unsupported"),
    ),
  );

  // An attached console client (DevTools, or an automation tool that enabled the Runtime domain)
  // makes the browser describe a logged Error, and so format its stack, at once. With nothing
  // attached the stack is left unformatted. Needs an engine that calls Error.prepareStackTrace.
  out.push(
    observeIfSupported(
      "browser.automation.console_inspector",
      "browser.automation",
      "console_side_effect",
      () => formatsStack(() => void new Error("probe").stack),
      () => formatsStack(() => console.debug(new Error("plzbot.me: checking whether a console is attached"))),
    ),
  );

  // Hiding automation usually means replacing navigator.webdriver from a script.
  out.push(
    observeIfSupported(
      "browser.automation.webdriver_overridden",
      "browser.automation",
      "property_descriptor",
      () => "webdriver" in navigator,
      () => {
        // The real property lives on the prototype, so one on the object itself was put there.
        if (Object.prototype.hasOwnProperty.call(navigator, "webdriver")) return true;
        const get = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver")?.get;
        return !get || !Function.prototype.toString.call(get).includes("[native code]");
      },
    ),
  );

  // Labels only, from a fixed list: which tools' own global names are present.
  out.push(
    safeObserve("browser.automation.tool_globals", "browser.automation", "window_property_probe", () => {
      const names = Object.getOwnPropertyNames(window);
      const found = (re: RegExp) => names.some((n) => re.test(n));
      return [
        ...(found(/^\$?cdc_[A-Za-z0-9]+_/) ? ["ChromeDriver"] : []),
        ...(found(/^__(playwright|pw_)/) ? ["Playwright"] : []),
        ...(found(/^(__)?puppeteer_/) ? ["Puppeteer"] : []),
      ];
    }),
  );

  return out;
}
