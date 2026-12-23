# Is the browser controlled, instrumented or inspected?

`derived.browser_control` answers these separately, with the signals behind each answer:

| Field | Meaning |
| --- | --- |
| `automation` | Software is driving the browser: `navigator.webdriver` is true. |
| `instrumentation` | A script changed the page the way automation tools do, or left a tool's names on it. |
| `inspectorAttached` | Something is connected to the page's console: DevTools or an automation tool. |
| `conclusion` | The strongest of the above. `inconclusive` means an inspector is attached and nothing else is known. |
| `probableTools` | A guess at the tool, from names on the page. |
| `signals` | Each signal that fired, marked `confirmed` or `heuristic`. |

An attached inspector alone is never reported as automation, because a person with DevTools open
looks the same. `no_known_signals` does not mean a person: well-hidden automation shows nothing here.

## What each probe sees

Tested on Chromium 159.0.8154.112, Linux, December 2026. Firefox, Safari and WebDriver BiDi have not
been tested. Chrome updates have broken probes like these before; `tests/integration/browserControl.test.ts`
repeats the main cases in the installed Chromium, so run it after an update.

| Browser | `navigator_webdriver` | `console_inspector` | `tool_globals` |
| --- | --- | --- | --- |
| Plain | no | no | none |
| DevTools open | no | **yes** | none |
| Playwright, Puppeteer | yes | yes | only if the script exposes a function |
| Playwright with the webdriver flag switched off at launch | no | yes | none |
| Selenium (ChromeDriver) | yes | yes | ChromeDriver |
| Raw DevTools Protocol, `Runtime` enabled | no | yes | none |
| Raw DevTools Protocol, only `Page`, `Console`, `Log`, `Network` or `Debugger` | no | no | none |

`webdriver_overridden` fires when a script replaces `navigator.webdriver`. Some privacy extensions do
that, so it is reported as instrumentation and never counted as automation.

## What a page cannot see

- A debug port that is open with nothing attached, or the browser's launch flags. This site does not
  scan the visitor's ports to find out.
- Whether an attached inspector is DevTools or an automation tool.
- A DevTools Protocol client that never enables the console.
