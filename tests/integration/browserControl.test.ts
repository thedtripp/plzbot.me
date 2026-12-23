import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright";
import { createApp } from "../../src/server/app.js";

/**
 * Real Chromium, controlled in different ways, against the real page. The plain and DevTools cases
 * start the browser directly, because driving it with Playwright would itself be what is detected.
 * Each case loads /?ref=NAME, and the server side picks its result out by the Referer.
 */
let server: http.Server;
let base: string;
const results = new Map<string, (fp: any) => void>();
const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

beforeAll(async () => {
  const app = createApp();
  server = http.createServer((req, res) => {
    if (req.url?.startsWith("/later?")) {
      // Gives DevTools time to open, then loads the page with it already attached.
      res.setHeader("content-type", "text/html");
      res.end(`<script>setTimeout(() => location.replace("/" + location.search), 4000)</script>`);
      return;
    }
    if (req.url === "/api/v1/fingerprint/client") {
      const name = new URL(req.headers.referer ?? "http://x/").searchParams.get("ref") ?? "";
      const end = res.end.bind(res);
      res.end = ((body: any) => {
        results.get(name)?.(JSON.parse(String(body)));
        return end(body);
      }) as typeof res.end;
    }
    app(req as any, res as any);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as any).port}`;
});
afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
});

const result = (name: string) => new Promise<any>((resolve) => results.set(name, resolve));

/** Starts Chromium itself and returns a function that stops it. */
function startChromium(args: string[]): { dir: string; stop: () => Promise<void> } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "plzbot-chromium-"));
  const p = spawn(chromium.executablePath(), ["--headless=new", "--no-sandbox", "--no-first-run", "--no-proxy-server", `--user-agent=${UA}`, `--user-data-dir=${dir}`, ...args], { stdio: "ignore", detached: true });
  return {
    dir,
    stop: async () => {
      const gone = new Promise((r) => p.once("exit", r));
      if (p.exitCode === null && p.signalCode === null) {
        process.kill(-p.pid!, "SIGKILL"); // the whole group: child processes keep writing to the profile
        await gone;
      }
      await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    },
  };
}
const control = (fp: any) => fp.derived.find((d: any) => d.id === "derived.browser_control").value;
const automationIds = (fp: any) => fp.interpretation.assessments.filter((a: any) => a.category === "automation").map((a: any) => a.id);

describe.concurrent("browser control in real Chromium", () => {
  it("finds nothing in a plain browser", async () => {
    const got = result("plain");
    const b = startChromium([`${base}/?ref=plain`]);
    try {
      const fp = await got;
      expect(control(fp)).toMatchObject({ automation: "not_detected", instrumentation: "not_detected", inspectorAttached: "not_detected", conclusion: "no_known_signals", signals: [] });
      expect(automationIds(fp)).toEqual([]);
    } finally {
      await b.stop();
    }
  }, 40000);

  it("sees open DevTools as an inspector, not as automation", async () => {
    const got = result("devtools");
    const b = startChromium(["--auto-open-devtools-for-tabs", `${base}/later?ref=devtools`]);
    try {
      const fp = await got;
      expect(control(fp)).toMatchObject({ automation: "not_detected", inspectorAttached: "detected", conclusion: "inconclusive" });
      expect(automationIds(fp)).toEqual([]);
    } finally {
      await b.stop();
    }
  }, 40000);

  it("sees a raw DevTools Protocol client that enabled the console", async () => {
    const got = result("cdp");
    const b = startChromium(["--remote-debugging-port=0", "about:blank"]);
    let ws: any;
    try {
      const portFile = path.join(b.dir, "DevToolsActivePort");
      let page: any;
      for (let i = 0; i < 100 && !page; i++) {
        await new Promise((r) => setTimeout(r, 100));
        const port = fs.existsSync(portFile) ? fs.readFileSync(portFile, "utf8").split("\n")[0] : "";
        if (port) page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t: any) => t.type === "page");
      }
      ws = new (globalThis as any).WebSocket(page.webSocketDebuggerUrl);
      await new Promise((r, reject) => {
        ws.onopen = r;
        ws.onerror = reject;
      });
      ws.send(JSON.stringify({ id: 1, method: "Runtime.enable" }));
      ws.send(JSON.stringify({ id: 2, method: "Page.navigate", params: { url: `${base}/?ref=cdp` } }));
      expect(control(await got)).toMatchObject({ inspectorAttached: "detected" });
    } finally {
      ws?.close();
      await b.stop();
    }
  }, 40000);

  it("sees Playwright, also when it hides or replaces navigator.webdriver", async () => {
    const plain = await chromium.launch();
    const hidden = await chromium.launch({ args: ["--disable-blink-features=AutomationControlled"] });
    try {
      const visit = async (browser: typeof plain, name: string, setup?: (p: any) => Promise<unknown>) => {
        const got = result(name);
        const page = await browser.newPage({ userAgent: UA });
        await setup?.(page);
        await page.goto(`${base}/?ref=${name}`);
        return control(await got);
      };
      expect(await visit(plain, "pw")).toMatchObject({ automation: "detected", inspectorAttached: "detected", conclusion: "automation", probableTools: [] });
      expect(await visit(hidden, "hidden")).toMatchObject({ automation: "not_detected", inspectorAttached: "detected", conclusion: "inconclusive" });
      expect(
        await visit(plain, "replaced", async (p) => {
          await p.exposeFunction("fromTest", () => 1);
          await p.addInitScript(() => Object.defineProperty(navigator, "webdriver", { get: () => false }));
        }),
      ).toMatchObject({ automation: "not_detected", instrumentation: "detected", conclusion: "instrumentation", probableTools: ["Playwright"] });
      expect(
        await visit(plain, "deleted", (p) =>
          p.addInitScript(() => {
            delete (Navigator.prototype as any).webdriver;
            Object.defineProperty(navigator, "webdriver", { value: false });
          }),
        ),
      ).toMatchObject({ automation: "not_detected", instrumentation: "detected", conclusion: "instrumentation" });
    } finally {
      await plain.close();
      await hidden.close();
    }
  }, 40000);
});
