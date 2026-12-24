import { describe, it, expect, vi, afterEach } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { createApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";
import { Router } from "../../src/server/http/router.js";

describe("a route that throws", () => {
  let server: http.Server | undefined;
  afterEach(() => {
    vi.restoreAllMocks();
    server?.close();
  });

  async function serve(router: Router): Promise<string> {
    server = http.createServer(router.handler());
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  it("answers 500 without the error, and logs it once without credentials or the visitor's query", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const router = new Router();
    router.get("/boom", () => {
      throw new Error("could not reach postgres://user:hunter2@db/prod");
    });
    const res = await fetch(`${await serve(router)}/boom?q=visitor-text`);
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "Internal server error" });
    expect(log).toHaveBeenCalledTimes(1);
    const line = log.mock.calls[0]![0] as string;
    expect(line).toMatch(/^GET \/boom failed: Error: could not reach/);
    expect(line).not.toMatch(/hunter2|visitor-text/);
  });

  it("logs an error after the headers are sent, and drops the connection", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const router = new Router();
    router.get("/late", (_req, res) => {
      res.writeHead(200);
      res.write("partial");
      throw new Error("late");
    });
    const base = await serve(router);
    await expect(fetch(`${base}/late`).then((r) => r.text())).rejects.toThrow();
    expect(log).toHaveBeenCalledTimes(1);
  });

  it("answers 400 to /mcp with a malformed Host, and logs neither the host nor the query", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http" })));
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    const { port } = server.address() as AddressInfo;
    const status = await new Promise((done, fail) => {
      http.get({ port, host: "127.0.0.1", path: "/mcp?token=visitor-secret", headers: { host: "a:b:c" } }, (res) => done(res.resume().statusCode)).on("error", fail);
    });
    expect(status).toBe(400);
    expect(JSON.stringify(log.mock.calls)).not.toMatch(/visitor-secret|a:b:c/);
  });
});
