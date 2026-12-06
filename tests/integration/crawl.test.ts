import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { createApp, RECORDED_PATHS } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/runtime/config.js";
import { robotsTxt, sitemapXml, SITEMAP_PATHS } from "../../src/server/http/crawl.js";

/** robots.txt and sitemap.xml: what crawlers are told, and that their fetches get recorded. */
function startServer(env: NodeJS.ProcessEnv): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(createApp(loadConfig({ PLZBOT_MODE: "http", ...env })));
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    }),
  );
}

function get(port: number, pathname: string): Promise<{ status: number; type: string; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: "127.0.0.1", port, path: pathname }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, type: String(res.headers["content-type"]), body: Buffer.concat(chunks).toString("utf8") }),
        );
      })
      .on("error", reject);
  });
}

describe("robots.txt and sitemap.xml", () => {
  it("allows everything but the admin pages and the MCP endpoint", () => {
    const robots = robotsTxt(null);
    expect(robots).toContain("User-agent: *\nAllow: /\n");
    for (const p of ["/admin", "/api/v1/admin/", "/mcp"]) expect(robots).toContain(`Disallow: ${p}\n`);
    expect(robots).not.toContain("Disallow: /\n");
    expect(robots).not.toContain("Sitemap:");
  });

  it("points robots.txt at the sitemap and lists absolute page URLs", () => {
    expect(robotsTxt("https://plzbot.example")).toContain("\nSitemap: https://plzbot.example/sitemap.xml\n");
    const xml = sitemapXml("https://plzbot.example");
    for (const p of SITEMAP_PATHS) expect(xml).toContain(`<loc>https://plzbot.example${p}</loc>`);
  });

  it("records crawler fetches of robots.txt, the sitemap and every sitemap page", () => {
    for (const p of ["/robots.txt", "/sitemap.xml", ...SITEMAP_PATHS]) expect(RECORDED_PATHS).toContain(p);
  });

  describe("served with a public origin", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({ PLZBOT_PUBLIC_ORIGIN: "https://plzbot.example/" })));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("serves robots.txt as text", async () => {
      const res = await get(port, "/robots.txt");
      expect(res.status).toBe(200);
      expect(res.type).toMatch(/^text\/plain/);
      expect(res.body).toContain("Sitemap: https://plzbot.example/sitemap.xml");
    });

    it("serves the sitemap as XML", async () => {
      const res = await get(port, "/sitemap.xml");
      expect(res.status).toBe(200);
      expect(res.type).toMatch(/^application\/xml/);
      expect(res.body).toContain("<loc>https://plzbot.example/</loc>");
    });

    it("serves every sitemap page", async () => {
      for (const p of SITEMAP_PATHS) expect((await get(port, p)).status, p).toBe(200);
    });
  });

  describe("served without a public origin", () => {
    let server: http.Server;
    let port: number;
    beforeAll(async () => ({ server, port } = await startServer({})));
    afterAll(() => new Promise<void>((r) => server.close(() => r())));

    it("still serves robots.txt, without a Sitemap line", async () => {
      const res = await get(port, "/robots.txt");
      expect(res.status).toBe(200);
      expect(res.body).not.toContain("Sitemap:");
    });

    it("has no sitemap", async () => {
      expect((await get(port, "/sitemap.xml")).status).toBe(404);
    });
  });
});
