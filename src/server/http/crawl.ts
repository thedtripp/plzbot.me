/**
 * robots.txt and sitemap.xml, built from the deployment's public origin.
 *
 * plzbot wants crawlers to visit: a crawler's request is a fingerprint the
 * dataset can't get any other way. So robots.txt allows everything except the
 * admin pages and the MCP endpoint, and the sitemap lists the public pages.
 * Both need absolute URLs, so they come from PLZBOT_PUBLIC_ORIGIN rather than
 * a hard-coded domain; without it, robots.txt omits the Sitemap line and there
 * is no sitemap.
 */

/** Public pages, in the order a sitemap should list them. */
export const SITEMAP_PATHS = ["/", "/whoami", "/behavior", "/docs.html"] as const;

const DISALLOWED = ["/admin", "/api/v1/admin/", "/mcp"] as const;

export function robotsTxt(publicOrigin: string | null): string {
  const lines = ["User-agent: *", "Allow: /", ...DISALLOWED.map((p) => `Disallow: ${p}`)];
  if (publicOrigin) lines.push("", `Sitemap: ${publicOrigin}/sitemap.xml`);
  return lines.join("\n") + "\n";
}

function escapeXml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function sitemapXml(publicOrigin: string): string {
  const urls = SITEMAP_PATHS.map((p) => `  <url><loc>${escapeXml(publicOrigin + p)}</loc></url>`);
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls,
    "</urlset>",
  ].join("\n") + "\n";
}
