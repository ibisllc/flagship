// Serves the helpdesk caller page's sources for the screenshots and the demo (the views are not part of the built
// site yet).
import { readFileSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const site = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(site, "..", "..");

export async function serveDesk(port = 0, script = "", api = null) {
  const PAGE = `<!doctype html><html data-theme="classic"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/desk.css"></head><body><div id="root"></div>${script ? '<script type="module" src="/demo.js"></script>' : ""}</body></html>`;
  const server = createServer((req, res) => {
    const path = normalize(req.url.split("?")[0]);
    if (api && path.startsWith("/api/")) return void api(req, res);
    if (path === "/") return res.writeHead(200, { "content-type": "text/html" }).end(PAGE);
    if (path === "/demo.js") return res.writeHead(200, { "content-type": "text/javascript" }).end(script);
    const file = path.startsWith("/src/fonts/")
      ? join(repo, "apps/web/public", path.slice(4))
      : path.startsWith("/src/flagship-web/") ? join(repo, "packages/flagship-web/src", path.slice("/src/flagship-web/".length)) : join(site, path);
    if (!existsSync(file)) return res.writeHead(404).end();
    const type = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css" : "application/octet-stream";
    res.writeHead(200, { "content-type": type }).end(readFileSync(file));
  });
  await new Promise((r) => server.listen(port, r));
  return { server, port: server.address().port };
}
