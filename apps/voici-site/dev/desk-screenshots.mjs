#!/usr/bin/env node
// The helpdesk caller page with example data, at phone width. Reads the sources directly (the views are not part of
// the built site yet).
//
//   node apps/voici-site/dev/desk-screenshots.mjs docs/helpdesk-screens
import { mkdirSync, readFileSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const site = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(site, "..", "..");
const out = process.argv[2] ?? join(repo, "docs", "helpdesk-screens");
mkdirSync(out, { recursive: true });

const PAGE = `<!doctype html><html data-theme="classic"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/src/style.css"><link rel="stylesheet" href="/src/desk.css"></head><body><div id="root"></div></body></html>`;

const server = createServer((req, res) => {
  const path = normalize(req.url.split("?")[0]);
  if (path === "/") return res.writeHead(200, { "content-type": "text/html" }).end(PAGE);
  const file = path.startsWith("/src/fonts/") ? join(repo, "apps/web/public", path.slice(4)) : join(site, path);
  if (!existsSync(file)) return res.writeHead(404).end();
  const type = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css" : "application/octet-stream";
  res.writeHead(200, { "content-type": type }).end(readFileSync(file));
});
await new Promise((r) => server.listen(0, r));

const org = { name: "Acme Assurance", bio: "Motor and home insurance in Douala. We answer in French and English." };
const deck = [
  { id: "cover", layout: "cover", title: "Insurance that answers", body: "Talk to a person in Douala, in French or English." },
  { id: "steps", layout: "list", title: "After an accident", bullets: ["Make sure everyone is safe", "Photograph the damage", "Tell us here, on this call"] },
  { id: "claim", layout: "form", title: "Your claim", fields: [
    { id: "name", label: "Full name", kind: "text" },
    { id: "phone", label: "Phone number", kind: "phone" },
    { id: "policy", label: "Policy number", kind: "text" },
    { id: "consent", label: "I agree that Acme may call me back", kind: "consent" },
  ] },
  { id: "bye", layout: "closing", title: "Thank you", body: "We will call you back within one working day." },
];
const base = { org, deck, open: true, agent: "Brice", seconds: 154, cameraOn: false };
const shots = [
  ["13-caller-page", { view: "landing" }],
  ["14-caller-waiting", { view: "waiting", ahead: 2, minutes: 3 }],
  ["14b-caller-ask-callback", { view: "waiting", ahead: 2, minutes: 3, asking: true }],
  ["15-caller-call-slide", { view: "call", slideId: "steps" }],
  ["16-caller-call-form", { view: "call", slideId: "claim", values: { name: "Nadine Mbarga" }, suggested: { policy: "AC-20931" } }],
  ["17-caller-form-sent", { view: "call", slideId: "claim", sent: true, returnSlideId: "steps" }],
];

const phone = { width: 390, height: 844 };
const passes = [
  { suffix: "", viewport: phone, scheme: "light", lang: "en", only: null },
  { suffix: "-dark", viewport: phone, scheme: "dark", lang: "en", only: ["13-caller-page", "16-caller-call-form"] },
  // 130 % text is what a large-font phone does to a page laid out in px.
  { suffix: "-360x640-font130", viewport: { width: 360, height: 640 }, scheme: "light", lang: "en", zoom: 1.3, only: null },
  { suffix: "-fr", viewport: phone, scheme: "light", lang: "fr", only: null },
];

const browser = await chromium.launch();
const errors = [];
for (const pass of passes) {
  const page = await browser.newPage({ viewport: pass.viewport, deviceScaleFactor: 2, colorScheme: pass.scheme });
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(e.message));
  for (const [name, state] of shots) {
    if (pass.only && !pass.only.includes(name)) continue;
    await page.goto(`http://localhost:${server.address().port}/`);
    await page.evaluate(async ({ s, lang, zoom }) => {
      const { initLocale } = await import("/src/i18n.js");
      const { renderDesk } = await import("/src/desk.js");
      initLocale({ languages: [lang] });
      const root = document.getElementById("root");
      renderDesk(root, s);
      await document.fonts.ready;
      if (zoom) {
        const sized = [...root.querySelectorAll("*")].map((el) => [el, parseFloat(getComputedStyle(el).fontSize)]);
        for (const [el, px] of sized) el.style.fontSize = `${px * zoom}px`;
      }
    }, { s: { ...base, ...state }, lang: pass.lang, zoom: pass.zoom });
    await page.screenshot({ path: join(out, `web-${name}${pass.suffix}.png`) });
  }
  await page.close();
}
await browser.close();
server.close();
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
