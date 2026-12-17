#!/usr/bin/env node
// The helpdesk caller page with example data, at phone width. Reads the sources directly (the views are not part of
// the built site yet).
//
//   node apps/voici-site/dev/desk-screenshots.mjs docs/helpdesk-screens
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { EXAMPLE as base } from "./desk-example.js";
import { serveDesk } from "./desk-serve.mjs";

const site = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(site, "..", "..");
const out = process.argv[2] ?? join(repo, "docs", "helpdesk-screens");
mkdirSync(out, { recursive: true });

const { server, port } = await serveDesk();
const shots = [
  ["13-caller-page", { view: "landing" }],
  ["14-caller-waiting", { view: "waiting", ahead: 2, minutes: 3, music: true }],
  ["14b-caller-text-me", { view: "textMe", ahead: 2, minutes: 3 }],
  ["14c-caller-texted", { view: "texted", number: "6 77 12 34 56" }],
  ["14d-caller-your-turn", { view: "turn", secondsLeft: 272 }],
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
    await page.goto(`http://localhost:${port}/`);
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
