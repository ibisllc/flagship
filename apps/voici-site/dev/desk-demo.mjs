#!/usr/bin/env node
// The helpdesk caller page to click through (and hear), with a mock backend. Open the printed address; add
// #anything to it to see the page a text's link opens.
//
//   node apps/voici-site/dev/desk-demo.mjs [port]
import { serveDesk } from "./desk-serve.mjs";

const DEMO = `
import { createDeskFlow } from "/src/deskFlow.js";
import { createHoldTune } from "/src/holdTune.js";
import { initLocale } from "/src/i18n.js";
import { EXAMPLE } from "/dev/desk-example.js";
initLocale();
let flow;
const backend = { call: () => setTimeout(() => flow.state.view === "waiting" && flow.on.answered({ slideId: "steps", seconds: 0 }), 20000) };
flow = createDeskFlow({ root: document.getElementById("root"), tune: createHoldTune(window), backend, state: { ...EXAMPLE, ahead: 2, minutes: 3 } });
if (location.hash.length > 1) flow.on.link();
window.addEventListener("hashchange", () => flow.on.link());
`;

const { port } = await serveDesk(Number(process.argv[2] ?? 8788), DEMO);
console.log(`http://localhost:${port}/`);
