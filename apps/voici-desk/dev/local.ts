#!/usr/bin/env -S npx tsx
/**
 * The whole caller path on this machine: the real Worker code and `.com` handlers in memory (test/harness.ts), the
 * real page sources, a fake SMS that prints the text here, and one pretend desk phone that answers after a while.
 *
 *   npx tsx apps/voici-desk/dev/local.ts [port]      BUSY=60 keeps the phone busy that many seconds per call
 */
import { makeWorld, COMPANY } from "../test/harness.js";
import type { DeskQueue } from "../src/index.js";
import worker from "../src/index.js";
import { serveDesk } from "../../voici-site/dev/desk-serve.mjs";

const PAGE_SCRIPT = `
import { createDeskApi, startDeskPage } from "/src/deskApi.js";
import { createHoldTune } from "/src/holdTune.js";
import { initLocale } from "/src/i18n.js";
import { solveVoiciCallPow } from "/src/flagship-web/callModes.js";
import { createDeskCall } from "/src/deskCall.js";
import * as protocol from "/src/flagship-web/callProtocol.js";
import { ed25519VerifyHex } from "/src/flagship-web/proto/lib/voiciCore.js";
import { hybridSeal } from "/src/flagship-web/proto/lib/voiciCore.js";
initLocale();
const api = createDeskApi({ fetch: (u, i) => fetch(u, i), account: "${COMPANY}", solvePow: solveVoiciCallPow, seal: hybridSeal });
// VOICE=1: the real call set-up (it needs a phone that answers with a signed answer; the pretend phone can't).
const audio = Object.assign(document.body.appendChild(document.createElement("audio")), { autoplay: true });
const createCall = ${process.env.VOICE === "1"} ? (onState) => {
  const call = createDeskCall({ lib: { ...protocol, ed25519VerifyHex }, account: "${COMPANY}", worker: new Worker("/src/flagship-web/callWorker.js", { type: "module" }), onState });
  audio.srcObject = call.remoteStream;
  return call;
} : null;
await startDeskPage({ root: document.getElementById("root"), api, createCall, tune: createHoldTune(window), code: location.hash.slice(1) });
window.addEventListener("hashchange", () => location.reload());
`;

const world = await makeWorld({ clock: Date.now });
const busyMs = Number(process.env.BUSY ?? 8) * 1000;

const { port } = await serveDesk(Number(process.argv[2] ?? 8788), PAGE_SCRIPT, async (req: any, res: any) => {
  let body = "";
  for await (const chunk of req) body += chunk;
  const r = await worker.fetch(new Request(`https://voi.ci${req.url}`, { method: req.method, body, headers: { "cf-connecting-ip": "127.0.0.1" } }), world.env);
  res.writeHead(r.status, { "content-type": "application/json" }).end(await r.text());
});

const phone = world.phones[0]!;
await world.shift(phone, "in");
let printed = 0;
let answeredAt = 0;
setInterval(async () => {
  await (world.queues.at(COMPANY).object as DeskQueue).alarm();
  for (; printed < world.sent.length; printed++) {
    const { to, text } = world.sent[printed]!;
    console.log(`\nSMS to ${to}: ${text.replace("https://voi.ci/" + COMPANY, `http://localhost:${port}/`)}\n`);
  }
  const call = (await world.act(phone)).body.call;
  if (call?.state === "ringing" && Date.now() - call.since >= 6000) {
    await world.act(phone, "answer", call.callId);
    answeredAt = Date.now();
    console.log(`Rep 1 answered ${call.callId}`);
  } else if (call?.state === "answered" && Date.now() - answeredAt >= busyMs) await world.act(phone, "end", call.callId);
}, 1000);
console.log(`http://localhost:${port}/`);
