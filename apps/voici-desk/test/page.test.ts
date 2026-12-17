/** The caller page's own code against the Worker, with flagship-web's proof of work and seal. */
import { openDeskNote } from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import { createDeskApi, phoneNumber, startDeskPage, POLL_MS } from "../../voici-site/src/deskApi.js";
import { solveVoiciCallPow } from "../../../packages/flagship-web/src/callModes.js";
import { hybridSeal } from "../../../packages/flagship-web/src/proto/lib/voiciCore.js";
import type { DeskQueue } from "../src/index.js";
import worker from "../src/index.js";
import { COMPANY, INBOX, makeWorld } from "./harness.js";

async function open(code = "", world?: Awaited<ReturnType<typeof makeWorld>>) {
  const w = world ?? (await makeWorld({ clock: Date.now }));
  const api = createDeskApi({
    fetch: (path: string, init: RequestInit) => worker.fetch(new Request(`https://voi.ci${path}`, init), w.env),
    account: COMPANY,
    solvePow: solveVoiciCallPow,
    seal: hybridSeal,
  });
  let poll = async () => {};
  const timers = {
    setInterval: (fn: () => Promise<void>, ms: number) => { if (ms === POLL_MS) poll = fn; return 1; },
    clearInterval: () => {},
  };
  const tune = { prepare: () => {}, play: () => Promise.resolve(true), stop: () => {} };
  const flow = (await startDeskPage({ root: {}, api, tune, code, render: () => {}, timers }))!;
  const until = async (done: () => boolean) => {
    for (let i = 0; i < 200 && !done(); i++) await new Promise((r) => setTimeout(r, 25));
    expect(done()).toBe(true);
  };
  return { w, flow, poll: () => poll(), until };
}

describe("the caller page against the Worker", () => {
  it("shows the published page, holds in line and learns who picked up", async () => {
    const { w, flow, poll, until } = await open();
    expect(flow.state).toMatchObject({ view: "landing", org: { name: "Acme Assurance" }, open: true });
    flow.on.call();
    await until(() => flow.state.ahead === 0);
    expect(flow.state).toMatchObject({ view: "waiting", staffed: false });
    const phone = w.phones[0]!;
    await w.shift(phone, "in");
    const call = (await w.act(phone)).body.call;
    await w.act(phone, "answer", call.callId);
    await poll();
    expect(flow.state).toMatchObject({ view: "answered", agent: "Rep 1" });
  });

  it("asks for the text with a sealed note, and the link puts the caller first", async () => {
    const first = await open();
    const { w, flow, until } = first;
    flow.on.call();
    await until(() => flow.state.ahead === 0);
    flow.on.askText();
    flow.on.textMe("12", "");
    await until(() => !!flow.state.notice);
    expect(flow.state.view).toBe("textMe");
    flow.on.textMe("677 12 34 56", "my claim 42");
    await until(() => flow.state.view === "texted");
    await w.shift(w.phones[0]!, "in");
    await (w.queues.at(COMPANY).object as DeskQueue).alarm();
    expect(w.sent[0]!.to).toBe("+237677123456");

    const back = await open(/#([\w-]+)/.exec(w.sent[0]!.text)![1]!, w);
    expect(back.flow.state.view).toBe("turn");
    back.flow.on.useLink();
    await back.until(() => back.flow.state.staffed !== undefined);
    const call = (await w.act(w.phones[0]!)).body.call;
    expect(call).toMatchObject({ fromText: true });
    expect(openDeskNote(INBOX.secretKey, COMPANY, call.callId, Buffer.from(call.note, "base64url"))).toBe("my claim 42");

    const again = await open(/#([\w-]+)/.exec(w.sent[0]!.text)![1]!, w);
    again.flow.on.useLink();
    await again.until(() => again.flow.state.secondsLeft === 0);
  });

  it("completes a number without a country code from the one chosen", () => {
    expect(phoneNumber("6 77 12-34-56")).toBe("+237677123456");
    expect(phoneNumber("+234 803 000 0000")).toBe("+2348030000000");
    expect(phoneNumber("06 12 34 56 78", "+33")).toBe("+33612345678");
    expect(phoneNumber("0044 7700 900123", "+237")).toBe("+447700900123");
  });
});
