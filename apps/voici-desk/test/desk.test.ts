import { openDeskNote, solveVoiciCallPow } from "@flagship/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeskLimit, DeskQueue } from "../src/index.js";
import { BODY, COMPANY, INBOX, ORG, makeWorld, type WorldOptions } from "./harness.js";

const NUMBER = "+237612345678";
const NOTE = "A".repeat(1600);

async function setup(opts: Partial<WorldOptions> = {}) {
  let now = Date.parse("2026-12-01T09:00:00Z");
  const clock = () => now;
  vi.spyOn(Date, "now").mockImplementation(clock);
  const w = await makeWorld({ clock, ...opts });
  const [p1, p2] = w.phones;
  const work = async () => {
    const { challenge } = (await w.post("page", {}, "10.9.9.9")).body as { challenge: string };
    return { challenge, nonce: solveVoiciCallPow(challenge)! };
  };
  const enter = async (ip?: string, company?: string) => w.post("join", await work(), ip, company);
  const join = async () => (await enter()).body as { ticket: string; callId: string; ahead: number; state: string };
  const status = (ticket: string) => w.post("status", { ticket });
  const pass = async (ms: number) => {
    now += ms;
    await (w.queues.at(COMPANY).object as DeskQueue).alarm();
  };
  const queueDump = () => JSON.stringify([...w.queues.at(COMPANY).storage.data]);
  const rows = (sql: string) => w.db.prepare(sql).all().then((r) => r.results as Record<string, unknown>[]);
  const link = () => /voi\.ci\/acme#([\w-]+)/.exec(w.sent.at(-1)!.text)![1]!;
  const alarmAt = () => w.queues.at(COMPANY).storage.alarmAt;
  return { ...w, p1: p1!, p2: p2!, work, enter, join, status, pass, queueDump, rows, link, alarmAt, at: () => now };
}

afterEach(() => vi.restoreAllMocks());

describe("holding", () => {
  it("rings no one while nobody is on shift, then rings in turn", async () => {
    const t = await setup();
    const a = await t.join();
    expect(a).toMatchObject({ state: "holding", ahead: 0, staffed: false });
    await t.shift(t.p1, "in");
    await t.shift(t.p2, "in");
    const b = await t.join();
    const first = (await t.act(t.p1)).body.call;
    const second = (await t.act(t.p2)).body.call;
    expect(first).toMatchObject({ callId: a.callId, state: "ringing" });
    expect(second).toMatchObject({ callId: b.callId, state: "ringing" });
    expect(b.ahead).toBe(1);
  });

  it("gives the next caller to the phone that has waited longest", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    await t.shift(t.p2, "in");
    const a = await t.join();
    await t.act(t.p1, "answer", a.callId);
    await t.pass(1000);
    await t.act(t.p1, "end", a.callId);
    const b = await t.join();
    expect((await t.act(t.p2)).body.call.callId).toBe(b.callId);
    expect((await t.act(t.p1)).body.call).toBeNull();
  });

  it("answers with the desk's own host name, and records the call", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    const a = await t.join();
    expect((await t.act(t.p1, "answer", a.callId)).body.call.state).toBe("answered");
    expect((await t.status(a.ticket)).body).toMatchObject({ state: "answered", desk: { name: "Rep 1", host: `${t.p1.desk}.desk.acme.flagship.services` } });
    await t.pass(5000);
    await t.act(t.p1, "end", a.callId);
    expect(await t.rows("SELECT * FROM desk_calls")).toMatchObject([{ call_id: a.callId, desk: t.p1.desk, outcome: "answered", ended_at: t.at() }]);
  });

  it("moves on after 20 s and clocks a phone out after two missed rings", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    const a = await t.join();
    await t.shift(t.p2, "in");
    await t.pass(20_000);
    expect((await t.act(t.p2)).body.call.callId).toBe(a.callId);
    await t.pass(20_000);
    await t.status(a.ticket);
    await t.pass(45_000);
    await t.status(a.ticket);
    await t.pass(20_000);
    expect((await t.act(t.p1)).body).toMatchObject({ error: "off-shift" });
    expect(await t.rows("SELECT ended_by FROM desk_shifts WHERE ended_by IS NOT NULL AND desk = '1111111111111111'")).toEqual([{ ended_by: "missed-rings" }]);
  });

  it("does not ring a phone again at once after it declines", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    const a = await t.join();
    expect((await t.act(t.p1, "decline", a.callId)).body.call).toBeNull();
    await t.status(a.ticket);
    await t.pass(60_000);
    expect((await t.act(t.p1)).body.call.callId).toBe(a.callId);
  });

  it("drops a holder whose page went quiet, and one who leaves", async () => {
    const t = await setup();
    const a = await t.join();
    const b = await t.join();
    await t.post("leave", { ticket: b.ticket });
    expect((await t.status(b.ticket)).status).toBe(410);
    await t.pass(90_000);
    expect((await t.status(a.ticket)).body).toEqual({ error: "place-lost" });
    expect(t.queueDump()).not.toContain(a.callId);
  });

  it("refuses past the line limit we set, and a company with no desk", async () => {
    const t = await setup({ vars: { DESK_MAX_LINE: "1" } });
    await t.join();
    expect((await t.enter()).body).toEqual({ error: "queue-full" });
    expect((await t.post("join", {}, "10.0.0.1", "nobody")).status).toBe(404);
  });
});

describe("desk phones", () => {
  it("refuses a bad signature, a replayed clock-in and another phone's call", async () => {
    const t = await setup();
    expect((await t.shift({ ...t.p1, seed: t.p2.seed }, "in", 1)).body).toEqual({ error: "bad-signature" });
    await t.shift(t.p1, "in", 5);
    await t.shift(t.p1, "out", 6);
    expect((await t.shift(t.p1, "in", 5)).body).toEqual({ error: "replayed" });
    await t.shift(t.p1, "in", 7);
    await t.shift(t.p2, "in");
    const a = await t.join();
    expect((await t.act(t.p2, "answer", a.callId)).body).toEqual({ error: "not-yours" });
  });

  it("stops serving a removed phone and passes its caller on", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    await t.shift(t.p2, "in");
    const a = await t.join();
    await t.orgs.putObject(ORG, { kind: "desk-revoke", key: t.p1.desk, bodyJson: "{}", issuedAt: t.at(), storedAt: t.at() });
    expect((await t.act(t.p1, "answer", a.callId)).body).toEqual({ error: "not-a-desk" });
    expect((await t.act(t.p2)).body.call.callId).toBe(a.callId);
  });
});

const texted = async (t: Awaited<ReturnType<typeof setup>>) => {
  const a = await t.join();
  const r = await t.post("alert", { ticket: a.ticket, number: NUMBER, note: NOTE, language: "fr" });
  return { a, r };
};

describe("the text", () => {
  it("waits for someone to be on shift, then sends once and forgets the number", async () => {
    const logs = [vi.spyOn(console, "log"), vi.spyOn(console, "error"), vi.spyOn(console, "warn")];
    const t = await setup();
    const { r } = await texted(t);
    expect(r.body).toEqual({ state: "texting" });
    expect(t.sent).toHaveLength(0);
    expect(t.queueDump()).toContain("sealedNumber");
    expect(t.queueDump()).not.toContain(NUMBER);
    await t.shift(t.p1, "in");
    expect(t.sent).toEqual([{ to: NUMBER, text: expect.stringContaining("Acme Assurance") }]);
    expect(t.sent[0]!.text).toContain("C'est bientôt votre tour");
    expect(t.queueDump()).not.toContain("sealedNumber");
    expect(t.queueDump()).not.toContain(t.link());
    expect(JSON.stringify(await t.rows("SELECT * FROM desk_shifts"))).not.toContain(NUMBER);
    await t.pass(1000);
    expect(t.sent).toHaveLength(1);
    for (const l of logs) expect(JSON.stringify(l.mock.calls)).not.toContain(NUMBER);
  });

  it("is sent about second in line, and others are served meanwhile", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    const busy = await t.join();
    await t.act(t.p1, "answer", busy.callId);
    const x = await t.join();
    const y = await t.join();
    const { a } = await texted(t);
    expect(t.sent).toHaveLength(0);
    const z = await t.join();
    expect(z.ahead).toBe(2);
    await t.post("leave", { ticket: x.ticket });
    expect(t.sent).toHaveLength(1);
    await t.act(t.p1, "end", busy.callId);
    expect((await t.act(t.p1)).body.call.callId).toBe(y.callId);
    await t.act(t.p1, "answer", y.callId);
    await t.act(t.p1, "end", y.callId);
    expect((await t.act(t.p1)).body.call.callId).toBe(z.callId);
    expect(a.callId).not.toBe(z.callId);
  });

  it("brings its holder to the head, once, with the sealed note", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    const busy = await t.join();
    await t.act(t.p1, "answer", busy.callId);
    const { a } = await texted(t);
    const waiting = await t.join();
    const code = t.link();
    const back = await t.post("link", { code });
    expect(back.body).toMatchObject({ state: "holding", ahead: 0, callId: a.callId });
    expect((await t.status(waiting.ticket)).body.ahead).toBe(1);
    expect((await t.status(a.ticket)).status).toBe(410);
    expect((await t.post("link", { code })).body).toEqual({ error: "link-expired" });
    await t.act(t.p1, "end", busy.callId);
    expect((await t.act(t.p1)).body.call).toMatchObject({ callId: a.callId, fromText: true, note: NOTE });
  });

  it("expires after 5 minutes", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    await texted(t);
    await t.pass(5 * 60_000);
    expect((await t.post("link", { code: t.link() })).status).toBe(410);
    expect(t.queueDump()).not.toContain(NOTE);
  });

  it("is retried, then given up with the number deleted, without logging the provider's error", async () => {
    const log = vi.spyOn(console, "error");
    const t = await setup();
    t.sms.throws = true;
    await t.shift(t.p1, "in");
    await texted(t);
    await t.pass(30_000);
    await t.pass(30_000);
    expect(t.queueDump()).not.toContain("sealedNumber");
    expect(t.sent).toHaveLength(0);
    expect(log).not.toHaveBeenCalled();
  });

  it("sets no alarm in the past while a retry waits for someone on shift", async () => {
    const t = await setup();
    t.sms.accept = false;
    await t.shift(t.p1, "in");
    await texted(t);
    await t.shift(t.p1, "out");
    t.queues.at(COMPANY).storage.alarmAt = null;
    await t.pass(31_000);
    expect(t.alarmAt()).toBeNull();
  });

  it("drops the number when the caller cancels or the place lapses", async () => {
    const t = await setup({ settings: { hours: { days: "1111100", from: "0800", to: "0910", zone: "UTC" } } });
    const { a } = await texted(t);
    await t.post("leave", { ticket: a.ticket });
    expect(t.queueDump()).not.toContain("sealedNumber");
    await texted(t);
    await t.pass(10 * 60_000);
    expect(t.queueDump()).not.toContain("sealedNumber");
  });

  it("takes only a number it serves and a note that can be sealed text", async () => {
    const t = await setup();
    const a = await t.join();
    const ask = (number: string, note?: string) => t.post("alert", { ticket: a.ticket, number, note }).then((r) => r.body.error);
    expect(await ask("612345678")).toBe("bad-number");
    expect(await ask(NUMBER, "my policy was cancelled")).toBe("bad-note");
  });

  it("texts any country, with a smaller daily allowance for numbers abroad", async () => {
    const t = await setup({ vars: { DESK_SMS_ABROAD_DAILY_MAX: "1" } });
    const ask = async (number: string) => {
      const a = await t.join();
      return (await t.post("alert", { ticket: a.ticket, number })).status;
    };
    expect(await ask("+33612345678")).toBe(200);
    expect(await ask("+447700900123")).toBe(429);
    expect(await ask(NUMBER)).toBe(200);
  });

  it("limits texts per number, keeping only a keyed hash, erased a day later", async () => {
    const t = await setup();
    const answers = [];
    for (let i = 0; i < 4; i++) answers.push((await texted(t)).r.status);
    expect(answers).toEqual([200, 200, 200, 429]);
    const entry = [...t.limits.objects].find(([name]) => name.startsWith("sms-number:"))!;
    expect(entry[0]).not.toContain(NUMBER.slice(1));
    expect(entry[1].storage.alarmAt).toBe(t.at() + 86_400_000);
    await (entry[1].object as DeskLimit).alarm();
    expect(entry[1].storage.data.size).toBe(0);
  });

  it("keeps the place of a caller the day's texts ran out for", async () => {
    const t = await setup({ vars: { DESK_SMS_DAILY_MAX: "1" } });
    await t.shift(t.p1, "in");
    await texted(t);
    await texted(t);
    expect(t.sent).toHaveLength(1);
    await t.pass(3 * 60 * 60_000);
    expect(t.queueDump()).toContain("sealedNumber");
  });

  it("is not offered without a provider", async () => {
    const t = await setup({ noProvider: true });
    const { a, r } = await texted(t);
    expect(r.body).toEqual({ error: "alerts-off" });
    expect((await t.status(a.ticket)).body.alerts).toBe(false);
  });
});

it("limits joins from one address", async () => {
  const t = await setup();
  for (let i = 0; i < 60; i++) await t.post("join");
  expect((await t.post("join")).body).toEqual({ error: "slow-down" });
  expect((await t.enter("10.0.0.2")).status).toBe(200);
});

describe("the published page", () => {
  it("serves what the org signed, with a piece of work to do", async () => {
    const t = await setup();
    const r = await t.post("page");
    expect(r.body).toMatchObject({ account: COMPANY, displayName: "Acme Assurance", open: true, alerts: true, content: BODY });
    expect(r.body.challenge).toContain(`|${ORG}|`);
  });

  it("is 404 until published, and applies a newer version within the cache time", async () => {
    const t = await setup({ unpublished: true });
    expect((await t.post("page")).status).toBe(404);
    expect((await t.publish(1)).status).toBe(200);
    expect((await t.post("page")).body.content).toBeNull();
    expect((await t.publish(1)).status).toBe(409);
    expect((await t.publish(2, { displayName: "Acme" })).status).toBe(200);
    expect((await t.post("page")).body.displayName).toBe("Acme Assurance");
    await t.pass(30_000);
    expect((await t.post("page")).body.displayName).toBe("Acme");
  });

  it("refuses an index signed by an outsider, changed content and an older version", async () => {
    const t = await setup();
    const { adminKey } = await import("./harness.js");
    expect((await t.publish(2, {}, adminKey("X outsider"))).status).toBe(403);
    expect((await t.publishContent(BODY, 1)).status).toBe(409);
    expect((await t.publishContent({ ...BODY, bio: "<b>" }, 2, adminKey("X outsider"))).status).toBe(403);
    expect((await t.publishContent({ ...BODY, script: "x" } as never, 2)).status).toBe(400);
  });

  it("leaves the content out once its signer is no longer an editor", async () => {
    const t = await setup();
    const stored = await t.orgs.getObject(ORG, "page-content", "content");
    const bad = JSON.parse(stored!.bodyJson);
    bad.approvals[0].seatId = "ee".repeat(16);
    await t.orgs.putObject(ORG, { ...stored!, bodyJson: JSON.stringify(bad) }, true);
    expect((await t.post("page")).body).toMatchObject({ displayName: "Acme Assurance", content: null });
  });

  it("lets callers join only in the page's hours", async () => {
    // 2026-12-01 09:00 UTC is a Tuesday.
    const t = await setup({ settings: { hours: { days: "1111100", from: "1000", to: "1700", zone: "UTC" } } });
    expect((await t.enter()).body).toEqual({ error: "closed" });
    await t.pass(2 * 3_600_000);
    expect((await t.enter()).status).toBe(200);
  });

  it("takes each piece of work once", async () => {
    const t = await setup();
    const work = await t.work();
    expect((await t.post("join", { ...work, nonce: "x" })).body).toEqual({ error: "bad-pow" });
    expect((await t.post("join", work)).status).toBe(200);
    expect((await t.post("join", work)).body).toEqual({ error: "bad-pow" });
  });

  it("carries a note only the desk can open", async () => {
    const { sealDeskNote } = await import("@flagship/protocol");
    const t = await setup();
    await t.shift(t.p1, "in");
    const busy = await t.join();
    await t.act(t.p1, "answer", busy.callId);
    const a = await t.join();
    const note = Buffer.from(sealDeskNote(INBOX.publicKey, COMPANY, a.callId, "my claim", t.at())).toString("base64url");
    expect((await t.post("alert", { ticket: a.ticket, number: NUMBER, note })).status).toBe(200);
    await t.post("link", { code: t.link() });
    await t.act(t.p1, "end", busy.callId);
    const got = (await t.act(t.p1)).body.call.note as string;
    expect(openDeskNote(INBOX.secretKey, COMPANY, a.callId, Buffer.from(got, "base64url"))).toBe("my claim");
  });
});

describe("waiting and closing", () => {
  // 2026-12-01 09:00 UTC is a Tuesday: open until 17:00.
  const hours = { days: "1111100", from: "0800", to: "1700", zone: "UTC" };

  it("never removes a caller for waiting long", async () => {
    const t = await setup();
    const a = await t.join();
    const { a: b } = await texted(t);
    for (let i = 0; i < 68; i++) {
      await t.pass(80_000);
      expect((await t.status(a.ticket)).body.state).toBe("holding");
    }
    expect(t.queueDump()).toContain(b.callId);
  });

  it("tells everyone still waiting when the company closes, by text those who asked", async () => {
    const t = await setup({ settings: { hours } });
    const a = await t.join();
    await texted(t);
    expect(t.alarmAt()).toBeLessThanOrEqual(t.at() + 90_000);
    await t.pass(8 * 60 * 60_000);
    expect(t.sent).toHaveLength(1);
    expect(t.sent[0]).toMatchObject({ to: NUMBER, text: expect.stringContaining("a fermé") });
    expect(t.queueDump()).not.toContain("sealedNumber");
    expect((await t.status(a.ticket)).body).toEqual({ error: "closed" });
    expect((await t.enter()).body).toEqual({ error: "closed" });
  });
});

describe("the Enterprise plan", () => {
  it("is needed to publish and to take calls", async () => {
    const t = await setup({ enterprise: false, unpublished: true });
    expect((await t.publish(1)).body).toMatchObject({ code: "org-enterprise-required" });
    expect((await t.publishContent(BODY, 1)).body).toMatchObject({ code: "org-enterprise-required" });
    expect((await t.shift(t.p1, "in")).status).toBe(404);
  });

  it("ending it makes the page unavailable, clocks no one in and ends the line", async () => {
    const t = await setup();
    await t.shift(t.p1, "in");
    await t.shift(t.p2, "in");
    const a = await t.join();
    await t.orgs.setEnterpriseUntil(ORG, t.at(), t.at());
    await t.pass(31_000);
    expect((await t.post("page")).body).toMatchObject({ available: false, open: false });
    expect((await t.status(a.ticket)).body).toEqual({ error: "calls-unavailable" });
    expect((await t.enter()).body).toEqual({ error: "calls-unavailable" });
    expect((await t.shift(t.p1, "in")).body).toEqual({ error: "not-a-desk" });
  });
});
