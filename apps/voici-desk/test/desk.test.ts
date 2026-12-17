import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalDeskQueueAction, canonicalDeskShift, type DeskQueueActionName } from "@flagship/protocol";
import { D1Storage } from "@flagship/storage";
import { afterEach, describe, expect, it, vi } from "vitest";
import { deskAuthority } from "../../com/src/deskAuthority.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import type { Env, Namespace } from "../src/env.js";
import worker, { DeskLimit, DeskQueue } from "../src/index.js";

const ORG = "a".repeat(32);
const COMPANY = "acme";
const NUMBER = "+237612345678";
const NOTE = "A".repeat(1600);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

class MapStorage {
  data = new Map<string, unknown>();
  alarmAt: number | null = null;
  async list<T>() {
    return new Map([...this.data].map(([k, v]) => [k, structuredClone(v) as T]));
  }
  async get<T>(k: string) {
    return structuredClone(this.data.get(k)) as T | undefined;
  }
  async put<T>(k: string, v: T) {
    this.data.set(k, structuredClone(v));
  }
  async delete(k: string) {
    return this.data.delete(k);
  }
  async setAlarm(at: number) {
    this.alarmAt = at;
  }
  async deleteAll() {
    this.data.clear();
  }
}

function namespace<T extends { fetch(r: Request): Promise<Response> }>(make: (s: MapStorage) => T) {
  const objects = new Map<string, { object: T; storage: MapStorage }>();
  const at = (name: string) => {
    let o = objects.get(name);
    if (!o) {
      const storage = new MapStorage();
      objects.set(name, (o = { storage, object: make(storage) }));
    }
    return o;
  };
  const ns: Namespace = { idFromName: (n) => n, get: (id: never) => at(id as string).object };
  return { ns, objects, at };
}

async function setup(opts: { maxWaitMin?: number; maxQueue?: number; smsDailyMax?: number; noProvider?: boolean } = {}) {
  let now = 1_800_000_000_000;
  const clock = () => now;
  vi.spyOn(Date, "now").mockImplementation(clock);

  const comDb = createSqliteD1();
  const orgs = new D1Storage(comDb).orgs;
  await orgs.createOrg({ orgId: ORG, name: COMPANY, genesisHash: "0".repeat(64), planTier: "free", seatLimit: null, paidUntil: null, createdAt: now } as never);
  const phones = [1, 2].map((n) => ({ desk: String(n).repeat(16), repId: String(n).repeat(32), seed: new Uint8Array(32).fill(n), counter: 0 }));
  for (const p of phones) {
    const record = { orgId: ORG, account: COMPANY, desk: p.desk, repId: p.repId, deskPub: hex(ed25519.getPublicKey(p.seed)), name: `Rep ${p.desk[0]}`, expiresAt: now + 1e10 };
    await orgs.putObject(ORG, { kind: "desk", key: p.desk, bodyJson: JSON.stringify({ record, approvals: [] }), issuedAt: now, storedAt: now });
  }

  const db = createSqliteD1(undefined, () => false);
  db.raw.exec(readFileSync(new URL("../migrations/0001_desk.sql", import.meta.url), "utf8"));
  db.raw.exec(`INSERT INTO desk_pages (account, display_name, max_wait_min, max_queue, sms_daily_max) VALUES ('${COMPANY}', 'Acme Assurance', ${opts.maxWaitMin ?? 60}, ${opts.maxQueue ?? 50}, ${opts.smsDailyMax ?? 200})`);

  const sent: { to: string; text: string }[] = [];
  const sms = { accept: true, throws: false };
  const env = {
    DB: db,
    COM: { fetch: (r: Request) => deskAuthority.fetch(r, { DB: comDb }) },
    SERVICES_APEX: "flagship.services",
    SMS_PREFIXES: "+237",
    SMS_HASH_KEY: "hash-key",
    SMS_NUMBER_KEY: "number-key",
    ...(opts.noProvider ? {} : {
      SMS: {
        send: async (m: { to: string; text: string }) => {
          if (sms.throws) throw new Error(`cannot reach ${m.to}`);
          if (sms.accept) sent.push(m);
          return { accepted: sms.accept };
        },
      },
    }),
  } as unknown as Env;
  const queues = namespace((s) => new DeskQueue({ storage: s }, env, clock));
  const limits = namespace((s) => new DeskLimit({ storage: s }, undefined, clock));
  env.QUEUE = queues.ns;
  env.LIMITS = limits.ns;

  const post = async (op: string, body: unknown = {}, ip = "10.0.0.1", company = COMPANY) => {
    const r = await worker.fetch(new Request(`https://voi.ci/api/desk/${company}/${op}`, { method: "POST", body: JSON.stringify(body), headers: { "cf-connecting-ip": ip } }), env);
    return { status: r.status, body: (await r.json()) as Record<string, any> };
  };
  const [p1, p2] = phones;
  type Phone = (typeof phones)[number];
  const sign = (seed: Uint8Array, m: Uint8Array) => hex(ed25519.sign(m, seed));
  const shift = (p: Phone, dir: "in" | "out", counter = ++p.counter) => {
    const s = { orgId: ORG, repId: p.repId, desk: p.desk, dir, counter, at: now };
    return post("shift", { ...s, signature: sign(p.seed, canonicalDeskShift(s)) });
  };
  const act = (p: Phone, action: DeskQueueActionName = "poll", callId = "") => {
    const a = { account: COMPANY, desk: p.desk, action, callId, issuedAt: now };
    return post("desk", { ...a, signature: sign(p.seed, canonicalDeskQueueAction(a)) });
  };
  const join = async () => (await post("join")).body as { ticket: string; callId: string; ahead: number; state: string };
  const status = (ticket: string) => post("status", { ticket });
  const pass = async (ms: number) => {
    now += ms;
    await (queues.at(COMPANY).object as DeskQueue).alarm();
  };
  const queueDump = () => JSON.stringify([...queues.at(COMPANY).storage.data]);
  const rows = (sql: string) => db.prepare(sql).all().then((r) => r.results as Record<string, unknown>[]);
  const link = () => /voi\.ci\/acme#([\w-]+)/.exec(sent.at(-1)!.text)![1]!;
  const alarmAt = () => queues.at(COMPANY).storage.alarmAt;
  return { alarmAt, env, comDb, orgs, post, p1: p1!, p2: p2!, shift, act, join, status, pass, sent, sms, queueDump, rows, link, limits, at: () => now };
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

  it("refuses past the queue's length, and a company with no desk", async () => {
    const t = await setup({ maxQueue: 1 });
    await t.join();
    expect((await t.post("join")).body).toEqual({ error: "queue-full" });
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

describe("the text", () => {
  const texted = async (t: Awaited<ReturnType<typeof setup>>) => {
    const a = await t.join();
    const r = await t.post("alert", { ticket: a.ticket, number: NUMBER, note: NOTE, language: "fr" });
    return { a, r };
  };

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
    await t.pass(31_000);
    expect(t.alarmAt()).toBeGreaterThan(t.at() + 60_000);
  });

  it("drops the number when the caller cancels or the place lapses", async () => {
    const t = await setup({ maxWaitMin: 10 });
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
    expect(await ask("+33612345678")).toBe("country-not-served");
    expect(await ask(NUMBER, "my policy was cancelled")).toBe("bad-note");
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

  it("stops at the company's daily cap", async () => {
    const t = await setup({ smsDailyMax: 1 });
    await t.shift(t.p1, "in");
    await texted(t);
    await texted(t);
    expect(t.sent).toHaveLength(1);
  });

  it("is not offered without a provider", async () => {
    const t = await setup({ noProvider: true });
    const { a, r } = await texted(t);
    expect(r.body).toEqual({ error: "alerts-off" });
    expect((await t.status(a.ticket)).body.alerts).toBe(false);
  });
});

it("limits joins from one address", async () => {
  const t = await setup({ maxQueue: 100 });
  for (let i = 0; i < 60; i++) await t.post("join");
  expect((await t.post("join")).body).toEqual({ error: "slow-down" });
  expect((await t.post("join", {}, "10.0.0.2")).status).toBe(200);
});
