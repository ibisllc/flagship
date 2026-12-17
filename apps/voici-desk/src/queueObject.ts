/**
 * The Durable Object holding one company's queue. Every change is load, apply, `step`, save under one lock; texts and
 * D1 rows are sent after the save.
 */
import {
  canonicalDeskCallAnswer,
  canonicalDeskCallOffer,
  canonicalDeskQueueAction,
  canonicalDeskShift,
  checkVoiciCallPowChallenge,
  checkVoiciCallSdp,
  ed25519VerifyHex,
  ORG_SMS_DEFAULT_COUNTRY,
  issueVoiciCallPow,
  voiciCallPowSolves,
  voiciCallHoursAllow,
  VOICI_CALL_POW_TTL_MS,
  type DeskQueueActionName,
} from "@flagship/protocol";
import { alertsAvailable, limits, loadPage, refuse, withinBudget, type Env, type Page } from "./env.js";
import { LINK_MS, SMS_ATTEMPTS, SMS_RETRY_MS, ahead, clockOut, close, nextWake, step, unring, type Desk, type Effect, type Entry, type QueueState } from "./queue.js";
import { keyedHash, openNumber, randomCode, randomHex, sealNumber, sha256Hex } from "./secrets.js";
import { closedText, smsLanguage, turnText } from "./sms.js";

export interface ObjectState {
  storage: {
    list<T>(options?: { prefix?: string }): Promise<Map<string, T>>;
    get<T>(key: string): Promise<T | undefined>;
    put<T>(key: string, value: T): Promise<void>;
    delete(key: string): Promise<unknown>;
    setAlarm(at: number): Promise<void>;
  };
}

/** An X-Wing ciphertext plus a tag is the least a sealed note can be: short plain text is refused. */
export const NOTE_MIN_CHARS = 1500;
export const NOTE_MAX_CHARS = 8000;
const SKEW_MS = 5 * 60_000;
/** How long the published page is reused before `.com` is asked (and the content's signer checked) again. */
export const PAGE_CACHE_MS = 30_000;
/** How often a queue with opening hours looks whether the company has closed. */
export const CLOSING_CHECK_MS = 60_000;
/** When the day's texts are used up, a waiting caller keeps their place and is tried again later. */
export const SMS_CAPPED_RETRY_MS = 15 * 60_000;
const E164 = /^\+[1-9]\d{6,14}$/;

interface DeskRecord {
  orgId: string;
  desk: string;
  repId: string;
  deskPub: string;
  name: string;
  /** The page's inbox seed sealed to this phone by an admin. */
  inboxKey?: string;
}

type Body = Record<string, unknown>;

/** The answer's signature, over the offer this queue holds, under the phone's recorded key. */
function signedByDesk(account: string, desk: string, e: Entry, a: Entry["answer"], deskPub: string): boolean {
  if (!a || typeof a !== "object" || typeof a.signature !== "string" || checkVoiciCallSdp(a.answerSdp) !== null) return false;
  try {
    const offer = canonicalDeskCallOffer({ account, callId: e.id, ...e.offer! });
    return ed25519VerifyHex(a.signature, canonicalDeskCallAnswer({ ...a, account, desk, callId: e.id }, offer), deskPub);
  } catch {
    return false;
  }
}

export class DeskQueue {
  private tail: Promise<unknown> = Promise.resolve();
  private cached: { page: Page; at: number } | null = null;

  private async page(account: string): Promise<Page | null> {
    const now = this.now();
    if (!this.cached || now - this.cached.at >= PAGE_CACHE_MS) {
      const page = await loadPage(this.env, account, now);
      this.cached = page ? { page, at: now } : null;
    }
    return this.cached && { ...this.cached.page, open: this.cached.page.available && voiciCallHoursAllow(this.cached.page.hours, now) };
  }

  constructor(private readonly ctx: ObjectState, private readonly env: Env, private readonly now: () => number = Date.now) {}

  async fetch(request: Request): Promise<Response> {
    const [, account, op] = new URL(request.url).pathname.split("/");
    const body = (await request.json().catch(() => null)) as Body | null;
    const page = await this.page(account!);
    if (!page) return refuse(404, "no-desk-here");
    if (!body) return refuse(400, "malformed");
    await this.ctx.storage.put("account", account!);
    switch (op) {
      case "page": return this.publicPage(page);
      case "join": return this.join(page, body);
      case "status": return this.status(page, body);
      case "alert": return this.alert(page, body);
      case "leave": return this.leave(page, body);
      case "offer": return this.offer(page, body);
      case "link": return this.link(page, body);
      case "shift": return this.shift(page, body);
      case "desk": return this.desk(page, body);
      default: return refuse(404, "no-such-route");
    }
  }

  async alarm(): Promise<void> {
    const account = await this.ctx.storage.get<string>("account");
    const page = account ? await this.page(account) : null;
    if (page) await this.change(page, () => null);
  }

  /** Runs `apply` on the queue, then `step`, and saves what changed. */
  private async change<T>(page: Page, apply: (s: QueueState, now: number, fx: Effect[]) => T | Promise<T>): Promise<T> {
    const run = this.tail.then(async () => {
      const now = this.now();
      const stored = await this.ctx.storage.list<Entry | Desk | string>();
      const before = new Map([...stored].map(([k, v]) => [k, JSON.stringify(v)]));
      const s: QueueState = { entries: new Map(), desks: new Map() };
      for (const [k, v] of stored) {
        if (k.startsWith("e:")) s.entries.set(k.slice(2), structuredClone(v) as Entry);
        if (k.startsWith("d:")) s.desks.set(k.slice(2), structuredClone(v) as Desk);
      }
      const fx: Effect[] = [];
      if (!page.open) close(s, now, fx);
      // Deadlines first, so `apply` never acts on a lapsed entry; then again for what it changed.
      fx.push(...step(s, now));
      const result = await apply(s, now, fx);
      fx.push(...step(s, now));
      const after = new Map<string, Entry | Desk>();
      for (const [k, v] of s.entries) after.set(`e:${k}`, v);
      for (const [k, v] of s.desks) after.set(`d:${k}`, v);
      for (const [k, v] of after) if (before.get(k) !== JSON.stringify(v)) await this.ctx.storage.put(k, v);
      for (const k of before.keys()) if (/^[ed]:/.test(k) && !after.has(k)) await this.ctx.storage.delete(k);
      let wake = nextWake(s, now);
      const waiting = page.open && page.hours && [...s.entries.values()].some((e) => e.state !== "answered" && e.alert?.expiresAt === undefined);
      if (waiting) wake = Math.min(wake ?? Infinity, now + CLOSING_CHECK_MS);
      if (wake !== null) await this.ctx.storage.setAlarm(wake);
      return { result, fx };
    });
    this.tail = run.catch(() => undefined);
    const { result, fx } = await run;
    for (const e of fx) await this.perform(page, e);
    return result;
  }

  private async perform(page: Page, e: Effect): Promise<void> {
    const db = this.env.DB;
    if (e.type === "ring") {
      // Best effort: a phone that is polling rings without the push.
      await this.env.COM.fetch(new Request("https://com/desk/ring", { method: "POST", body: JSON.stringify({ account: page.account, desk: e.desk }) })).catch(() => undefined);
    } else if (e.type === "ring-ended") {
      await db
        .prepare("INSERT INTO desk_calls (account, call_id, desk, rung_at, outcome, answered_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
        .bind(page.account, e.callId, e.desk, e.rungAt, e.outcome, e.outcome === "answered" ? this.now() : null)
        .run();
    } else if (e.type === "call-ended") {
      await db.prepare("UPDATE desk_calls SET ended_at = ?3 WHERE account = ?1 AND call_id = ?2 AND outcome = 'answered'").bind(page.account, e.callId, e.at).run();
    } else if (e.type === "shift-ended") {
      await db
        .prepare("INSERT INTO desk_shifts (account, desk, rep_id, dir, received_at, ended_by) VALUES (?1, ?2, ?3, 'out', ?4, ?5)")
        .bind(page.account, e.desk, e.repId, this.now(), e.by)
        .run();
    } else if (e.type === "closed-text") {
      await this.sendClosedText(page, e);
    } else {
      await this.sendText(page, e.callId);
    }
  }

  private async textAllowed(page: Page): Promise<boolean> {
    return withinBudget(this.env, `sms-page:${page.account}`, limits(this.env).smsDaily, 86_400);
  }

  /** Sent once and not retried: the place is already gone, and the number with it. */
  private async sendClosedText(page: Page, e: Extract<Effect, { type: "closed-text" }>): Promise<void> {
    if (!alertsAvailable(this.env) || !(await this.textAllowed(page))) return;
    try {
      const to = await openNumber(this.env.SMS_NUMBER_KEY!, `${page.account}|${e.callId}`, e.sealedNumber);
      await this.env.SMS!.send({ to, text: closedText(e.language, page.displayName, `https://voi.ci/${page.account}`) });
    } catch {
      // Not logged: a provider's error may repeat the number.
    }
  }

  private async sendText(page: Page, callId: string): Promise<void> {
    if (!alertsAvailable(this.env)) return;
    const entry = await this.ctx.storage.get<Entry>(`e:${callId}`);
    const alert = entry?.alert;
    if (!alert?.sealedNumber) return;
    if (!(await this.textAllowed(page))) {
      await this.change(page, (s, now) => {
        const a = s.entries.get(callId)?.alert;
        if (!a) return;
        delete a.sendingAt;
        a.retryAt = now + SMS_CAPPED_RETRY_MS;
      });
      return;
    }
    const code = randomCode();
    let accepted = false;
    {
      try {
        const to = await openNumber(this.env.SMS_NUMBER_KEY!, `${page.account}|${callId}`, alert.sealedNumber);
        const link = `https://voi.ci/${page.account}#${code}`;
        accepted = (await this.env.SMS!.send({ to, text: turnText(alert.language, page.displayName, link) })).accepted;
      } catch {
        // Not logged: a provider's error may repeat the number.
      }
    }
    const codeHash = await sha256Hex(code);
    await this.change(page, (s, now) => {
      const a = s.entries.get(callId)?.alert;
      if (!a) return;
      delete a.sendingAt;
      if (accepted) {
        delete a.sealedNumber;
        delete a.retryAt;
        a.codeHash = codeHash;
        a.expiresAt = now + LINK_MS;
      } else if (++a.attempts >= SMS_ATTEMPTS) {
        s.entries.delete(callId);
      } else {
        a.retryAt = now + SMS_RETRY_MS;
      }
    });
  }

  private async byTicket(s: QueueState, ticketHash: string): Promise<Entry | undefined> {
    return [...s.entries.values()].find((e) => e.ticketHash === ticketHash);
  }

  private async view(s: QueueState, e: Entry) {
    const base = { callId: e.id, alerts: alertsAvailable(this.env) };
    if (e.state === "answered") return { ...base, state: "answered" as const, desk: e.desk!, ...(e.answer ? { answer: e.answer } : {}) };
    if (e.state === "away") return { ...base, state: "texting" };
    return { ...base, state: "holding", ahead: ahead(s, e.id), staffed: s.desks.size > 0 };
  }

  private newEntry(s: QueueState, now: number, ticketHash: string): Entry {
    const order = Math.max(now, ...[...s.entries.values()].map((e) => e.order + 1));
    const e: Entry = { id: randomHex(), order, joinedAt: now, ticketHash, seenAt: now, state: "waiting", tried: {} };
    s.entries.set(e.id, e);
    return e;
  }

  private async powSecret(): Promise<Uint8Array> {
    const h = await keyedHash(this.env.SMS_HASH_KEY!, "desk-pow");
    return Uint8Array.from(h.match(/../g)!, (x) => parseInt(x, 16));
  }

  /** What anyone may see, with a fresh piece of work to do before joining. */
  private async publicPage(page: Page): Promise<Response> {
    const challenge = issueVoiciCallPow({ pageId: page.orgId, issuedAt: this.now(), bits: page.powBits, rand: randomHex() }, await this.powSecret());
    const { account, displayName, inboxPubHex, hours, open, available, content } = page;
    const smsCountry = page.smsCountry ?? ORG_SMS_DEFAULT_COUNTRY;
    return Response.json({ account, displayName, inboxPubHex, hours, open, available, content, alerts: alertsAvailable(this.env), smsCountry, challenge });
  }

  /** The work is real, ours, recent and not used before. */
  private async spendWork(page: Page, challenge: unknown, nonce: unknown): Promise<boolean> {
    if (typeof challenge !== "string" || typeof nonce !== "string" || !voiciCallPowSolves(challenge, nonce)) return false;
    const now = this.now();
    if (checkVoiciCallPowChallenge(challenge, { secret: await this.powSecret(), pageId: page.orgId, now }) !== "ok") return false;
    const key = `p:${await sha256Hex(challenge)}`;
    const run = this.tail.then(async () => {
      if (await this.ctx.storage.get<number>(key)) return false;
      for (const [k, until] of await this.ctx.storage.list<number>({ prefix: "p:" })) if (k.startsWith("p:") && until < now) await this.ctx.storage.delete(k);
      await this.ctx.storage.put(key, now + VOICI_CALL_POW_TTL_MS + 60_000);
      return true;
    });
    this.tail = run.catch(() => undefined);
    return run;
  }

  private async join(page: Page, body: Body): Promise<Response> {
    if (!page.available) return refuse(409, "calls-unavailable");
    if (!page.open) return refuse(409, "closed");
    if (!(await this.spendWork(page, body.challenge, body.nonce))) return refuse(403, "bad-pow");
    const ticket = randomCode();
    const hash = await sha256Hex(ticket);
    const out = await this.change(page, (s, now) => {
      if ([...s.entries.values()].filter((e) => e.state !== "answered").length >= limits(this.env).line) return null;
      return this.newEntry(s, now, hash).id;
    });
    if (!out) return refuse(429, "queue-full");
    const view = await this.change(page, async (s) => {
      const e = s.entries.get(out);
      return e ? this.view(s, e) : null;
    });
    return Response.json({ ticket, ...view });
  }

  private async status(page: Page, body: Body): Promise<Response> {
    if (typeof body.ticket !== "string") return refuse(400, "malformed");
    const hash = await sha256Hex(body.ticket);
    const view = await this.change(page, async (s, now) => {
      const e = await this.byTicket(s, hash);
      if (!e) return null;
      e.seenAt = now;
      return this.view(s, e);
    });
    if (!view) return refuse(410, !page.available ? "calls-unavailable" : page.open ? "place-lost" : "closed");
    if (view.state !== "answered") return Response.json(view);
    const desk = await this.liveDesk(page.account, (view as unknown as { desk: string }).desk);
    if (!desk) return refuse(410, "place-lost");
    return Response.json({
      ...view,
      desk: { name: desk.name, deskPub: desk.deskPub, host: `${desk.desk}.desk.${page.account}.${this.env.SERVICES_APEX}` },
    });
  }

  private async alert(page: Page, body: Body): Promise<Response> {
    if (!alertsAvailable(this.env)) return refuse(503, "alerts-off");
    if (!page.open) return refuse(409, page.available ? "closed" : "calls-unavailable");
    const { ticket, number, note } = body;
    if (typeof ticket !== "string" || typeof number !== "string" || !E164.test(number)) return refuse(400, "bad-number");
    if (note !== undefined && (typeof note !== "string" || note.length < NOTE_MIN_CHARS || note.length > NOTE_MAX_CHARS || !/^[A-Za-z0-9_-]+$/.test(note))) {
      return refuse(400, "bad-note");
    }
    const hash = await sha256Hex(ticket);
    const found = await this.change(page, async (s) => (await this.byTicket(s, hash))?.id);
    if (!found) return refuse(410, "place-lost");
    if (!(await withinBudget(this.env, `sms-number:${await keyedHash(this.env.SMS_HASH_KEY!, number)}`, 3, 86_400))) return refuse(429, "too-many-texts");
    // Any country is served (a traveller can reach a company), but numbers abroad share a smaller daily allowance.
    if (!number.startsWith(page.smsCountry ?? ORG_SMS_DEFAULT_COUNTRY) && !(await withinBudget(this.env, `sms-abroad:${page.account}`, limits(this.env).smsAbroadDaily, 86_400))) {
      return refuse(429, "abroad-texts-full");
    }
    const sealed = await sealNumber(this.env.SMS_NUMBER_KEY!, `${page.account}|${found}`, number);
    const kept = await this.change(page, (s, _now, fx) => {
      const e = s.entries.get(found);
      if (!e || e.state === "answered") return false;
      if (e.state === "ringing") fx.push({ type: "ring-ended", callId: e.id, desk: e.desk!, rungAt: e.since!, outcome: "declined" });
      e.state = "away";
      delete e.desk;
      delete e.since;
      e.alert = { sealedNumber: sealed, language: smsLanguage(body.language), attempts: 0 };
      if (note !== undefined) e.note = note as string;
      return true;
    });
    return kept ? Response.json({ state: "texting" }) : refuse(410, "place-lost");
  }

  /** What the answering phone needs to set the call up. One per place in line. */
  private async offer(page: Page, body: Body): Promise<Response> {
    const { ticket, callerXwingPub, offerSdp, issuedAt } = body as { ticket?: string; callerXwingPub?: string; offerSdp?: string; issuedAt?: number };
    if (typeof ticket !== "string" || checkVoiciCallSdp(offerSdp) !== null) return refuse(400, "bad-offer");
    const hash = await sha256Hex(ticket);
    const id = await this.change(page, async (s) => (await this.byTicket(s, hash))?.id);
    if (!id) return refuse(410, "place-lost");
    try {
      canonicalDeskCallOffer({ account: page.account, callId: id, callerXwingPub: callerXwingPub!, offerSdp: offerSdp!, issuedAt: issuedAt! });
    } catch {
      return refuse(400, "bad-offer");
    }
    if (Math.abs(this.now() - issuedAt!) > SKEW_MS) return refuse(403, "stale");
    const kept = await this.change(page, (s) => {
      const e = s.entries.get(id);
      if (!e || e.state === "answered") return false;
      e.offer = { callerXwingPub: callerXwingPub!, offerSdp: offerSdp!, issuedAt: issuedAt! };
      return true;
    });
    return kept ? Response.json({ offered: true }) : refuse(409, "already-answered");
  }

  private async leave(page: Page, body: Body): Promise<Response> {
    if (typeof body.ticket !== "string") return refuse(400, "malformed");
    const hash = await sha256Hex(body.ticket);
    await this.change(page, async (s, now, fx) => {
      const e = await this.byTicket(s, hash);
      if (!e) return;
      if (e.state === "ringing") fx.push({ type: "ring-ended", callId: e.id, desk: e.desk!, rungAt: e.since!, outcome: "missed" });
      if (e.state === "answered") fx.push({ type: "call-ended", callId: e.id, at: now });
      s.entries.delete(e.id);
    });
    return Response.json({ left: true });
  }

  /** The text's link: single use, and the holder goes to the head. */
  private async link(page: Page, body: Body): Promise<Response> {
    if (typeof body.code !== "string") return refuse(400, "malformed");
    if (!page.open) return refuse(409, page.available ? "closed" : "calls-unavailable");
    const codeHash = await sha256Hex(body.code);
    const ticket = randomCode();
    const hash = await sha256Hex(ticket);
    const id = await this.change(page, (s, now) => {
      const e = [...s.entries.values()].find((x) => x.alert?.codeHash === codeHash);
      if (!e) return null;
      delete e.alert;
      Object.assign(e, { state: "waiting", head: true, ticketHash: hash, seenAt: now, joinedAt: now });
      return e.id;
    });
    if (!id) return refuse(410, "link-expired");
    const view = await this.change(page, async (s) => {
      const e = s.entries.get(id);
      return e ? this.view(s, e) : null;
    });
    return Response.json({ ticket, ...view });
  }

  private async liveDesk(account: string, desk: string): Promise<DeskRecord | null> {
    const r = await this.env.COM.fetch(new Request("https://com/desk/live", { method: "POST", body: JSON.stringify({ account, desk }) }));
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`desk authority answered ${r.status}`);
    return (await r.json()) as DeskRecord;
  }

  private async shift(page: Page, body: Body): Promise<Response> {
    const { desk, dir, counter, at, signature } = body as { desk?: string; dir?: "in" | "out"; counter?: number; at?: number; signature?: string };
    if (typeof desk !== "string" || typeof signature !== "string") return refuse(400, "malformed");
    const rec = await this.liveDesk(page.account, desk);
    if (!rec) {
      await this.change(page, (s, now, fx) => clockOut(s, desk, now, fx));
      return refuse(403, "not-a-desk");
    }
    let bytes: Uint8Array;
    try {
      bytes = canonicalDeskShift({ orgId: rec.orgId, repId: rec.repId, desk, dir: dir!, counter: counter!, at: at! });
    } catch {
      return refuse(400, "malformed");
    }
    if (!ed25519VerifyHex(signature, bytes, rec.deskPub)) return refuse(403, "bad-signature");
    // A clock-out made offline arrives late; a clock-in does not.
    if (dir === "in" && Math.abs(this.now() - at!) > SKEW_MS) return refuse(403, "stale");
    const last = await this.env.DB.prepare("SELECT MAX(counter) AS c FROM desk_shifts WHERE account = ?1 AND desk = ?2").bind(page.account, desk).first<{ c: number | null }>();
    if (counter! <= (last?.c ?? 0)) return refuse(409, "replayed");
    await this.env.DB
      .prepare("INSERT INTO desk_shifts (account, desk, rep_id, dir, counter, signed_at, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
      .bind(page.account, desk, rec.repId, dir, counter, at, this.now())
      .run();
    await this.change(page, (s, now, fx) => {
      if (dir === "out") return clockOut(s, desk, now, fx);
      if (!s.desks.has(desk)) s.desks.set(desk, { desk, repId: rec.repId, clockedInAt: now, lastCallAt: 0, misses: 0 });
    });
    return Response.json({ onShift: dir === "in" });
  }

  private async desk(page: Page, body: Body): Promise<Response> {
    const { desk, action, callId, issuedAt, signature } = body as { desk?: string; action?: DeskQueueActionName; callId?: string; issuedAt?: number; signature?: string };
    if (typeof desk !== "string" || typeof signature !== "string") return refuse(400, "malformed");
    const rec = await this.liveDesk(page.account, desk);
    if (!rec) {
      await this.change(page, (s, now, fx) => clockOut(s, desk, now, fx));
      return refuse(403, "not-a-desk");
    }
    let bytes: Uint8Array;
    try {
      bytes = canonicalDeskQueueAction({ account: page.account, desk, action: action!, callId: callId ?? "", issuedAt: issuedAt! });
    } catch {
      return refuse(400, "malformed");
    }
    if (!ed25519VerifyHex(signature, bytes, rec.deskPub)) return refuse(403, "bad-signature");
    if (Math.abs(this.now() - issuedAt!) > SKEW_MS) return refuse(403, "stale");
    const answer = body.answer as Entry["answer"] | undefined;
    const out = await this.change(page, (s, now, fx) => {
      if (!s.desks.has(desk)) return "off-shift" as const;
      const e = callId ? s.entries.get(callId) : undefined;
      if (action !== "poll" && e?.desk !== desk) return "not-yours" as const;
      if (action === "answer") {
        if (e!.state !== "ringing") return "not-yours" as const;
        if (e!.offer) {
          if (!signedByDesk(page.account, desk, e!, answer, rec.deskPub)) return "bad-answer" as const;
          const { xwingCiphertext, answerSdp, turnUser, turnSecret, issuedAt: at, signature: sig } = answer!;
          e!.answer = { xwingCiphertext, answerSdp, turnUser, turnSecret, issuedAt: at, signature: sig };
        }
        fx.push({ type: "ring-ended", callId: e!.id, desk, rungAt: e!.since!, outcome: "answered" });
        e!.state = "answered";
        e!.since = now;
        s.desks.get(desk)!.misses = 0;
      } else if (action === "decline") {
        if (e!.state !== "ringing") return "not-yours" as const;
        unring(s, e!, "declined", now, fx);
      } else if (action === "end") {
        if (e!.state !== "answered") return "not-yours" as const;
        fx.push({ type: "call-ended", callId: e!.id, at: now });
        s.entries.delete(e!.id);
      }
      return "ok" as const;
    });
    if (out === "off-shift") return refuse(409, "off-shift");
    if (out === "not-yours") return refuse(409, "not-yours");
    if (out === "bad-answer") return refuse(403, "bad-answer");
    // Ringing a phone by push is not built: a desk learns of its call by asking.
    const mine = await this.change(page, (s) => {
      const e = [...s.entries.values()].find((x) => x.desk === desk);
      return e && { callId: e.id, state: e.state as string, since: e.since!, fromText: !!e.head, ...(e.note ? { note: e.note } : {}), ...(e.offer ? { offer: e.offer } : {}) };
    });
    return Response.json({ call: mine ?? null, ...(rec.inboxKey ? { inboxKey: rec.inboxKey } : {}) });
  }
}
