/**
 * The waiting queue of one company, as plain data and time (docs/voici-helpdesk.md §4). A caller on hold is connected
 * to nothing: an entry here and a tune in their browser. Everything with a deadline happens in `step`.
 */

import type { DeskCallAnswer, DeskCallOffer } from "@flagship/protocol";

/** A holder whose page stops asking loses the place. */
export const HOLD_SILENCE_MS = 90_000;
export const RING_MS = 20_000;
export const MISSES_BEFORE_CLOCK_OUT = 2;
/** A phone that declined or missed a caller is not rung for them again before this. */
export const RERING_MS = 60_000;
export const LINK_MS = 5 * 60_000;
export const MAX_CALL_MS = 60 * 60_000;
export const MAX_SHIFT_MS = 12 * 60 * 60_000;
export const SMS_ATTEMPTS = 3;
export const SMS_RETRY_MS = 30_000;
/** A send that never reported back (the object was restarted) is tried again after this. */
export const SMS_STALE_MS = 60_000;

export interface Alert {
  /** The number, sealed to this Worker's own key; gone once the provider accepts the text. */
  sealedNumber?: string;
  language: string;
  attempts: number;
  sendingAt?: number;
  retryAt?: number;
  /** Set once the text is accepted. */
  codeHash?: string;
  expiresAt?: number;
}

export interface Entry {
  id: string;
  order: number;
  joinedAt: number;
  ticketHash: string | null;
  seenAt: number;
  /** away: left the page and waits for the text. */
  state: "waiting" | "ringing" | "answered" | "away";
  /** Came in through the text's link. */
  head?: boolean;
  /** Sealed to the desk by the caller's browser; this Worker cannot open it. */
  note?: string;
  alert?: Alert;
  /** The caller's call offer (deskCall.ts), and the answer of the phone that picked up. */
  offer?: Omit<DeskCallOffer, "account" | "callId">;
  answer?: Omit<DeskCallAnswer, "account" | "desk" | "callId"> & { signature: string };
  desk?: string;
  since?: number;
  /** desk -> when it last missed or declined this caller. */
  tried: Record<string, number>;
}

export interface Desk {
  desk: string;
  repId: string;
  clockedInAt: number;
  lastCallAt: number;
  misses: number;
}

export interface QueueState {
  entries: Map<string, Entry>;
  desks: Map<string, Desk>;
}

export type Effect =
  | { type: "text"; callId: string }
  | { type: "closed-text"; callId: string; sealedNumber: string; language: string }
  | { type: "ring"; desk: string }
  | { type: "ring-ended"; callId: string; desk: string; rungAt: number; outcome: "missed" | "declined" | "answered" }
  | { type: "call-ended"; callId: string; at: number }
  | { type: "shift-ended"; desk: string; repId: string; by: "missed-rings" | "shift-limit" };

/** Callers in the order they will be served: those who came through a link first. */
export const ordered = (s: QueueState): Entry[] =>
  [...s.entries.values()].filter((e) => e.state !== "answered").sort((a, b) => Number(!!b.head) - Number(!!a.head) || a.order - b.order);

/** How many people will be served before this caller. Those waiting for a text are not in anyone's way. */
export function ahead(s: QueueState, id: string): number {
  let n = 0;
  for (const e of ordered(s)) {
    if (e.id === id) return n;
    if (e.state !== "away") n++;
  }
  return n;
}

export const busyDesks = (s: QueueState): Set<string> =>
  new Set([...s.entries.values()].filter((e) => e.state === "ringing" || e.state === "answered").map((e) => e.desk!));

function release(e: Entry): void {
  e.state = "waiting";
  delete e.desk;
  delete e.since;
}

/** Ends a ring that was not answered. */
export function unring(s: QueueState, e: Entry, outcome: "missed" | "declined", now: number, fx: Effect[]): void {
  const id = e.desk!;
  fx.push({ type: "ring-ended", callId: e.id, desk: id, rungAt: e.since!, outcome });
  e.tried[id] = now;
  release(e);
  const d = s.desks.get(id);
  if (!d || outcome !== "missed") return;
  d.misses++;
  if (d.misses >= MISSES_BEFORE_CLOCK_OUT) {
    s.desks.delete(id);
    fx.push({ type: "shift-ended", desk: id, repId: d.repId, by: "missed-rings" });
  }
}

export function clockOut(s: QueueState, desk: string, now: number, fx: Effect[]): void {
  s.desks.delete(desk);
  for (const e of s.entries.values()) {
    if (e.desk !== desk) continue;
    if (e.state === "ringing") {
      fx.push({ type: "ring-ended", callId: e.id, desk, rungAt: e.since!, outcome: "declined" });
      release(e);
    } else if (e.state === "answered") {
      fx.push({ type: "call-ended", callId: e.id, at: now });
      s.entries.delete(e.id);
    }
  }
}

/**
 * The company is closed (or may not take calls any more): everyone still waiting is told. A caller holding on the page
 * learns it from their next ask; one waiting for a text gets one. A link already sent stays until it expires.
 */
export function close(s: QueueState, now: number, fx: Effect[]): void {
  for (const e of [...s.entries.values()]) {
    if (e.state === "answered" || e.alert?.expiresAt !== undefined) continue;
    if (e.state === "ringing") fx.push({ type: "ring-ended", callId: e.id, desk: e.desk!, rungAt: e.since!, outcome: "missed" });
    if (e.alert?.sealedNumber) fx.push({ type: "closed-text", callId: e.id, sealedNumber: e.alert.sealedNumber, language: e.alert.language });
    s.entries.delete(e.id);
  }
}

/** Waiting long is never a reason to lose a place: only a closed page (no alert asked) or a lapsed link ends one. */
export function step(s: QueueState, now: number): Effect[] {
  const fx: Effect[] = [];

  for (const e of [...s.entries.values()]) {
    if (e.state === "answered") {
      if (now - e.since! >= MAX_CALL_MS) {
        fx.push({ type: "call-ended", callId: e.id, at: now });
        s.entries.delete(e.id);
      }
      continue;
    }
    if (e.state === "ringing" && now - e.since! >= RING_MS) unring(s, e, "missed", now, fx);
    const a = e.alert;
    const linkOut = a?.expiresAt !== undefined;
    const lapsed = linkOut
      ? now >= a!.expiresAt!
      : e.state !== "away" && now - e.seenAt >= HOLD_SILENCE_MS;
    if (lapsed) {
      if (e.state === "ringing") fx.push({ type: "ring-ended", callId: e.id, desk: e.desk!, rungAt: e.since!, outcome: "missed" });
      s.entries.delete(e.id);
    }
  }

  for (const d of [...s.desks.values()]) {
    if (now - d.clockedInAt < MAX_SHIFT_MS || busyDesks(s).has(d.desk)) continue;
    s.desks.delete(d.desk);
    fx.push({ type: "shift-ended", desk: d.desk, repId: d.repId, by: "shift-limit" });
  }

  const busy = busyDesks(s);
  for (const e of ordered(s)) {
    if (e.state !== "waiting") continue;
    const free = [...s.desks.values()]
      .filter((d) => !busy.has(d.desk) && !(now - (e.tried[d.desk] ?? -RERING_MS) < RERING_MS))
      .sort((a, b) => a.lastCallAt - b.lastCallAt || a.clockedInAt - b.clockedInAt || (a.desk < b.desk ? -1 : 1));
    const d = free[0];
    if (!d) continue;
    e.state = "ringing";
    e.desk = d.desk;
    e.since = now;
    d.lastCallAt = now;
    busy.add(d.desk);
    fx.push({ type: "ring", desk: d.desk });
  }

  // The text goes out when its owner is about second in line, and only while someone is on shift to serve them.
  if (s.desks.size > 0) {
    for (const e of ordered(s).slice(0, 2)) {
      const a = e.alert;
      if (!a || e.state !== "away" || !a.sealedNumber) continue;
      if (a.sendingAt !== undefined && now - a.sendingAt < SMS_STALE_MS) continue;
      if (a.retryAt !== undefined && now < a.retryAt) continue;
      a.sendingAt = now;
      fx.push({ type: "text", callId: e.id });
    }
  }
  return fx;
}

/** When `step` next has something to do. */
export function nextWake(s: QueueState, now: number): number | null {
  const at: number[] = [];
  for (const e of s.entries.values()) {
    const a = e.alert;
    if (e.state === "answered") at.push(e.since! + MAX_CALL_MS);
    else if (a?.expiresAt !== undefined) at.push(a.expiresAt);
    else {
      if (e.state !== "away") at.push(e.seenAt + HOLD_SILENCE_MS);
      if (e.state === "ringing") at.push(e.since! + RING_MS);
      if (e.state === "waiting") for (const t of Object.values(e.tried)) at.push(t + RERING_MS);
      if (a?.sendingAt !== undefined) at.push(a.sendingAt + SMS_STALE_MS);
      else if (a?.retryAt !== undefined) at.push(a.retryAt);
    }
  }
  for (const d of s.desks.values()) at.push(d.clockedInAt + MAX_SHIFT_MS);
  // A time already past is waiting on something else (a free phone, a shift): that change runs `step` itself.
  const next = at.filter((t) => t > now);
  return next.length ? Math.min(...next) : null;
}
