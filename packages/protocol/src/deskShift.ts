/**
 * What a desk phone signs with its own key (docs/voici-helpdesk.md §4, §10).
 *
 *   flagship/desk-shift/v1|<orgId>|<repId>|<desk>|<in|out>|<counter>|<at>
 *   flagship/desk-queue/v1|<account>|<desk>|<action>|<callId>|<issuedAt>
 *
 * `counter` only climbs, so a clock-in or clock-out cannot be replayed. `callId` is empty for `poll`.
 */
import type { Bytes } from "./types.js";

export const TAG_DESK_SHIFT = "flagship/desk-shift/v1";
export const TAG_DESK_QUEUE = "flagship/desk-queue/v1";

export interface DeskShift {
  orgId: string;
  repId: string;
  desk: string;
  dir: "in" | "out";
  counter: number;
  at: number;
}

export type DeskQueueActionName = "poll" | "answer" | "decline" | "end";

export interface DeskQueueAction {
  account: string;
  desk: string;
  action: DeskQueueActionName;
  callId: string;
  issuedAt: number;
}

const need = (ok: boolean, field: string): void => {
  if (!ok) throw new Error(`malformed ${field}`);
};
const HEX32 = /^[0-9a-f]{32}$/;
const DESK = /^[0-9a-f]{16}$/;
const ACCOUNT = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;
const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 1;
const utf8 = (s: string) => new TextEncoder().encode(s);

export function canonicalDeskShift(s: DeskShift): Bytes {
  need(HEX32.test(s.orgId), "orgId");
  need(HEX32.test(s.repId), "repId");
  need(DESK.test(s.desk), "desk");
  need(s.dir === "in" || s.dir === "out", "dir");
  need(count(s.counter), "counter");
  need(count(s.at), "at");
  return utf8([TAG_DESK_SHIFT, s.orgId, s.repId, s.desk, s.dir, s.counter, s.at].join("|"));
}

export function canonicalDeskQueueAction(a: DeskQueueAction): Bytes {
  need(ACCOUNT.test(a.account), "account");
  need(DESK.test(a.desk), "desk");
  need(["poll", "answer", "decline", "end"].includes(a.action), "action");
  need(a.action === "poll" ? a.callId === "" : HEX32.test(a.callId), "callId");
  need(count(a.issuedAt), "issuedAt");
  return utf8([TAG_DESK_QUEUE, a.account, a.desk, a.action, a.callId, a.issuedAt].join("|"));
}
