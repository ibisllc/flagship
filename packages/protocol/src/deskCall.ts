/**
 * A helpdesk call's set-up (docs/voici-helpdesk.md §4). The caller is anonymous, so their offer is not signed: the
 * queue ticket is what lets it through. The desk phone signs its answer with its own key, over the offer it answered.
 *
 *   flagship/desk-call-offer/v1|<account>|<callId>|<callerXwingPub>|<sha256 offerSdp>|<issuedAt>
 *   flagship/desk-call-answer/v1|<account>|<desk>|<callId>|<sha256 offer bytes>|<xwingCiphertext>|<sha256 answerSdp>|
 *     <turnUser>|<sha256 turnSecret>|<issuedAt>
 *   flagship/desk-inbox-key/v1|<orgId>|<desk>|<sha256 sealed>|<oarVersion>|<issuedAt>      signed by an org admin
 *
 * The call's frame keys are the voi.ci ones (deriveVoiciCallFrameKeys) over these two byte strings.
 */
import { sha256 } from "@noble/hashes/sha256";
import { hex } from "./canonicalBase.js";
import { verifyOrgRecordedApprovals, OrgAuthorityError, type OrgApproval, type OrgAuthorityState, type OrgSeatBook } from "./orgAuthority.js";
import type { Bytes } from "./types.js";

export const TAG_DESK_CALL_OFFER = "flagship/desk-call-offer/v1";
export const TAG_DESK_CALL_ANSWER = "flagship/desk-call-answer/v1";
export const TAG_DESK_INBOX_KEY = "flagship/desk-inbox-key/v1";
/** hybridSeal purpose of the page's inbox seed sealed to one desk phone; context is [orgId, desk]. */
export const DESK_INBOX_KEY_PURPOSE = TAG_DESK_INBOX_KEY;

export interface DeskCallOffer {
  account: string;
  callId: string;
  callerXwingPub: string;
  offerSdp: string;
  issuedAt: number;
}

export interface DeskCallAnswer {
  account: string;
  desk: string;
  callId: string;
  xwingCiphertext: string;
  answerSdp: string;
  turnUser: string;
  turnSecret: string;
  issuedAt: number;
}

export interface DeskInboxKeyDelivery {
  orgId: string;
  desk: string;
  /** base64url of the hybridSeal envelope. */
  sealed: string;
  oarVersion: number;
  issuedAt: number;
}

const need = (ok: boolean, field: string): void => {
  if (!ok) throw new Error(`malformed ${field}`);
};
const ACCOUNT = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;
const HEX32 = /^[0-9a-f]{32}$/;
const DESK = /^[0-9a-f]{16}$/;
const X_WING_PUB = /^[0-9a-f]{2432}$/;
const X_WING_CT = /^[0-9a-f]{2240}$/;
const TURN = /^[0-9a-f]{32,64}$/;
const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 1;
const utf8 = (s: string) => new TextEncoder().encode(s);
const digest = (s: string) => hex(sha256(utf8(s)));

export function canonicalDeskCallOffer(o: DeskCallOffer): Bytes {
  need(ACCOUNT.test(o.account), "account");
  need(HEX32.test(o.callId), "callId");
  need(X_WING_PUB.test(o.callerXwingPub), "callerXwingPub");
  need(typeof o.offerSdp === "string" && o.offerSdp.length > 0, "offerSdp");
  need(count(o.issuedAt), "issuedAt");
  return utf8([TAG_DESK_CALL_OFFER, o.account, o.callId, o.callerXwingPub, digest(o.offerSdp), o.issuedAt].join("|"));
}

export function canonicalDeskCallAnswer(a: DeskCallAnswer, offerBytes: Bytes): Bytes {
  need(ACCOUNT.test(a.account), "account");
  need(DESK.test(a.desk), "desk");
  need(HEX32.test(a.callId), "callId");
  need(X_WING_CT.test(a.xwingCiphertext), "xwingCiphertext");
  need(typeof a.answerSdp === "string" && a.answerSdp.length > 0, "answerSdp");
  need(TURN.test(a.turnUser), "turnUser");
  need(TURN.test(a.turnSecret), "turnSecret");
  need(count(a.issuedAt), "issuedAt");
  return utf8(
    [TAG_DESK_CALL_ANSWER, a.account, a.desk, a.callId, hex(sha256(offerBytes)), a.xwingCiphertext, digest(a.answerSdp), a.turnUser, digest(a.turnSecret), a.issuedAt].join("|"),
  );
}

export function canonicalDeskInboxKey(d: DeskInboxKeyDelivery): Bytes {
  need(HEX32.test(d.orgId), "orgId");
  need(DESK.test(d.desk), "desk");
  need(typeof d.sealed === "string" && /^[A-Za-z0-9_-]{100,4000}$/.test(d.sealed), "sealed");
  // oarVersion 0 is the genesis record.
  need(Number.isSafeInteger(d.oarVersion) && d.oarVersion >= 0, "oarVersion");
  need(count(d.issuedAt), "issuedAt");
  return utf8([TAG_DESK_INBOX_KEY, d.orgId, d.desk, digest(d.sealed), d.oarVersion, d.issuedAt].join("|"));
}

/** One org admin is enough, as for the desk record itself. */
export function verifyDeskInboxKey(
  state: OrgAuthorityState,
  book: OrgSeatBook,
  delivery: DeskInboxKeyDelivery,
  approvals: readonly OrgApproval[],
  now: number,
): string[] {
  if (delivery.orgId !== state.orgId) throw new OrgAuthorityError("wrong-org");
  return verifyOrgRecordedApprovals(state, book, canonicalDeskInboxKey(delivery), approvals, delivery.oarVersion, now).signers;
}
