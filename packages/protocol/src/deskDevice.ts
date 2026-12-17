/**
 * A helpdesk's desk phones (docs/voici-helpdesk.md §2, H2). A desk phone is not a seat and holds no account key:
 * an org admin signs a record naming its own random keys and its name under the org, and removes it by signing a
 * revocation. A removed device label is never used again.
 *
 *   flagship/desk-device/v1|<orgId>|<account>|<desk>|<repId>|<deskPub>|<sha256 kemPub>|<sha256 name>|<queues>|
 *     <oarVersion>|<issuedAt>|<expiresAt>
 *   flagship/desk-device-revoke/v1|<orgId>|<desk>|<oarVersion>|<issuedAt>
 *
 * `desk` is 16 random hex, `deskPub` the Ed25519 key that signs the phone's route claims, certificate orders and call
 * answers, `kemPub` the X-Wing key sealed records are wrapped to, `queues` sorted and comma-joined.
 */
import { sha256 } from "@noble/hashes/sha256";
import { hex } from "./canonicalBase.js";
import {
  OrgAuthorityError,
  verifyOrgRecordedApprovals,
  type OrgApproval,
  type OrgAuthorityState,
  type OrgSeatBook,
} from "./orgAuthority.js";
import type { Bytes } from "./types.js";

export const TAG_DESK_DEVICE = "flagship/desk-device/v1";
export const TAG_DESK_DEVICE_REVOKE = "flagship/desk-device-revoke/v1";
export const DESK_MAX_QUEUES = 8;
export const DESK_MAX_NAME_BYTES = 80;

export interface DeskDeviceRecord {
  orgId: string;
  /** The org's name, the account label in the phone's host name. */
  account: string;
  desk: string;
  repId: string;
  deskPub: string;
  kemPub: string;
  /** Shown to callers. */
  name: string;
  queues: string[];
  oarVersion: number;
  issuedAt: number;
  expiresAt: number;
}

export interface DeskDeviceRevocation {
  orgId: string;
  desk: string;
  oarVersion: number;
  issuedAt: number;
}

const QUEUE = /^[a-z0-9-]{1,32}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const X_WING_PUB_HEX = /^[0-9a-f]{2432}$/;
const DESK = /^[0-9a-f]{16}$/;
const ACCOUNT = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;
const utf8 = (s: string) => new TextEncoder().encode(s);
const digest = (b: Uint8Array) => hex(sha256(b));

const need = (ok: boolean, field: string): void => {
  if (!ok) throw new OrgAuthorityError("malformed", field);
};
const needInts = (o: object, keys: string[]): void => {
  for (const k of keys) {
    const v = (o as Record<string, unknown>)[k];
    // oarVersion 0 is the genesis record.
    need(Number.isSafeInteger(v) && (v as number) >= (k === "oarVersion" ? 0 : 1), k);
  }
};

export function canonicalDeskDevice(r: DeskDeviceRecord): Bytes {
  need(HEX32.test(r.orgId), "orgId");
  need(ACCOUNT.test(r.account), "account");
  need(DESK.test(r.desk), "desk");
  need(HEX32.test(r.repId), "repId");
  need(HEX64.test(r.deskPub), "deskPub");
  need(X_WING_PUB_HEX.test(r.kemPub), "kemPub");
  need(typeof r.name === "string" && r.name.trim().length > 0 && utf8(r.name).length <= DESK_MAX_NAME_BYTES && !/[\u0000-\u001f\u007f]/.test(r.name), "name");
  need(
    Array.isArray(r.queues) && r.queues.length >= 1 && r.queues.length <= DESK_MAX_QUEUES &&
      r.queues.every((q, i) => typeof q === "string" && QUEUE.test(q) && (i === 0 || r.queues[i - 1]! < q)),
    "queues",
  );
  needInts(r, ["oarVersion", "issuedAt", "expiresAt"]);
  need(r.expiresAt > r.issuedAt, "expiresAt");
  return utf8(
    [
      TAG_DESK_DEVICE, r.orgId, r.account, r.desk, r.repId, r.deskPub,
      digest(utf8(r.kemPub)), digest(utf8(r.name)), r.queues.join(","), r.oarVersion, r.issuedAt, r.expiresAt,
    ].join("|"),
  );
}

export function canonicalDeskDeviceRevocation(r: DeskDeviceRevocation): Bytes {
  need(HEX32.test(r.orgId), "orgId");
  need(DESK.test(r.desk), "desk");
  needInts(r, ["oarVersion", "issuedAt"]);
  return utf8([TAG_DESK_DEVICE_REVOKE, r.orgId, r.desk, r.oarVersion, r.issuedAt].join("|"));
}

function verifyByAdmin(
  state: OrgAuthorityState,
  book: OrgSeatBook,
  orgId: string,
  order: Bytes,
  approvals: readonly OrgApproval[],
  oarVersion: number,
  now: number,
): string[] {
  if (orgId !== state.orgId) throw new OrgAuthorityError("wrong-org");
  return verifyOrgRecordedApprovals(state, book, order, approvals, oarVersion, now).signers;
}

/** One org admin is enough, for both. */
export const verifyDeskDevice = (
  state: OrgAuthorityState,
  book: OrgSeatBook,
  record: DeskDeviceRecord,
  approvals: readonly OrgApproval[],
  now: number,
): string[] => verifyByAdmin(state, book, record.orgId, canonicalDeskDevice(record), approvals, record.oarVersion, now);

export const verifyDeskDeviceRevocation = (
  state: OrgAuthorityState,
  book: OrgSeatBook,
  revocation: DeskDeviceRevocation,
  approvals: readonly OrgApproval[],
  now: number,
): string[] => verifyByAdmin(state, book, revocation.orgId, canonicalDeskDeviceRevocation(revocation), approvals, revocation.oarVersion, now);
