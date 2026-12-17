/**
 * How a rep's phone gets onto a helpdesk (docs/voici-helpdesk.md §2), and what it tells `.com` afterwards. All three
 * are signed by the phone's own desk key; only an org admin's desk record (deskDevice.ts) makes it a desk.
 *
 *   flagship/desk-join/v1|<orgId>|<desk>|<deskPub>|<sha256 kemPub>|<sha256 name>|<issuedAt>
 *   flagship/desk-status/v1|<orgId>|<desk>|<issuedAt>
 *   flagship/desk-push/v1|<orgId>|<desk>|<platform>|<sha256 token>|<issuedAt>
 *
 * The join code is six digits of both keys: the admin checks it against the rep's screen before adding the phone.
 */
import { sha256 } from "@noble/hashes/sha256";
import { hex } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_DESK_JOIN = "flagship/desk-join/v1";
export const TAG_DESK_STATUS = "flagship/desk-status/v1";
export const TAG_DESK_PUSH = "flagship/desk-push/v1";

export interface DeskJoinRequest {
  orgId: string;
  desk: string;
  deskPub: string;
  kemPub: string;
  name: string;
  issuedAt: number;
}

export interface DeskStatusRequest {
  orgId: string;
  desk: string;
  issuedAt: number;
}

export type DeskPushPlatform = "fcm" | "unifiedpush";

export interface DeskPushRegistration {
  orgId: string;
  desk: string;
  platform: DeskPushPlatform;
  token: string;
  issuedAt: number;
}

const need = (ok: boolean, field: string): void => {
  if (!ok) throw new Error(`malformed ${field}`);
};
const utf8 = (s: string) => new TextEncoder().encode(s);
const digest = (s: string) => hex(sha256(utf8(s)));
const ids = (r: { orgId: string; desk: string; issuedAt: number }) => {
  need(/^[0-9a-f]{32}$/.test(r.orgId), "orgId");
  need(/^[0-9a-f]{16}$/.test(r.desk), "desk");
  need(Number.isSafeInteger(r.issuedAt) && r.issuedAt >= 1, "issuedAt");
};

export function canonicalDeskJoin(r: DeskJoinRequest): Bytes {
  ids(r);
  need(/^[0-9a-f]{64}$/.test(r.deskPub), "deskPub");
  need(/^[0-9a-f]{2432}$/.test(r.kemPub), "kemPub");
  need(typeof r.name === "string" && r.name.trim().length > 0 && utf8(r.name).length <= 80 && !/[\u0000-\u001f\u007f]/.test(r.name), "name");
  return utf8([TAG_DESK_JOIN, r.orgId, r.desk, r.deskPub, digest(r.kemPub), digest(r.name), r.issuedAt].join("|"));
}

export function canonicalDeskStatus(r: DeskStatusRequest): Bytes {
  ids(r);
  return utf8([TAG_DESK_STATUS, r.orgId, r.desk, r.issuedAt].join("|"));
}

export function canonicalDeskPush(r: DeskPushRegistration): Bytes {
  ids(r);
  need(r.platform === "fcm" || r.platform === "unifiedpush", "platform");
  need(typeof r.token === "string" && r.token.length > 0 && r.token.length <= 4096, "token");
  return utf8([TAG_DESK_PUSH, r.orgId, r.desk, r.platform, digest(r.token), r.issuedAt].join("|"));
}

export function deskJoinCode(deskPub: string, kemPub: string): string {
  const d = sha256(utf8(`${deskPub}|${kemPub}`));
  const n = ((d[0]! << 24) | (d[1]! << 16) | (d[2]! << 8) | d[3]!) >>> 0;
  return String(n % 1_000_000).padStart(6, "0");
}
