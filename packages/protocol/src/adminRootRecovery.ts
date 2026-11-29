/**
 * Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device
 * that held the admin key").
 *
 * The bare admin root lives on the founding device and, wrapped under the cloud-recovery passkey, on `.com`. `.com`
 * releases that wrapped copy only after a wait any admin can veto: a new device asks with a fresh request key and the
 * proof of a passkey-checked recovery fetch; once the wait is over and nobody vetoed, it fetches the ciphertext with
 * the same request key, unwraps it under the passkey and at once rotates the admin root and the account key, removing
 * the lost device. `.com` never sees the root; the boxes follow the rotation chain as for any other change.
 *
 *   flagship/admin-root-recovery/v1|<username>|<requestPubHex>|<adminRootPubHex>|<issuedAt>          (request key)
 *   flagship/admin-root-recovery-veto/v1|<username>|<requestPubHex>|<initiatedAt>|<completesAt>|<vetoerPubHex>|<issuedAt>
 *                                                                                                   (vetoer: the admin
 *                                                                                                    root or an admin
 *                                                                                                    device's key)
 *   flagship/admin-root-recovery-cancel/v1|<username>|<requestPubHex>|<issuedAt>                     (request key)
 *   flagship/admin-root-recovery-release/v1|<username>|<requestPubHex>|<initiatedAt>|<issuedAt>      (request key)
 */
import { ed } from "./edSync.js";
import type { Bytes, Keypair } from "./types.js";

export const TAG_ADMIN_ROOT_RECOVERY = "flagship/admin-root-recovery/v1";
export const TAG_ADMIN_ROOT_RECOVERY_VETO = "flagship/admin-root-recovery-veto/v1";
export const TAG_ADMIN_ROOT_RECOVERY_CANCEL = "flagship/admin-root-recovery-cancel/v1";
export const TAG_ADMIN_ROOT_RECOVERY_RELEASE = "flagship/admin-root-recovery-release/v1";

/** The wait before `.com` releases the escrowed admin root: the single-device re-pair wait. */
export const ADMIN_ROOT_RECOVERY_WAIT_MS = 3 * 24 * 3600_000;
/** After the wait, how long the release stays open. */
export const ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS = 7 * 24 * 3600_000;
/** After a veto, the vetoed request key may not ask again for this long. */
export const ADMIN_ROOT_RECOVERY_VETO_BLOCK_MS = 24 * 3600_000;

const HEX64 = /^[0-9a-f]{64}$/;
const USERNAME_BAD = /[|\u0000-\u001f\u007f]/;
const enc = new TextEncoder();

export interface AdminRootRecoveryRequest {
  username: string;
  requestPubHex: string;
  /** The admin root being recovered: the one the account pins when the request is made. */
  adminRootPubHex: string;
  issuedAt: number;
}

export interface AdminRootRecoveryVeto {
  username: string;
  requestPubHex: string;
  initiatedAt: number;
  completesAt: number;
  vetoerPubHex: string;
  issuedAt: number;
}

export interface AdminRootRecoveryCancel {
  username: string;
  requestPubHex: string;
  issuedAt: number;
}

export interface AdminRootRecoveryRelease {
  username: string;
  requestPubHex: string;
  initiatedAt: number;
  issuedAt: number;
}

function need(ok: boolean, tag: string, what: string): void {
  if (!ok) throw new Error(`${tag}: ${what}`);
}

function time(tag: string, name: string, v: unknown): string {
  need(typeof v === "number" && Number.isSafeInteger(v) && v >= 0, tag, `bad ${name}`);
  return String(v);
}

function user(tag: string, u: unknown): string {
  need(typeof u === "string" && u.length > 0 && u.length <= 64 && !USERNAME_BAD.test(u) && u === u.toLowerCase(), tag, "bad username");
  return u as string;
}

function key(tag: string, name: string, v: unknown): string {
  need(typeof v === "string" && HEX64.test(v), tag, `${name} must be 64 lowercase hex`);
  return v as string;
}

export function canonicalAdminRootRecoveryRequest(r: AdminRootRecoveryRequest): Bytes {
  const t = TAG_ADMIN_ROOT_RECOVERY;
  return enc.encode([t, user(t, r.username), key(t, "requestPubHex", r.requestPubHex), key(t, "adminRootPubHex", r.adminRootPubHex),
    time(t, "issuedAt", r.issuedAt)].join("|"));
}

export function canonicalAdminRootRecoveryVeto(r: AdminRootRecoveryVeto): Bytes {
  const t = TAG_ADMIN_ROOT_RECOVERY_VETO;
  return enc.encode([t, user(t, r.username), key(t, "requestPubHex", r.requestPubHex), time(t, "initiatedAt", r.initiatedAt),
    time(t, "completesAt", r.completesAt), key(t, "vetoerPubHex", r.vetoerPubHex), time(t, "issuedAt", r.issuedAt)].join("|"));
}

export function canonicalAdminRootRecoveryCancel(r: AdminRootRecoveryCancel): Bytes {
  const t = TAG_ADMIN_ROOT_RECOVERY_CANCEL;
  return enc.encode([t, user(t, r.username), key(t, "requestPubHex", r.requestPubHex), time(t, "issuedAt", r.issuedAt)].join("|"));
}

export function canonicalAdminRootRecoveryRelease(r: AdminRootRecoveryRelease): Bytes {
  const t = TAG_ADMIN_ROOT_RECOVERY_RELEASE;
  return enc.encode([t, user(t, r.username), key(t, "requestPubHex", r.requestPubHex), time(t, "initiatedAt", r.initiatedAt),
    time(t, "issuedAt", r.issuedAt)].join("|"));
}

function sign(bytes: Bytes, k: Keypair): string {
  let s = "";
  for (const b of ed.sign(bytes, k.privateKey)) s += b.toString(16).padStart(2, "0");
  return s;
}

function verify(bytes: () => Bytes, sigHex: unknown, pubHex: string): boolean {
  try {
    if (typeof sigHex !== "string" || !/^[0-9a-f]{128}$/.test(sigHex)) return false;
    const sig = new Uint8Array(64);
    for (let i = 0; i < 64; i++) sig[i] = Number.parseInt(sigHex.slice(i * 2, i * 2 + 2), 16);
    const pub = new Uint8Array(32);
    for (let i = 0; i < 32; i++) pub[i] = Number.parseInt(pubHex.slice(i * 2, i * 2 + 2), 16);
    return ed.verify(sig, bytes(), pub);
  } catch {
    return false;
  }
}

export const signAdminRootRecoveryRequest = (r: AdminRootRecoveryRequest, requestKey: Keypair) => sign(canonicalAdminRootRecoveryRequest(r), requestKey);
export const signAdminRootRecoveryVeto = (r: AdminRootRecoveryVeto, vetoer: Keypair) => sign(canonicalAdminRootRecoveryVeto(r), vetoer);
export const signAdminRootRecoveryCancel = (r: AdminRootRecoveryCancel, requestKey: Keypair) => sign(canonicalAdminRootRecoveryCancel(r), requestKey);
export const signAdminRootRecoveryRelease = (r: AdminRootRecoveryRelease, requestKey: Keypair) => sign(canonicalAdminRootRecoveryRelease(r), requestKey);

/** Each verifies under the key the statement names (the request key, or the vetoer). */
export const verifyAdminRootRecoveryRequest = (r: AdminRootRecoveryRequest, sigHex: unknown) =>
  verify(() => canonicalAdminRootRecoveryRequest(r), sigHex, r.requestPubHex);
export const verifyAdminRootRecoveryVeto = (r: AdminRootRecoveryVeto, sigHex: unknown) =>
  verify(() => canonicalAdminRootRecoveryVeto(r), sigHex, r.vetoerPubHex);
export const verifyAdminRootRecoveryCancel = (r: AdminRootRecoveryCancel, sigHex: unknown) =>
  verify(() => canonicalAdminRootRecoveryCancel(r), sigHex, r.requestPubHex);
export const verifyAdminRootRecoveryRelease = (r: AdminRootRecoveryRelease, sigHex: unknown) =>
  verify(() => canonicalAdminRootRecoveryRelease(r), sigHex, r.requestPubHex);

function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function parse<T>(v: unknown, fields: readonly string[], canonical: (x: T) => Bytes): T | null {
  const o = obj(v);
  if (!o) return null;
  const out: Record<string, unknown> = {};
  for (const f of fields) out[f] = o[f];
  try {
    canonical(out as T);
    return out as T;
  } catch {
    return null;
  }
}

export const parseAdminRootRecoveryRequest = (v: unknown) =>
  parse<AdminRootRecoveryRequest>(v, ["username", "requestPubHex", "adminRootPubHex", "issuedAt"], canonicalAdminRootRecoveryRequest);
export const parseAdminRootRecoveryVeto = (v: unknown) =>
  parse<AdminRootRecoveryVeto>(v, ["username", "requestPubHex", "initiatedAt", "completesAt", "vetoerPubHex", "issuedAt"], canonicalAdminRootRecoveryVeto);
export const parseAdminRootRecoveryCancel = (v: unknown) =>
  parse<AdminRootRecoveryCancel>(v, ["username", "requestPubHex", "issuedAt"], canonicalAdminRootRecoveryCancel);
export const parseAdminRootRecoveryRelease = (v: unknown) =>
  parse<AdminRootRecoveryRelease>(v, ["username", "requestPubHex", "initiatedAt", "issuedAt"], canonicalAdminRootRecoveryRelease);
