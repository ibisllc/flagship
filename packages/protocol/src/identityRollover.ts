/**
 * Identity rollovers after an account-key change (docs/account-key-rotation.md, "Other owners' servers").
 *
 * Account B's identity on servers other owners run comes from B's UMK: a per-share member key on each server shared
 * with B (`deriveShareMemberKey`), and a per-app id on each app B joined (`deriveAppAccountId`). After B changes its
 * account key, a removed device still computes the old ones. A rollover moves one relationship to the key the new UMK
 * gives, and the server that holds it drops the old key:
 *
 *   flagship/server-share-member-rollover/v1|<serverDomain>|<shareId>|<oldMemberPubHex>|<newMemberPubHex>|<rolloverKeyPubHex>|<issuedAt>
 *   flagship/app-aid-rollover/v1|<accountZone>|<appRef>|<oldAidPubHex>|<newAidPubHex>|<rolloverKeyPubHex>|<issuedAt>
 *
 * Each is signed over the same bytes by the old key (it is the relationship), the new key (proof of possession) and a
 * rollover key, `HKDF(newUMK, "flagship/identity-rollover-key/v1|share|<serverDomain>|<shareId>")` or
 * `"…|app|<accountZone>|<appRef>"`, that `.com` attested for a device of the account that is current after the change
 * (`flagship/rollover-key-attestation-request/v1|<username>|<deviceId>|<keyPubHex>|<issuedAt>`, signed by that
 * device's account device key; attestation keyKind `rollover`). A removed device holds the old key but cannot get a
 * rollover key attested, so it cannot move a relationship to a key of its own.
 *
 * Nothing links two rollovers: each names one relationship, its keys appear nowhere else, and the rollover keys `.com`
 * attests are fresh per relationship and never shown with the relationship to `.com`.
 *
 * `test-vectors/identity-rollover/vectors.json` is the cross-platform reference (`tools/identity-rollover-vectors.ts`).
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ed, isAcceptableEd25519PublicKey } from "./edSync.js";
import { legacyFieldGuard } from "./canonicalBase.js";
import {
  parseAccountKeyAttestation,
  verifyCaSignedAccountKeyAttestation,
  type AccountKeyAttestation,
} from "./accountKeyAttestation.js";
import type { CaArtifactReject, CaTrustChain } from "./maintainerCa.js";
import { MAINTAINER_PINNED_MANDATE_HASH } from "./maintainerCa.js";
import type { Bytes, Keypair, UserMasterKey } from "./types.js";

export const TAG_SHARE_MEMBER_ROLLOVER = "flagship/server-share-member-rollover/v1";
export const TAG_APP_AID_ROLLOVER = "flagship/app-aid-rollover/v1";
export const TAG_ROLLOVER_KEY_ATTESTATION_REQUEST = "flagship/rollover-key-attestation-request/v1";
const INFO_ROLLOVER_KEY = "flagship/identity-rollover-key/v1";

/** How long `.com`'s word on a rollover key lasts: a server that was off for a week still takes it. */
export const ROLLOVER_KEY_ATTESTATION_TTL_MS = 7 * 24 * 3600_000;
/** How far a rollover's clock may run ahead of the server's. */
export const ROLLOVER_MAX_AHEAD_MS = 5 * 60_000;
/** The most rollovers a server keeps for one share (a change of the account key each). */
export const SHARE_ROLLOVER_CHAIN_MAX = 16;

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DOMAIN_RE = new RegExp(`^(?=.{3,253}$)${DNS_LABEL}(?:\\.${DNS_LABEL})+$`);
const APP_REF_RE = /^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/;
const enc = new TextEncoder();

export interface ShareMemberRollover {
  serverDomain: string;
  shareId: string;
  oldMemberPubHex: string;
  newMemberPubHex: string;
  rolloverKeyPubHex: string;
  issuedAt: number;
}

export interface AppAidRollover {
  accountZone: string;
  appRef: string;
  oldAidPubHex: string;
  newAidPubHex: string;
  rolloverKeyPubHex: string;
  issuedAt: number;
}

/** What travels: the statement, its three signatures and `.com`'s word on the rollover key. */
export interface SignedRollover<T> {
  rollover: T;
  oldSignature: string;
  newSignature: string;
  rolloverSignature: string;
  attestation: AccountKeyAttestation;
}

export interface RolloverKeyAttestationRequest {
  username: string;
  deviceId: string;
  keyPubHex: string;
  issuedAt: number;
}

function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function need(ok: boolean, tag: string, what: string): void {
  if (!ok) throw new Error(`${tag}: ${what}`);
}

function keyPair(tag: string, oldHex: string, newHex: string, rkHex: string): void {
  for (const [n, v] of [["old key", oldHex], ["new key", newHex], ["rollover key", rkHex]] as const) {
    need(typeof v === "string" && HEX64.test(v), tag, `${n} must be 64 lowercase hex`);
  }
  need(oldHex !== newHex, tag, "the new key is the old key");
  need(rkHex !== oldHex && rkHex !== newHex, tag, "the rollover key is one of the keys it moves");
}

export function canonicalShareMemberRollover(r: ShareMemberRollover): Bytes {
  const t = TAG_SHARE_MEMBER_ROLLOVER;
  need(typeof r.serverDomain === "string" && DOMAIN_RE.test(r.serverDomain), t, "bad serverDomain");
  need(typeof r.shareId === "string" && HEX32.test(r.shareId), t, "shareId must be 32 lowercase hex");
  keyPair(t, r.oldMemberPubHex, r.newMemberPubHex, r.rolloverKeyPubHex);
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode(
    [t, r.serverDomain, r.shareId, r.oldMemberPubHex, r.newMemberPubHex, r.rolloverKeyPubHex, String(r.issuedAt)].join("|"),
  );
}

export function canonicalAppAidRollover(r: AppAidRollover): Bytes {
  const t = TAG_APP_AID_ROLLOVER;
  need(typeof r.accountZone === "string" && DOMAIN_RE.test(r.accountZone), t, "bad accountZone");
  need(typeof r.appRef === "string" && APP_REF_RE.test(r.appRef), t, "bad appRef");
  keyPair(t, r.oldAidPubHex, r.newAidPubHex, r.rolloverKeyPubHex);
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode(
    [t, r.accountZone, r.appRef, r.oldAidPubHex, r.newAidPubHex, r.rolloverKeyPubHex, String(r.issuedAt)].join("|"),
  );
}

export function canonicalRolloverKeyAttestationRequest(r: RolloverKeyAttestationRequest): Bytes {
  const t = TAG_ROLLOVER_KEY_ATTESTATION_REQUEST;
  need(typeof r.username === "string" && r.username.length > 0, t, "bad username");
  legacyFieldGuard("username", r.username);
  need(typeof r.deviceId === "string" && HEX32.test(r.deviceId), t, "deviceId must be 32 lowercase hex");
  need(typeof r.keyPubHex === "string" && HEX64.test(r.keyPubHex), t, "keyPubHex must be 64 lowercase hex");
  need(isTime(r.issuedAt), t, "bad issuedAt");
  return enc.encode([t, r.username, r.deviceId, r.keyPubHex, String(r.issuedAt)].join("|"));
}

export function signRolloverKeyAttestationRequest(r: RolloverKeyAttestationRequest, deviceKey: Keypair): Bytes {
  return ed.sign(canonicalRolloverKeyAttestationRequest(r), deviceKey.privateKey);
}

export function verifyRolloverKeyAttestationRequest(r: RolloverKeyAttestationRequest, sig: Bytes, pub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalRolloverKeyAttestationRequest(r), pub);
  } catch {
    return false;
  }
}

// ── Keys ────────────────────────────────────────────────────────────────────────────────────────────────────────────

function seedPair(seed: Bytes): Keypair {
  return { privateKey: seed, publicKey: ed.getPublicKey(seed) };
}

/** The rollover key for one share (B's new UMK; any of B's devices derives the same one, so a resend matches). */
export function deriveShareRolloverKey(newUmk: UserMasterKey, serverDomain: string, shareId: string): Keypair {
  need(DOMAIN_RE.test(serverDomain), TAG_SHARE_MEMBER_ROLLOVER, "bad serverDomain");
  need(HEX32.test(shareId), TAG_SHARE_MEMBER_ROLLOVER, "shareId must be 32 lowercase hex");
  return seedPair(hkdf(sha256, newUmk.seed, new Uint8Array(0), enc.encode(`${INFO_ROLLOVER_KEY}|share|${serverDomain}|${shareId}`), 32));
}

/** The rollover key for one app on one hosting account. */
export function deriveAppRolloverKey(newUmk: UserMasterKey, accountZone: string, appRef: string): Keypair {
  need(DOMAIN_RE.test(accountZone), TAG_APP_AID_ROLLOVER, "bad accountZone");
  need(APP_REF_RE.test(appRef), TAG_APP_AID_ROLLOVER, "bad appRef");
  return seedPair(hkdf(sha256, newUmk.seed, new Uint8Array(0), enc.encode(`${INFO_ROLLOVER_KEY}|app|${accountZone}|${appRef}`), 32));
}

// ── Signing ─────────────────────────────────────────────────────────────────────────────────────────────────────────

function toHex(b: Bytes): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fromHex(h: string): Bytes {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function signAll<T>(bytes: Bytes, rollover: T, keys: { old: Keypair; new: Keypair; rollover: Keypair }, attestation: AccountKeyAttestation): SignedRollover<T> {
  return {
    rollover,
    oldSignature: toHex(ed.sign(bytes, keys.old.privateKey)),
    newSignature: toHex(ed.sign(bytes, keys.new.privateKey)),
    rolloverSignature: toHex(ed.sign(bytes, keys.rollover.privateKey)),
    attestation,
  };
}

export function signShareMemberRollover(
  r: ShareMemberRollover,
  keys: { old: Keypair; new: Keypair; rollover: Keypair },
  attestation: AccountKeyAttestation,
): SignedRollover<ShareMemberRollover> {
  return signAll(canonicalShareMemberRollover(r), { ...r }, keys, attestation);
}

export function signAppAidRollover(
  r: AppAidRollover,
  keys: { old: Keypair; new: Keypair; rollover: Keypair },
  attestation: AccountKeyAttestation,
): SignedRollover<AppAidRollover> {
  return signAll(canonicalAppAidRollover(r), { ...r }, keys, attestation);
}

// ── Parsing and checking (the server side) ──────────────────────────────────────────────────────────────────────────

export function parseShareMemberRollover(v: unknown): ShareMemberRollover | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const r = {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    oldMemberPubHex: o.oldMemberPubHex,
    newMemberPubHex: o.newMemberPubHex,
    rolloverKeyPubHex: o.rolloverKeyPubHex,
    issuedAt: o.issuedAt,
  } as ShareMemberRollover;
  try {
    canonicalShareMemberRollover(r);
  } catch {
    return null;
  }
  return r;
}

export function parseAppAidRollover(v: unknown): AppAidRollover | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const r = {
    accountZone: o.accountZone,
    appRef: o.appRef,
    oldAidPubHex: o.oldAidPubHex,
    newAidPubHex: o.newAidPubHex,
    rolloverKeyPubHex: o.rolloverKeyPubHex,
    issuedAt: o.issuedAt,
  } as AppAidRollover;
  try {
    canonicalAppAidRollover(r);
  } catch {
    return null;
  }
  return r;
}

function parseSigned<T>(v: unknown, parse: (x: unknown) => T | null): SignedRollover<T> | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const rollover = parse(o.rollover);
  const attestation = parseAccountKeyAttestation(o.attestation);
  if (!rollover || !attestation || attestation.keyKind !== "rollover") return null;
  for (const s of [o.oldSignature, o.newSignature, o.rolloverSignature]) if (typeof s !== "string" || !HEX128.test(s)) return null;
  return {
    rollover,
    oldSignature: o.oldSignature as string,
    newSignature: o.newSignature as string,
    rolloverSignature: o.rolloverSignature as string,
    attestation,
  };
}

export function parseSignedShareMemberRollover(v: unknown): SignedRollover<ShareMemberRollover> | null {
  return parseSigned(v, parseShareMemberRollover);
}

export function parseSignedAppAidRollover(v: unknown): SignedRollover<AppAidRollover> | null {
  return parseSigned(v, parseAppAidRollover);
}

export type RolloverReject =
  | "weak-key"
  | "old-signature"
  | "new-signature"
  | "rollover-signature"
  | "attestation-key"
  | "attestation-time"
  | CaArtifactReject;

/**
 * The three signatures over one statement: old, new and rollover key. No clock and no CA: what a server re-checks
 * whenever it loads a rollover it already took (the attestation was checked when it arrived).
 */
export function verifyRolloverSignatures(
  bytes: Bytes,
  keys: { oldHex: string; newHex: string; rolloverHex: string },
  s: { oldSignature: string; newSignature: string; rolloverSignature: string },
): { ok: true } | { ok: false; reason: RolloverReject } {
  for (const k of [keys.oldHex, keys.newHex, keys.rolloverHex]) if (!isAcceptableEd25519PublicKey(k)) return { ok: false, reason: "weak-key" };
  const check = (sig: string, pub: string) => {
    try {
      return HEX128.test(sig) && ed.verify(fromHex(sig), bytes, fromHex(pub));
    } catch {
      return false;
    }
  };
  if (!check(s.oldSignature, keys.oldHex)) return { ok: false, reason: "old-signature" };
  if (!check(s.newSignature, keys.newHex)) return { ok: false, reason: "new-signature" };
  if (!check(s.rolloverSignature, keys.rolloverHex)) return { ok: false, reason: "rollover-signature" };
  return { ok: true };
}

export function verifyShareMemberRolloverSignatures(s: SignedRollover<ShareMemberRollover>): { ok: true } | { ok: false; reason: RolloverReject } {
  const r = s.rollover;
  return verifyRolloverSignatures(canonicalShareMemberRollover(r), { oldHex: r.oldMemberPubHex, newHex: r.newMemberPubHex, rolloverHex: r.rolloverKeyPubHex }, s);
}

export function verifyAppAidRolloverSignatures(s: SignedRollover<AppAidRollover>): { ok: true } | { ok: false; reason: RolloverReject } {
  const r = s.rollover;
  return verifyRolloverSignatures(canonicalAppAidRollover(r), { oldHex: r.oldAidPubHex, newHex: r.newAidPubHex, rolloverHex: r.rolloverKeyPubHex }, s);
}

/**
 * `.com`'s word on the rollover key: CA-signed under the chain at `now`, naming this key with kind `rollover`, and
 * the rollover made while it was valid. `atStatementTime` checks the attestation at the rollover's own time instead
 * of `now` (a server applying a rollover another server of the same account took, from the app's journal).
 */
export function verifyRolloverAttestation(
  s: { rollover: { rolloverKeyPubHex: string; issuedAt: number }; attestation: AccountKeyAttestation },
  chain: CaTrustChain | null,
  now: number,
  opts: { atStatementTime?: boolean; pinnedMandateHash?: string } = {},
): { ok: true } | { ok: false; reason: RolloverReject } {
  const a = s.attestation;
  if (a.keyKind !== "rollover" || a.keyPubHex !== s.rollover.rolloverKeyPubHex) return { ok: false, reason: "attestation-key" };
  const t = s.rollover.issuedAt;
  if (t < a.issuedAt - ROLLOVER_MAX_AHEAD_MS || t >= a.expiresAt) return { ok: false, reason: "attestation-time" };
  if (!opts.atStatementTime && t > now + ROLLOVER_MAX_AHEAD_MS) return { ok: false, reason: "attestation-time" };
  const at = opts.atStatementTime ? Math.max(a.issuedAt, Math.min(t, a.expiresAt - 1)) : now;
  return verifyCaSignedAccountKeyAttestation(a, chain, at, opts.pinnedMandateHash ?? MAINTAINER_PINNED_MANDATE_HASH);
}
