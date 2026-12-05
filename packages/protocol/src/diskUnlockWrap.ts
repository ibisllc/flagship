/**
 * Unlock v3's boot share and per-credential unlock wraps (docs/architecture-v2/pq-suites.md §30.1-§30.2; q01-plan-v2
 * P17). Vectors: test-vectors/disk-unlock-wrap/ (scripts/q01-vectors/disk-unlock-wrap.mjs).
 *
 *   P        the 64-byte LUKS passphrase, held by keyd on the encrypted root, never on /boot
 *   K_boot   64 random bytes of generation `shareGen`, on /boot through the custody backend (§35)
 *   S        P XOR K_boot: what a wrap (and an unlock reply) carries
 *
 * A wrap is S hybrid-sealed to one credential's `kemUnlockPub`. keyd makes one for each credential of its accepted
 * head that holds `unlock:<serverId>` or `unlock:*`, and deposits the whole set, signed with the STK, at `.com`
 * (`flagship/unlock-wraps-deposit/v1`). A credential that ever received S for a generation and is no longer an unlock
 * holder (removed, narrowed, expired, or its record replaced) makes keyd rotate K_boot (`needsShareRotation`).
 *
 * Pure functions only; keyd (TS and Rust) and the box daemon hold the state.
 */
import { sha256 } from "@noble/hashes/sha256";
import type { AuthCredentialEntry, AuthState } from "./authState.js";
import type { CredentialRecord } from "./credential.js";
import { hybridOpen, hybridSeal, hybridSealWithRandomness, hybridSign, hybridVerify } from "./pqHybrid.js";
import { canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

export const TAG_DISK_UNLOCK_WRAP = "flagship/disk-unlock-wrap/v1";
export const TAG_BOOT_SHARE_ID = "flagship/boot-share-id/v1";
export const TAG_UNLOCK_WRAPS_DEPOSIT = "flagship/unlock-wraps-deposit/v1";
export const BOOT_SHARE_LEN = 64;

export type UnlockWrapCode = "unsupported-version" | "bad-encoding" | "wrong-server" | "decrypt-failed" | "bad-signature" | "share-gen-mismatch";

export class UnlockWrapError extends Error {
  constructor(readonly code: UnlockWrapCode, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
  }
}
const refuse = (code: UnlockWrapCode, detail?: string): never => {
  throw new UnlockWrapError(code, detail);
};

const hex = (b: Bytes): string => Buffer.from(b).toString("hex");
const isHexN = (x: unknown, bytes: number): x is string => typeof x === "string" && x.length === bytes * 2 && isLowerHex(x);
const isGen = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);

function u64be(n: number): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

function exactKeys(o: Record<string, unknown>, keys: readonly string[]): void {
  const got = Object.keys(o);
  if (got.length !== keys.length || !keys.every((k) => Object.prototype.hasOwnProperty.call(o, k))) refuse("bad-encoding", "fields");
}

/** §30.1: `SHA-256("flagship/boot-share-id/v1" ‖ u64be(shareGen) ‖ K_boot)[0..16]`, hex. */
export function bootShareId(shareGen: number, kBoot: Bytes): string {
  if (!isGen(shareGen)) refuse("bad-encoding", "shareGen");
  if (kBoot.length !== BOOT_SHARE_LEN) refuse("bad-encoding", "K_boot length");
  const h = sha256.create();
  h.update(new TextEncoder().encode(TAG_BOOT_SHARE_ID));
  h.update(u64be(shareGen));
  h.update(kBoot);
  return hex(h.digest().subarray(0, 16));
}

/** Bytewise XOR of two 64-byte values: S = P ⊕ K_boot, and P = S ⊕ K_boot. */
export function xorShare(a: Bytes, b: Bytes): Bytes {
  if (a.length !== BOOT_SHARE_LEN || b.length !== BOOT_SHARE_LEN) refuse("bad-encoding", "share length");
  const out = new Uint8Array(BOOT_SHARE_LEN);
  for (let i = 0; i < BOOT_SHARE_LEN; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

export interface UnlockHolder {
  id: string;
  recordHash: string;
  kemUnlockPub: string;
}

/**
 * The credentials of `head` that get a wrap for `serverId` (§30.2): active at `now`, holding `unlock:<serverId>`,
 * `unlock:*` or `lease:<serverId>`, sorted by id. A `share` credential also needs `serverId` in its `servers`.
 * `head` must be the effective head (§28.3): keyd passes the head of its `effectiveHead` walk, `.com` its stored
 * head (a pending recovery is kept apart until it is effective).
 */
export function unlockHolders(head: AuthState, serverId: string, now: number): UnlockHolder[] {
  return unlockHoldersFrom(head.body.credentials, (h) => head.records.get(h), serverId, now);
}

/** `unlockHolders` over bare entries and a record lookup (what the vectors carry). */
export function unlockHoldersFrom(
  credentials: readonly AuthCredentialEntry[],
  record: (recordHash: string) => Pick<CredentialRecord, "kemUnlockPub"> | undefined,
  serverId: string,
  now: number,
): UnlockHolder[] {
  const out: UnlockHolder[] = [];
  for (const c of credentials) {
    if (c.expiresAt !== undefined && now > c.expiresAt) continue;
    if (!c.permissions.some((p) => p === "unlock:*" || p === `unlock:${serverId}` || p === `lease:${serverId}`)) continue;
    if (c.kind === "share" && !(c.servers ?? []).includes(serverId)) continue;
    const rec = record(c.recordHash);
    if (!rec) continue;
    out.push({ id: c.id, recordHash: c.recordHash, kemUnlockPub: rec.kemUnlockPub });
  }
  out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return out;
}

/** `id:recordHash` of a holder, the unit keyd remembers per generation. */
export const holderKey = (h: Pick<UnlockHolder, "id" | "recordHash">): string => `${h.id}:${h.recordHash}`;

/**
 * §30.1: K_boot must rotate when a credential that received S for the current generation (`wrapped`, as
 * `holderKey`s) is not an unlock holder of the new head under the same record.
 */
export function needsShareRotation(wrapped: readonly string[], holders: readonly UnlockHolder[]): boolean {
  const now = new Set(holders.map(holderKey));
  return wrapped.some((k) => !now.has(k));
}

export interface UnlockWrapWire {
  v: 1;
  accountId: string;
  serverId: string;
  credId: string;
  shareGen: number;
  shareId: string;
  authVersion: number;
  sealed: string;
}

const WRAP_KEYS = ["v", "accountId", "serverId", "credId", "shareGen", "shareId", "authVersion", "sealed"] as const;

function wrapContext(w: Pick<UnlockWrapWire, "accountId" | "serverId" | "shareGen" | "credId" | "authVersion">): Bytes[] {
  return [hexToBytes(w.accountId), hexToBytes(w.serverId), u64be(w.shareGen), hexToBytes(w.credId), u64be(w.authVersion)];
}

export interface SealUnlockWrapInput {
  accountId: string;
  serverId: string;
  holder: Pick<UnlockHolder, "id" | "kemUnlockPub">;
  shareGen: number;
  shareId: string;
  authVersion: number;
  /** S = P ⊕ K_boot (64 bytes). */
  share: Bytes;
  issuedAt: number;
}

/** §30.2. `eseed` is for the vectors only. */
export function sealUnlockWrap(x: SealUnlockWrapInput, eseed?: Bytes): UnlockWrapWire {
  if (!isHexN(x.accountId, 16) || !isHexN(x.serverId, 32) || !isHexN(x.holder.id, 32) || !isHexN(x.shareId, 16)) refuse("bad-encoding");
  if (!isGen(x.shareGen) || !isGen(x.authVersion) || !isTime(x.issuedAt)) refuse("bad-encoding");
  if (x.share.length !== BOOT_SHARE_LEN) refuse("bad-encoding", "share length");
  const fields = { accountId: x.accountId, serverId: x.serverId, shareGen: x.shareGen, credId: x.holder.id, authVersion: x.authVersion };
  const opts = { purpose: TAG_DISK_UNLOCK_WRAP, senderKeyId: hexToBytes(x.serverId), issuedAt: x.issuedAt };
  const pk = hexToBytes(x.holder.kemUnlockPub);
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, wrapContext(fields), x.share, eseed) : hybridSeal(pk, opts, wrapContext(fields), x.share);
  return { v: 1, accountId: x.accountId, serverId: x.serverId, credId: x.holder.id, shareGen: x.shareGen, shareId: x.shareId, authVersion: x.authVersion, sealed: hex(sealed) };
}

export function parseUnlockWrap(x: unknown): UnlockWrapWire {
  if (!isObj(x)) return refuse("bad-encoding");
  if (x.v !== 1) refuse("unsupported-version", String(x.v));
  exactKeys(x, WRAP_KEYS);
  if (!isHexN(x.accountId, 16) || !isHexN(x.serverId, 32) || !isHexN(x.credId, 32) || !isHexN(x.shareId, 16)) refuse("bad-encoding");
  if (!isGen(x.shareGen) || !isGen(x.authVersion)) refuse("bad-encoding");
  if (typeof x.sealed !== "string" || x.sealed.length === 0 || x.sealed.length % 2 !== 0 || !isLowerHex(x.sealed)) refuse("bad-encoding", "sealed");
  return x as unknown as UnlockWrapWire;
}

/**
 * Opens a wrap with the credential's unlock KEM seed (the app side of §30.5 step 9's input): checks the wrap is for
 * `expect`'s account, server and credential (`wrong-server`), then returns S. Any cryptographic failure, including a
 * wire field changed after sealing (it is in the context), is `decrypt-failed`.
 */
export function openUnlockWrap(kemUnlockSeed: Bytes, wire: unknown, expect: { accountId: string; serverId: string; credId: string }): { share: Bytes; wrap: UnlockWrapWire } {
  const w = parseUnlockWrap(wire);
  if (w.accountId !== expect.accountId || w.serverId !== expect.serverId || w.credId !== expect.credId) refuse("wrong-server");
  try {
    const { header, plaintext } = hybridOpen(kemUnlockSeed, TAG_DISK_UNLOCK_WRAP, wrapContext(w), hexToBytes(w.sealed));
    if (hex(header.senderKeyId) !== w.serverId || plaintext.length !== BOOT_SHARE_LEN) refuse("decrypt-failed");
    return { share: plaintext, wrap: w };
  } catch (e) {
    if (e instanceof UnlockWrapError) throw e;
    return refuse("decrypt-failed");
  }
}

/** One wrap per unlock holder of `head` for `serverId`, all under the same generation. */
export function makeUnlockWraps(
  head: AuthState,
  serverId: string,
  x: { P: Bytes; kBoot: Bytes; shareGen: number; issuedAt: number },
  eseedFor?: (credId: string) => Bytes,
): { holders: UnlockHolder[]; shareId: string; wraps: UnlockWrapWire[] } {
  const holders = unlockHolders(head, serverId, x.issuedAt);
  const shareId = bootShareId(x.shareGen, x.kBoot);
  const S = xorShare(x.P, x.kBoot);
  try {
    const wraps = holders.map((h) =>
      sealUnlockWrap(
        { accountId: head.body.accountId, serverId, holder: h, shareGen: x.shareGen, shareId, authVersion: head.body.version, share: S, issuedAt: x.issuedAt },
        eseedFor?.(h.id),
      ),
    );
    return { holders, shareId, wraps };
  } finally {
    S.fill(0);
  }
}

// ── the deposit at .com (`POST /api/server/:serverId/unlock-wraps`) ────────

export interface UnlockWrapsDepositBody {
  v: 1;
  accountId: string;
  serverId: string;
  shareGen: number;
  shareId: string;
  authVersion: number;
  issuedAt: number;
  /** Sorted by credId; replaces every wrap `.com` held for this server. */
  wraps: UnlockWrapWire[];
}

export interface UnlockWrapsDeposit {
  body: UnlockWrapsDepositBody;
  /** STK hybrid signature, purpose `flagship/unlock-wraps-deposit/v1`, payload canonicalJson(body). */
  sig: string;
}

const DEPOSIT_KEYS = ["v", "accountId", "serverId", "shareGen", "shareId", "authVersion", "issuedAt", "wraps"] as const;

export function signUnlockWrapsDeposit(body: UnlockWrapsDepositBody, stkSecret: Bytes, opts: { deterministic?: boolean } = {}): UnlockWrapsDeposit {
  return { body, sig: hex(hybridSign(stkSecret, TAG_UNLOCK_WRAPS_DEPOSIT, canonicalJsonBytes(body), { deterministic: opts.deterministic })) };
}

/**
 * `.com`'s intake check (P04 stores what passes): shape, every wrap for this deposit's account, server, generation
 * and version, ids sorted and unique, and the STK hybrid signature of the server named in the path.
 */
export function verifyUnlockWrapsDeposit(x: unknown, stkPub: Bytes, serverId: string): UnlockWrapsDepositBody {
  if (!isObj(x) || !isObj(x.body)) return refuse("bad-encoding");
  exactKeys(x, ["body", "sig"]);
  const b = x.body;
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  exactKeys(b, DEPOSIT_KEYS);
  if (!isHexN(b.accountId, 16) || !isHexN(b.serverId, 32) || !isHexN(b.shareId, 16)) refuse("bad-encoding");
  if (!isGen(b.shareGen) || !isGen(b.authVersion) || !isTime(b.issuedAt) || !Array.isArray(b.wraps) || b.wraps.length > 1024) refuse("bad-encoding");
  if (b.serverId !== serverId) refuse("wrong-server");
  let prev = "";
  for (const raw of b.wraps as unknown[]) {
    const w = parseUnlockWrap(raw);
    if (w.accountId !== b.accountId || w.serverId !== b.serverId) refuse("wrong-server");
    if (w.shareGen !== b.shareGen || w.shareId !== b.shareId) refuse("share-gen-mismatch");
    if (w.authVersion !== b.authVersion) refuse("bad-encoding", "authVersion");
    if (w.credId <= prev) refuse("bad-encoding", "wraps not sorted");
    prev = w.credId;
  }
  if (typeof x.sig !== "string" || !isLowerHex(x.sig)) refuse("bad-encoding", "sig");
  try {
    hybridVerify(stkPub, TAG_UNLOCK_WRAPS_DEPOSIT, canonicalJsonBytes(b), hexToBytes(x.sig as string));
  } catch {
    refuse("bad-signature");
  }
  return b as unknown as UnlockWrapsDepositBody;
}
