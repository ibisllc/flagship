/**
 * keyd's disk passphrase `P` and boot share `K_boot` (pq-suites.md §30.1-§30.2; q01-plan-v2 P17).
 *
 * keyd keeps `P` (64 bytes, set once at install with the boot ceremony's token, `disk.provision`) and the current
 * `K_boot` in `boot-share.json` on the encrypted root. It never returns `P`. It returns a `K_boot` only so the daemon
 * can put it on `/boot` through the custody backend (keyd's sandbox has no `/boot` and no TPM); `K_boot` alone opens
 * nothing.
 *
 * `unlock.wraps` makes S = P ⊕ K_boot sealed to every unlock holder of a chain keyd verified itself (the same check
 * as `authority.project`, authority.ts) and signs the deposit for `.com` with the STK. keyd remembers, per
 * generation, which `credId:recordHash` ever received S (`wrapped`); when one of them is no longer a holder it starts
 * a new generation (`pending`) and makes the wraps under it. The daemon stores the new share on `/boot`, deposits,
 * then calls `boot.share.commit`; only then does keyd forget the old share. A crash in between leaves `pending`,
 * which the next `unlock.wraps` reuses.
 *
 * A keyslot change (§31.2 R2) moves P without a moment where `.com`'s wraps open nothing: `disk.keyslot.stage` names
 * the new passphrase while both keyslots open the disk, every later `unlock.wraps` wraps S under it, and only once
 * those wraps are deposited does the daemon kill the old keyslot and call `disk.keyslot.advance`, which makes the
 * staged passphrase keyd's P.
 *
 * The Rust backend (`rust/crates/flagship-keyd/src/boot_share.rs`) writes the same file byte for byte.
 */
import { randomBytes } from "node:crypto";
import {
  bootShareId,
  diskBackupManifestFields,
  holderKey,
  makeUnlockWraps,
  needsShareRotation,
  type AuthState,
  type DiskBackupManifestFields,
  type UnlockWrapsDepositBody,
} from "@flagship/protocol";

export const BOOT_SHARE_FILE = "boot-share.json";

const HEX64 = /^[0-9a-f]{128}$/;
const HOLDER = /^[0-9a-f]{64}:[0-9a-f]{64}$/;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const isGen = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;

export class BootShareError extends Error {
  constructor(
    /** "malformed" (bad request) or a reason for "forbidden". */
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface ShareGen {
  gen: number;
  key: string;
}

export interface BootShareState {
  v: 1;
  /** The LUKS passphrase, hex. */
  P: string;
  /** Which keyslot generation P is (1 at install, +1 per keyslot change; §31.2 R2), named in the disk-backup manifest. */
  keyslotGen: number;
  /** A keyslot change's new passphrase, hex, staged while both keyslots open the disk: the wraps are made under it. */
  nextP?: string;
  current: ShareGen;
  /** `credId:recordHash` that received S under `current`, sorted. */
  wrapped: string[];
  pending?: ShareGen & { wrapped: string[] };
}

function checkGen(x: unknown, what: string): ShareGen {
  if (!isObj(x) || !isGen(x.gen) || typeof x.key !== "string" || !HEX64.test(x.key)) throw new BootShareError("malformed", `bad ${what}`);
  return { gen: x.gen, key: x.key };
}

function checkWrapped(x: unknown): string[] {
  if (!Array.isArray(x) || !x.every((k) => typeof k === "string" && HOLDER.test(k))) throw new BootShareError("malformed", "bad wrapped list");
  return [...x] as string[];
}

export function checkBootShareState(x: unknown): BootShareState {
  if (!isObj(x) || x.v !== 1) throw new BootShareError("malformed", "not a boot share file");
  if (typeof x.P !== "string" || !HEX64.test(x.P)) throw new BootShareError("malformed", "bad passphrase");
  if (!isGen(x.keyslotGen)) throw new BootShareError("malformed", "bad keyslot generation");
  const s: BootShareState = { v: 1, P: x.P, keyslotGen: x.keyslotGen, current: checkGen(x.current, "current share"), wrapped: checkWrapped(x.wrapped) };
  if (x.nextP !== undefined) {
    if (typeof x.nextP !== "string" || !HEX64.test(x.nextP) || x.nextP === x.P) throw new BootShareError("malformed", "bad staged passphrase");
    s.nextP = x.nextP;
  }
  if (x.pending !== undefined) {
    const p = checkGen(x.pending, "pending share");
    if (p.gen !== s.current.gen + 1) throw new BootShareError("malformed", "the pending share is not the next generation");
    s.pending = { ...p, wrapped: checkWrapped((x.pending as Record<string, unknown>).wrapped) };
  }
  return s;
}

/** The file as stored, in a fixed field order (the Rust backend writes the same bytes). */
export function bootShareJson(s: BootShareState): string {
  return JSON.stringify({
    v: 1,
    P: s.P,
    keyslotGen: s.keyslotGen,
    ...(s.nextP ? { nextP: s.nextP } : {}),
    current: { gen: s.current.gen, key: s.current.key },
    wrapped: s.wrapped,
    ...(s.pending ? { pending: { gen: s.pending.gen, key: s.pending.key, wrapped: s.pending.wrapped } } : {}),
  });
}

export const shareRef = (g: ShareGen): { shareGen: number; shareId: string } => ({ shareGen: g.gen, shareId: bootShareId(g.gen, Buffer.from(g.key, "hex")) });

/** `disk.provision`: the first state from the install's passphrase. */
export function provisionBootShare(passphrase: Uint8Array, key: Uint8Array = randomBytes(64)): BootShareState {
  if (passphrase.length !== 64) throw new BootShareError("malformed", "the disk passphrase must be 64 bytes");
  if (key.length !== 64) throw new BootShareError("malformed", "the boot share must be 64 bytes");
  return { v: 1, P: Buffer.from(passphrase).toString("hex"), keyslotGen: 1, current: { gen: 1, key: Buffer.from(key).toString("hex") }, wrapped: [] };
}

export interface WrapsResult {
  state: BootShareState;
  body: UnlockWrapsDepositBody;
  /** Set while a rotation is open: the new share for /boot (stays set until `boot.share.commit`). */
  newShare: ShareGen | null;
  rotated: boolean;
}

/**
 * `unlock.wraps` after the chain check: decides rotation, makes the wraps under the generation the box will serve
 * next, and records who received S. `newKey` is for tests only.
 */
export function wrapsForKeyd(s: BootShareState, head: AuthState, serverId: string, now: number, newKey?: Uint8Array): WrapsResult {
  let state: BootShareState = { ...s, wrapped: [...s.wrapped], ...(s.pending ? { pending: { ...s.pending, wrapped: [...s.pending.wrapped] } } : {}) };
  // A staged keyslot change: both keyslots open the disk, and the wraps already name the passphrase that stays.
  const P = Buffer.from(state.nextP ?? state.P, "hex");
  let rotated = false;
  try {
    const probe = makeUnlockWraps(head, serverId, { P, kBoot: Buffer.from(state.current.key, "hex"), shareGen: state.current.gen, issuedAt: now });
    // A rotation is due when someone who received S under the current share, or under an open rotation's share (its
    // wraps may already be at .com), is no longer a holder. An open rotation is restarted with a fresh key under the
    // same generation number: that share was never in a projection, so nothing on /boot or in a lease relies on it.
    const stale = state.pending ? needsShareRotation(state.pending.wrapped, probe.holders) : needsShareRotation(state.wrapped, probe.holders);
    if (stale) {
      const key = newKey ?? randomBytes(64);
      if (key.length !== 64) throw new BootShareError("malformed", "the boot share must be 64 bytes");
      state.pending = { gen: state.current.gen + 1, key: Buffer.from(key).toString("hex"), wrapped: [] };
      rotated = true;
    }
    const g = state.pending ?? state.current;
    const made = g === state.current ? probe : makeUnlockWraps(head, serverId, { P, kBoot: Buffer.from(g.key, "hex"), shareGen: g.gen, issuedAt: now });
    const keys = made.holders.map(holderKey);
    if (state.pending) state.pending.wrapped = union(state.pending.wrapped, keys);
    else state.wrapped = union(state.wrapped, keys);
    const body: UnlockWrapsDepositBody = {
      v: 1,
      accountId: head.body.accountId,
      serverId,
      shareGen: g.gen,
      shareId: made.shareId,
      authVersion: head.body.version,
      issuedAt: now,
      wraps: made.wraps,
    };
    return { state, body, newShare: state.pending ? { gen: state.pending.gen, key: state.pending.key } : null, rotated };
  } finally {
    P.fill(0);
  }
}

/** `boot.share.commit`: the pending generation becomes current once its wraps are deposited and it is on /boot. */
export function commitBootShare(s: BootShareState, shareGen: unknown): { state: BootShareState; retired: number } {
  if (!isGen(shareGen)) throw new BootShareError("malformed", "bad shareGen");
  if (!s.pending) {
    if (shareGen === s.current.gen) return { state: s, retired: 0 };
    throw new BootShareError("share-gen-mismatch", "no rotation is open for that generation");
  }
  if (shareGen !== s.pending.gen) throw new BootShareError("share-gen-mismatch", "no rotation is open for that generation");
  return {
    state: { v: 1, P: s.P, keyslotGen: s.keyslotGen, ...(s.nextP ? { nextP: s.nextP } : {}), current: { gen: s.pending.gen, key: s.pending.key }, wrapped: s.pending.wrapped },
    retired: s.current.gen,
  };
}

function union(a: readonly string[], b: readonly string[]): string[] {
  return [...new Set([...a, ...b])].sort();
}

/**
 * `disk.backup.sign` (§31.2 R2): the manifest fields for a backup the daemon sealed, with keyd's own generation. With
 * no `next`, the backup is of keyd's P at its generation (install). With `next`, it is of the passphrase a keyslot
 * change is moving to: generation + 1, or keyd's generation when keyd already moved to it. keyd commits to the
 * passphrase it is shown and never returns P; the box tests a passphrase against LUKS before it seals it.
 */
export function diskBackupManifestForKeyd(s: BootShareState, backup: unknown, next: Uint8Array | undefined, issuedAt: number): DiskBackupManifestFields {
  const P = Buffer.from(s.P, "hex");
  try {
    if (!next) return diskBackupManifestFields(backup as never, s.keyslotGen, P, issuedAt);
    if (next.length !== 64) throw new BootShareError("malformed", "the disk passphrase must be 64 bytes");
    return diskBackupManifestFields(backup as never, P.equals(Buffer.from(next)) ? s.keyslotGen : s.keyslotGen + 1, next, issuedAt);
  } finally {
    P.fill(0);
  }
}

/**
 * `disk.keyslot.stage`: the new keyslot opens the disk next to the old one; from now on the wraps are made under
 * `next`. `already` when keyd holds `next` as P (the change is done) or has staged it. A different staged passphrase
 * is replaced: an unfinished change is either finished or taken back before a new one starts (diskRekey.ts), and a
 * staged one is only ever finished.
 */
export function stageKeyslot(s: BootShareState, current: Uint8Array, next: Uint8Array): { state: BootShareState; already: boolean } {
  if (current.length !== 64 || next.length !== 64) throw new BootShareError("malformed", "the disk passphrase must be 64 bytes");
  const P = Buffer.from(s.P, "hex");
  const N = Buffer.from(next);
  try {
    if (P.equals(N) || (s.nextP !== undefined && s.nextP === N.toString("hex"))) return { state: s, already: true };
    if (!P.equals(Buffer.from(current))) throw new BootShareError("keyslot-mismatch", "the current passphrase is not the one keyd holds");
    return { state: { ...s, nextP: N.toString("hex") }, already: false };
  } finally {
    P.fill(0);
    N.fill(0);
  }
}

/**
 * `disk.keyslot.advance`: once the old keyslot is gone, the staged passphrase becomes keyd's P at the next generation.
 * `already` when keyd already holds `next` (a retried step). The wraps were made under it while it was staged, so the
 * wrapped lists stay: everyone in them received S under one of the two passphrases.
 */
export function advanceKeyslot(s: BootShareState, current: Uint8Array, next: Uint8Array): { state: BootShareState; already: boolean } {
  if (current.length !== 64 || next.length !== 64) throw new BootShareError("malformed", "the disk passphrase must be 64 bytes");
  const P = Buffer.from(s.P, "hex");
  const N = Buffer.from(next);
  try {
    if (P.equals(N)) return { state: s, already: true };
    if (!P.equals(Buffer.from(current))) throw new BootShareError("keyslot-mismatch", "the current passphrase is not the one keyd holds");
    const staged = s.nextP;
    if (staged === undefined || staged !== N.toString("hex")) throw new BootShareError("keyslot-not-staged", "the new passphrase was not staged before the old keyslot went");
    const { nextP: _staged, ...rest } = s;
    return { state: { ...rest, P: staged, keyslotGen: s.keyslotGen + 1 }, already: false };
  } finally {
    P.fill(0);
    N.fill(0);
  }
}
