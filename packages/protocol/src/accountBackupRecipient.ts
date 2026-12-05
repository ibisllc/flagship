/**
 * The account backup recipient and the disk-key backup (pq-suites.md §31.1-§31.2; Q01 P23, review §2).
 *
 *   PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
 *   seed = HKDF-Expand-SHA256(PRK, "flagship/disk-backup/x-wing/v1", 32)
 *   (sk, pk) = X-Wing.KeyGen(seed); keyId = keyId(0x0001, pk)
 *
 * `pk` and `keyId` live in the authorization state's `accountBackupRecipient`. A sealer (the installer, keyd) takes
 * them from a verified state or from the recipe that pins the account, never from a relay answer, and checks the
 * key id against the key before sealing (`checkAccountBackupRecipient`).
 *
 * The disk-key backup is `flagship/hybrid-seal/v1` to that key, purpose `flagship/disk-backup/v3`, sender key id =
 * serverId, context [accountId(16), serverId(32), u16be(3), recipientKeyId(32)], header issuedAt, plaintext the
 * 64-byte disk passphrase P. The purpose and the recipient key id are in the header (KDF info and AAD); the account
 * and server ids are in the KDF info, so a copy opened for another account or server fails to decrypt.
 * Vectors: test-vectors/account-backup-v3 (scripts/q01-vectors/account-backup-v3.mjs).
 */
import { extract, expand } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  HYBRID_SEAL_ENC_LEN,
  HYBRID_SEAL_TAG_LEN,
  PqHybridError,
  SUITE_HYBRID_SEAL_V1,
  decodeEnvelope,
  hybridOpen,
  hybridSeal,
  hybridSealKeygen,
  hybridSealWithRandomness,
  parseHybridSealPublicKey,
  pqKeyId,
} from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const ACCOUNT_BACKUP_RECIPIENT_INFO = "flagship/disk-backup/x-wing/v1";
export const PURPOSE_DISK_BACKUP_V3 = "flagship/disk-backup/v3";
export const DISK_BACKUP_FORMAT_VERSION = 3;
export const DISK_BACKUP_PASSPHRASE_LEN = 64;

export type DiskBackupErrorCode =
  | "bad-encoding"
  | "unsupported-version"
  | "bad-public-key"
  | "wrong-server"
  | "decrypt-failed"
  | "bad-signature"
  | "backup-generation";

export class DiskBackupError extends Error {
  constructor(readonly code: DiskBackupErrorCode) {
    super(code);
    this.name = "DiskBackupError";
  }
}
const fail = (code: DiskBackupErrorCode): never => {
  throw new DiskBackupError(code);
};

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string): Bytes => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const isHexOf = (v: unknown, bytes: number): v is string => typeof v === "string" && v.length === bytes * 2 && HEX.test(v);
const eq = (a: Bytes, b: Bytes) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The recipient's X-Wing seed from the UMK (admin phone or recovery surface only, §26.3). */
export function deriveAccountBackupSeed(umk: Bytes): Bytes {
  if (umk.length !== 32) fail("bad-encoding");
  return expand(sha256, extract(sha256, umk, new Uint8Array(32)), enc.encode(ACCOUNT_BACKUP_RECIPIENT_INFO), 32);
}

export interface AccountBackupRecipient {
  keyId: string;
  xwingPub: string;
}

/** The state's `accountBackupRecipient` for a UMK. */
export function accountBackupRecipient(umk: Bytes): AccountBackupRecipient {
  const seed = deriveAccountBackupSeed(umk);
  try {
    const pk = hybridSealKeygen(seed).publicKey;
    return { keyId: toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk)), xwingPub: toHex(pk) };
  } finally {
    seed.fill(0);
  }
}

/** A sealer's check of the recipient it was handed: a valid X-Wing key whose id is the stated id. Returns pk. */
export function checkAccountBackupRecipient(r: unknown): Bytes {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return fail("bad-encoding");
  const o = r as Record<string, unknown>;
  if (!isHexOf(o.keyId, 32) || typeof o.xwingPub !== "string" || !HEX.test(o.xwingPub)) return fail("bad-encoding");
  let pk: Bytes;
  try {
    pk = parseHybridSealPublicKey(fromHex(o.xwingPub));
  } catch {
    return fail("bad-public-key");
  }
  if (toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk)) !== o.keyId) fail("bad-public-key");
  return pk;
}

export interface DiskBackupWire {
  v: 3;
  accountId: string;
  serverId: string;
  recipientKeyId: string;
  umkEpoch: number;
  issuedAt: number;
  sealed: string;
}

const WIRE_KEYS = "accountId,issuedAt,recipientKeyId,sealed,serverId,umkEpoch,v";

function context(accountId: string, serverId: string, recipientKeyId: string): Bytes[] {
  return [fromHex(accountId), fromHex(serverId), Uint8Array.of(0, DISK_BACKUP_FORMAT_VERSION), fromHex(recipientKeyId)];
}

function checkIds(accountId: unknown, serverId: unknown): void {
  if (!isHexOf(accountId, 16) || !isHexOf(serverId, 32)) fail("bad-encoding");
}

/** Seals P for the account (install-helper at install, keyd at a keyslot change or `umk-rotate`). */
export function sealDiskBackup(args: {
  recipient: AccountBackupRecipient;
  accountId: string;
  serverId: string;
  umkEpoch: number;
  issuedAt: number;
  passphrase: Bytes;
  /** Vectors only. */
  eseed?: Bytes;
}): DiskBackupWire {
  const pk = checkAccountBackupRecipient(args.recipient);
  checkIds(args.accountId, args.serverId);
  if (!Number.isSafeInteger(args.umkEpoch) || args.umkEpoch < 1) fail("bad-encoding");
  if (!Number.isSafeInteger(args.issuedAt) || args.issuedAt < 0) fail("bad-encoding");
  if (args.passphrase.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("bad-encoding");
  const opts = { purpose: PURPOSE_DISK_BACKUP_V3, senderKeyId: fromHex(args.serverId), issuedAt: args.issuedAt };
  const ctx = context(args.accountId, args.serverId, args.recipient.keyId);
  const sealed = args.eseed
    ? hybridSealWithRandomness(pk, opts, ctx, args.passphrase, args.eseed)
    : hybridSeal(pk, opts, ctx, args.passphrase);
  return {
    v: 3,
    accountId: args.accountId,
    serverId: args.serverId,
    recipientKeyId: args.recipient.keyId,
    umkEpoch: args.umkEpoch,
    issuedAt: args.issuedAt,
    sealed: toHex(sealed),
  };
}

/**
 * The public shape check (`.com` on PUT, any reader before opening): exact keys, `v` 3 (else
 * `unsupported-version`), and an envelope whose header agrees with the wire: suite, purpose, sender = serverId,
 * recipient = recipientKeyId, issuedAt, and a 64-byte plaintext.
 */
export function parseDiskBackup(wire: unknown): DiskBackupWire {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) return fail("bad-encoding");
  const o = wire as Record<string, unknown>;
  if (o.v !== DISK_BACKUP_FORMAT_VERSION) fail(typeof o.v === "number" ? "unsupported-version" : "bad-encoding");
  if (Object.keys(o).sort().join(",") !== WIRE_KEYS) fail("bad-encoding");
  checkIds(o.accountId, o.serverId);
  if (!isHexOf(o.recipientKeyId, 32)) fail("bad-encoding");
  if (!Number.isSafeInteger(o.umkEpoch) || (o.umkEpoch as number) < 1) fail("bad-encoding");
  if (!Number.isSafeInteger(o.issuedAt) || (o.issuedAt as number) < 0) fail("bad-encoding");
  if (typeof o.sealed !== "string" || !HEX.test(o.sealed)) fail("bad-encoding");
  const w = o as unknown as DiskBackupWire;
  let header;
  try {
    header = decodeEnvelope(fromHex(w.sealed)).header;
  } catch {
    return fail("bad-encoding");
  }
  if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== PURPOSE_DISK_BACKUP_V3) fail("unsupported-version");
  if (!eq(header.senderKeyId, fromHex(w.serverId))) fail("bad-encoding");
  if (!header.recipientKeyId || toHex(header.recipientKeyId) !== w.recipientKeyId) fail("bad-encoding");
  if (header.issuedAt !== w.issuedAt) fail("bad-encoding");
  if (header.bodyLen !== HYBRID_SEAL_ENC_LEN + DISK_BACKUP_PASSPHRASE_LEN + HYBRID_SEAL_TAG_LEN) fail("bad-encoding");
  return w;
}

/**
 * Opens a disk-key backup with the UMK, for the server and account the caller expects (from its verified state,
 * never from the wire): another server's copy is `wrong-server`; a copy whose envelope was made for another
 * account, server or recipient fails as `decrypt-failed`.
 */
export function openDiskBackup(args: { umk: Bytes; wire: unknown; expect: { accountId: string; serverId: string } }): Bytes {
  const w = parseDiskBackup(args.wire);
  checkIds(args.expect.accountId, args.expect.serverId);
  if (w.serverId !== args.expect.serverId) fail("wrong-server");
  const seed = deriveAccountBackupSeed(args.umk);
  try {
    const mine = toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, hybridSealKeygen(seed).publicKey));
    if (mine !== w.recipientKeyId) fail("decrypt-failed");
    const { plaintext } = hybridOpen(seed, PURPOSE_DISK_BACKUP_V3, context(args.expect.accountId, args.expect.serverId, mine), fromHex(w.sealed));
    if (plaintext.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("decrypt-failed");
    return plaintext;
  } catch (e) {
    if (e instanceof DiskBackupError) throw e;
    if (e instanceof PqHybridError) fail("decrypt-failed");
    throw e;
  } finally {
    seed.fill(0);
  }
}
