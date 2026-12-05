/**
 * The disk-backup manifest (pq-suites.md §31.2 R2, re-review finding 4; Q01 P23): the box's own statement, signed
 * with its STK hybrid key, of which disk-key backup it deposited.
 *
 *   pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
 *   manifest = flagship/disk-backup-manifest/v1|<accountId>|<serverId>|<recipientKeyId>|<umkEpoch>|<keyslotGen>
 *              |<pCommit hex>|<sha256(sealed) hex>|<issuedAt>
 *   wire     = { v: 1, accountId, serverId, recipientKeyId, umkEpoch, keyslotGen, pCommit, sealedDigest, issuedAt, sig }
 *
 * The envelope (accountBackupRecipient.ts) binds context but not the producer: anyone can seal some P to the public
 * recipient under any sender id. The manifest adds who made it (the STK the verifier takes from the effective head,
 * never from a relay), which generation of the keyslot it is, the epoch, the exact ciphertext and a commitment to P,
 * so a UMK holder can check what it opened without the box revealing P. Vectors: test-vectors/disk-backup-manifest
 * (scripts/q01-vectors/disk-backup-manifest.mjs).
 */
import { sha256 } from "@noble/hashes/sha256";
import { DISK_BACKUP_PASSPHRASE_LEN, DiskBackupError, openDiskBackup, parseDiskBackup, type DiskBackupErrorCode, type DiskBackupWire } from "./accountBackupRecipient.js";
import type { AuthStateBody } from "./authState.js";
import { HYBRID_SIG_LEN, hybridSign, hybridVerify } from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const PURPOSE_DISK_BACKUP_MANIFEST = "flagship/disk-backup-manifest/v1";
export const TAG_DISK_BACKUP_PCOMMIT = "flagship/disk-backup-pcommit/v1";

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string): Bytes => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const isHexOf = (v: unknown, bytes: number): v is string => typeof v === "string" && v.length === bytes * 2 && HEX.test(v);
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
const fail = (code: DiskBackupErrorCode): never => {
  throw new DiskBackupError(code);
};

export interface DiskBackupManifestFields {
  accountId: string;
  serverId: string;
  recipientKeyId: string;
  umkEpoch: number;
  keyslotGen: number;
  pCommit: string;
  sealedDigest: string;
  issuedAt: number;
}

export interface DiskBackupManifestWire extends DiskBackupManifestFields {
  v: 1;
  sig: string;
}

const WIRE_KEYS = "accountId,issuedAt,keyslotGen,pCommit,recipientKeyId,sealedDigest,serverId,sig,umkEpoch,v";

function u64be(n: number): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** The commitment to P a UMK holder checks after opening (P is 64 random bytes, so it reveals nothing). */
export function diskBackupPCommit(serverId: string, keyslotGen: number, passphrase: Bytes): string {
  if (!isHexOf(serverId, 32) || !isCount(keyslotGen) || passphrase.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("bad-encoding");
  const tag = enc.encode(TAG_DISK_BACKUP_PCOMMIT);
  const msg = new Uint8Array(1 + tag.length + 32 + 8 + passphrase.length);
  msg[0] = tag.length;
  msg.set(tag, 1);
  msg.set(fromHex(serverId), 1 + tag.length);
  msg.set(u64be(keyslotGen), 1 + tag.length + 32);
  msg.set(passphrase, 1 + tag.length + 40);
  try {
    return toHex(sha256(msg));
  } finally {
    msg.fill(0);
  }
}

/** SHA-256 of the envelope bytes (`sealed`), hex. */
export function diskBackupSealedDigest(backup: DiskBackupWire): string {
  return toHex(sha256(fromHex(backup.sealed)));
}

function checkFields(f: Record<string, unknown>): void {
  if (!isHexOf(f.accountId, 16) || !isHexOf(f.serverId, 32) || !isHexOf(f.recipientKeyId, 32)) fail("bad-encoding");
  if (!isCount(f.umkEpoch) || !isCount(f.keyslotGen)) fail("bad-encoding");
  if (!isHexOf(f.pCommit, 32) || !isHexOf(f.sealedDigest, 32)) fail("bad-encoding");
  if (typeof f.issuedAt !== "number" || !Number.isSafeInteger(f.issuedAt) || f.issuedAt < 0) fail("bad-encoding");
}

/** The signed statement (UTF-8 of the pipe-joined fields). */
export function diskBackupManifestStatement(f: DiskBackupManifestFields): Bytes {
  checkFields(f as unknown as Record<string, unknown>);
  return enc.encode(
    [PURPOSE_DISK_BACKUP_MANIFEST, f.accountId, f.serverId, f.recipientKeyId, f.umkEpoch, f.keyslotGen, f.pCommit, f.sealedDigest, f.issuedAt].join("|"),
  );
}

/** The manifest fields for a backup the box just sealed, at keyslot generation `keyslotGen`. */
export function diskBackupManifestFields(backup: DiskBackupWire, keyslotGen: number, passphrase: Bytes, issuedAt: number): DiskBackupManifestFields {
  const w = parseDiskBackup(backup);
  return {
    accountId: w.accountId,
    serverId: w.serverId,
    recipientKeyId: w.recipientKeyId,
    umkEpoch: w.umkEpoch,
    keyslotGen,
    pCommit: diskBackupPCommit(w.serverId, keyslotGen, passphrase),
    sealedDigest: diskBackupSealedDigest(w),
    issuedAt,
  };
}

/** Signs with a signer that holds the STK elsewhere (keyd): `sign(purpose, statement)` returns the hybrid signature. */
export async function signDiskBackupManifestWith(
  f: DiskBackupManifestFields,
  sign: (purpose: string, statement: Bytes) => Promise<Bytes> | Bytes,
): Promise<DiskBackupManifestWire> {
  const sig = await sign(PURPOSE_DISK_BACKUP_MANIFEST, diskBackupManifestStatement(f));
  if (sig.length !== HYBRID_SIG_LEN) fail("bad-signature");
  return { v: 1, ...f, sig: toHex(sig) };
}

/** Signs with the STK hybrid secret key (edSeed ‖ mldsaSeed) in memory (the installer). */
export function signDiskBackupManifest(f: DiskBackupManifestFields, stkSecret: Bytes, opts: { deterministic?: boolean } = {}): DiskBackupManifestWire {
  const sig = hybridSign(stkSecret, PURPOSE_DISK_BACKUP_MANIFEST, diskBackupManifestStatement(f), opts);
  return { v: 1, ...f, sig: toHex(sig) };
}

/** The public shape check (`.com` on PUT, any reader before verifying). */
export function parseDiskBackupManifest(wire: unknown): DiskBackupManifestWire {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) return fail("bad-encoding");
  const o = wire as Record<string, unknown>;
  if (o.v !== 1) fail(typeof o.v === "number" ? "unsupported-version" : "bad-encoding");
  if (Object.keys(o).sort().join(",") !== WIRE_KEYS) fail("bad-encoding");
  checkFields(o);
  if (!isHexOf(o.sig, HYBRID_SIG_LEN)) fail("bad-encoding");
  return o as unknown as DiskBackupManifestWire;
}

/** The manifest's signature under a hybrid STK public key (stkEd ‖ stkMldsa), and that it describes `backup`. */
export function checkDiskBackupManifest(manifestWire: unknown, backupWire: unknown, stkPub: Bytes): { manifest: DiskBackupManifestWire; backup: DiskBackupWire } {
  const m = parseDiskBackupManifest(manifestWire);
  const b = parseDiskBackup(backupWire);
  try {
    hybridVerify(stkPub, PURPOSE_DISK_BACKUP_MANIFEST, diskBackupManifestStatement(m), fromHex(m.sig));
  } catch {
    fail("bad-signature");
  }
  if (m.accountId !== b.accountId || m.serverId !== b.serverId || m.recipientKeyId !== b.recipientKeyId || m.umkEpoch !== b.umkEpoch) {
    fail("bad-encoding");
  }
  if (m.sealedDigest !== diskBackupSealedDigest(b)) fail("bad-encoding");
  return { manifest: m, backup: b };
}

export interface DiskBackupExpect {
  accountId: string;
  serverId: string;
  /** The newest keyslot generation this verifier has evidence of (box heartbeat, `.com` status, its own memory). */
  minKeyslotGen?: number;
}

/**
 * Verifies a deposited copy before opening it (§31.2 R2 "Verifying a copy"): the server is listed in the effective
 * head and the manifest verifies under its STK from there; account, server, recipient (the head's
 * `accountBackupRecipient.keyId`) and `umkEpoch` (the head's) match; the digest matches the ciphertext; the
 * generation is not older than the evidence (`backup-generation`). The context values come from the caller's own
 * expectations (R-1), never from the wire.
 */
export function verifyDiskBackupCopy(args: { head: AuthStateBody; backup: unknown; manifest: unknown; expect: DiskBackupExpect }): {
  manifest: DiskBackupManifestWire;
  backup: DiskBackupWire;
} {
  const { head, expect } = args;
  if (head.accountId !== expect.accountId) fail("wrong-server");
  const server = head.servers.find((s) => s.serverId === expect.serverId);
  if (!server) fail("wrong-server");
  const r = checkDiskBackupManifest(args.manifest, args.backup, fromHex(server!.stkEd + server!.stkMldsa));
  if (r.manifest.serverId !== expect.serverId) fail("wrong-server");
  if (r.manifest.accountId !== expect.accountId) fail("bad-encoding");
  if (r.manifest.recipientKeyId !== head.accountBackupRecipient.keyId || r.manifest.umkEpoch !== head.umkEpoch) fail("bad-encoding");
  if (expect.minKeyslotGen !== undefined && r.manifest.keyslotGen < expect.minKeyslotGen) fail("backup-generation");
  return r;
}

/** After opening: the plaintext is the passphrase the box committed to (`decrypt-failed` otherwise). */
export function checkDiskBackupPassphrase(manifest: DiskBackupManifestFields, passphrase: Bytes): void {
  if (passphrase.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("decrypt-failed");
  if (diskBackupPCommit(manifest.serverId, manifest.keyslotGen, passphrase) !== manifest.pCommit) fail("decrypt-failed");
}

/** Verify, open with the UMK and check the commitment: what a restore and the reopen check both do. */
export function openVerifiedDiskBackup(args: { umk: Bytes; head: AuthStateBody; backup: unknown; manifest: unknown; expect: DiskBackupExpect }): {
  passphrase: Bytes;
  manifest: DiskBackupManifestWire;
} {
  const v = verifyDiskBackupCopy(args);
  const passphrase = openDiskBackup({ umk: args.umk, wire: v.backup, expect: { accountId: args.expect.accountId, serverId: args.expect.serverId } });
  try {
    checkDiskBackupPassphrase(v.manifest, passphrase);
  } catch (e) {
    passphrase.fill(0);
    throw e;
  }
  return { passphrase, manifest: v.manifest };
}

/**
 * keyd's report of the disk's current keyslot generation (§31.2 R2 "evidence"), STK hybrid-signed and carried on the
 * heartbeat: `.com` keeps the newest it verified, and a verifier refuses a deposited copy older than it
 * (`backup-generation`).
 *
 *   flagship/disk-keyslot/v1|<serverId>|<keyslotGen>|<issuedAt>
 */
export const PURPOSE_DISK_KEYSLOT = "flagship/disk-keyslot/v1";

export interface DiskKeyslotReport {
  serverId: string;
  keyslotGen: number;
  issuedAt: number;
  sig: string;
}

export function diskKeyslotStatement(r: Pick<DiskKeyslotReport, "serverId" | "keyslotGen" | "issuedAt">): Bytes {
  if (!isHexOf(r.serverId, 32) || !isCount(r.keyslotGen) || !Number.isSafeInteger(r.issuedAt) || r.issuedAt < 0) fail("bad-encoding");
  return enc.encode([PURPOSE_DISK_KEYSLOT, r.serverId, r.keyslotGen, r.issuedAt].join("|"));
}

/** Parses and verifies a keyslot report under the server's hybrid STK (stkEd ‖ stkMldsa). */
export function verifyDiskKeyslotReport(wire: unknown, stkPub: Bytes): DiskKeyslotReport {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) return fail("bad-encoding");
  const o = wire as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== "issuedAt,keyslotGen,serverId,sig" || !isHexOf(o.sig, HYBRID_SIG_LEN)) fail("bad-encoding");
  const r = o as unknown as DiskKeyslotReport;
  const statement = diskKeyslotStatement(r);
  try {
    hybridVerify(stkPub, PURPOSE_DISK_KEYSLOT, statement, fromHex(r.sig));
  } catch {
    fail("bad-signature");
  }
  return { serverId: r.serverId, keyslotGen: r.keyslotGen, issuedAt: r.issuedAt, sig: r.sig };
}
