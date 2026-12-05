// The account backup recipient and the disk-key backup (pq-suites.md §31.1-§31.2; Q01 P23). Same bytes and codes as
// packages/protocol/src/accountBackupRecipient.ts:
//   PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
//   seed = HKDF-Expand-SHA256(PRK, "flagship/disk-backup/x-wing/v1", 32)
//   (sk, pk) = X-Wing.KeyGen(seed); keyId = keyId(0x0001, pk)
// Only the admin device and the recovery surface derive it (§26.3). The backup is `flagship/hybrid-seal/v1` to that
// key, purpose `flagship/disk-backup/v3`, sender key id = serverId, context [accountId(16), serverId(32), u16be(3),
// recipientKeyId(32)]; plaintext the 64-byte disk passphrase. Routine unlocks never use it.
// Vectors: packages/protocol/test-vectors/account-backup-v3.

import { hkdf, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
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
} from "./voiciCore.js";

export const ACCOUNT_BACKUP_RECIPIENT_INFO = "flagship/disk-backup/x-wing/v1";
export const PURPOSE_DISK_BACKUP_V3 = "flagship/disk-backup/v3";
export const DISK_BACKUP_FORMAT_VERSION = 3;
export const DISK_BACKUP_PASSPHRASE_LEN = 64;

/** `code`: bad-encoding | unsupported-version | bad-public-key | wrong-server | decrypt-failed. */
export class DiskBackupError extends Error {
  constructor(code) {
    super(code);
    this.name = "DiskBackupError";
    this.code = code;
  }
}
const fail = (code) => {
  throw new DiskBackupError(code);
};

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const isHexOf = (v, bytes) => typeof v === "string" && v.length === bytes * 2 && HEX.test(v);
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const WIRE_KEYS = "accountId,issuedAt,recipientKeyId,sealed,serverId,umkEpoch,v";

/** The recipient's X-Wing seed from the UMK. */
export function deriveAccountBackupSeed(umk) {
  if (!(umk instanceof Uint8Array) || umk.length !== 32) fail("bad-encoding");
  return hkdf(sha256, umk, new Uint8Array(32), enc.encode(ACCOUNT_BACKUP_RECIPIENT_INFO), 32);
}

/** The authorization state's `accountBackupRecipient` for a UMK: `{ keyId, xwingPub }`. */
export function accountBackupRecipient(umk) {
  const seed = deriveAccountBackupSeed(umk);
  try {
    const pk = hybridSealKeygen(seed).publicKey;
    return { keyId: toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk)), xwingPub: toHex(pk) };
  } finally {
    seed.fill(0);
  }
}

/** A sealer's check of the recipient it was handed: a valid X-Wing key whose id is the stated id. Returns pk. */
export function checkAccountBackupRecipient(r) {
  if (typeof r !== "object" || r === null || Array.isArray(r)) fail("bad-encoding");
  if (!isHexOf(r.keyId, 32) || typeof r.xwingPub !== "string" || !HEX.test(r.xwingPub)) fail("bad-encoding");
  let pk;
  try {
    pk = parseHybridSealPublicKey(fromHex(r.xwingPub));
  } catch {
    fail("bad-public-key");
  }
  if (toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk)) !== r.keyId) fail("bad-public-key");
  return pk;
}

function context(accountId, serverId, recipientKeyId) {
  return [fromHex(accountId), fromHex(serverId), Uint8Array.of(0, DISK_BACKUP_FORMAT_VERSION), fromHex(recipientKeyId)];
}

function checkIds(accountId, serverId) {
  if (!isHexOf(accountId, 16) || !isHexOf(serverId, 32)) fail("bad-encoding");
}

/** Seals the disk passphrase for the account. `eseed` is for vectors only. */
export function sealDiskBackup({ recipient, accountId, serverId, umkEpoch, issuedAt, passphrase, eseed }) {
  const pk = checkAccountBackupRecipient(recipient);
  checkIds(accountId, serverId);
  if (!Number.isSafeInteger(umkEpoch) || umkEpoch < 1) fail("bad-encoding");
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) fail("bad-encoding");
  if (!(passphrase instanceof Uint8Array) || passphrase.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("bad-encoding");
  const opts = { purpose: PURPOSE_DISK_BACKUP_V3, senderKeyId: fromHex(serverId), issuedAt };
  const ctx = context(accountId, serverId, recipient.keyId);
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, ctx, passphrase, eseed) : hybridSeal(pk, opts, ctx, passphrase);
  return { v: 3, accountId, serverId, recipientKeyId: recipient.keyId, umkEpoch, issuedAt, sealed: toHex(sealed) };
}

/**
 * The public shape check: exact keys, `v` 3 (else `unsupported-version`), and an envelope whose header agrees with
 * the wire (suite, purpose, sender = serverId, recipient = recipientKeyId, issuedAt, a 64-byte plaintext).
 */
export function parseDiskBackup(wire) {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) fail("bad-encoding");
  const o = wire;
  if (o.v !== DISK_BACKUP_FORMAT_VERSION) fail(typeof o.v === "number" ? "unsupported-version" : "bad-encoding");
  if (Object.keys(o).sort().join(",") !== WIRE_KEYS) fail("bad-encoding");
  checkIds(o.accountId, o.serverId);
  if (!isHexOf(o.recipientKeyId, 32)) fail("bad-encoding");
  if (!Number.isSafeInteger(o.umkEpoch) || o.umkEpoch < 1) fail("bad-encoding");
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt < 0) fail("bad-encoding");
  if (typeof o.sealed !== "string" || !HEX.test(o.sealed)) fail("bad-encoding");
  let header;
  try {
    header = decodeEnvelope(fromHex(o.sealed)).header;
  } catch {
    fail("bad-encoding");
  }
  if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== PURPOSE_DISK_BACKUP_V3) fail("unsupported-version");
  if (!eq(header.senderKeyId, fromHex(o.serverId))) fail("bad-encoding");
  if (!header.recipientKeyId || toHex(header.recipientKeyId) !== o.recipientKeyId) fail("bad-encoding");
  if (header.issuedAt !== o.issuedAt) fail("bad-encoding");
  if (header.bodyLen !== HYBRID_SEAL_ENC_LEN + DISK_BACKUP_PASSPHRASE_LEN + HYBRID_SEAL_TAG_LEN) fail("bad-encoding");
  return o;
}

/**
 * Opens a disk-key backup with the UMK for the account and server the caller expects (from its verified state, never
 * the wire): another server's copy is `wrong-server`; one made for another account, server or recipient is
 * `decrypt-failed`.
 */
export function openDiskBackup({ umk, wire, expect }) {
  const w = parseDiskBackup(wire);
  checkIds(expect?.accountId, expect?.serverId);
  if (w.serverId !== expect.serverId) fail("wrong-server");
  const seed = deriveAccountBackupSeed(umk);
  try {
    const mine = toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, hybridSealKeygen(seed).publicKey));
    if (mine !== w.recipientKeyId) fail("decrypt-failed");
    const { plaintext } = hybridOpen(seed, PURPOSE_DISK_BACKUP_V3, context(expect.accountId, expect.serverId, mine), fromHex(w.sealed));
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
