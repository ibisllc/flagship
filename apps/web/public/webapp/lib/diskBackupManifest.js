// The disk-backup manifest (pq-suites.md §31.2 R2; Q01 P23): the box's STK-signed statement of which disk-key backup
// it deposited. Same bytes and codes as packages/protocol/src/diskBackupManifest.ts; the webapp only verifies and
// opens (an admin device or the recovery surface checks a copy before calling the disk recoverable).
//   pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
//   manifest = flagship/disk-backup-manifest/v1|accountId|serverId|recipientKeyId|umkEpoch|keyslotGen|pCommit|sealedDigest|issuedAt
// Vectors: packages/protocol/test-vectors/disk-backup-manifest.

import { sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { DISK_BACKUP_PASSPHRASE_LEN, DiskBackupError, openDiskBackup, parseDiskBackup } from "./accountBackupRecipient.js";
import { hybridVerify } from "./pqBinding.js";

export const PURPOSE_DISK_BACKUP_MANIFEST = "flagship/disk-backup-manifest/v1";
export const TAG_DISK_BACKUP_PCOMMIT = "flagship/disk-backup-pcommit/v1";
const HYBRID_SIG_LEN = 3373;

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const isHexOf = (v, n) => typeof v === "string" && v.length === n * 2 && HEX.test(v);
const isCount = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
const fail = (code) => {
  throw new DiskBackupError(code);
};
const WIRE_KEYS = "accountId,issuedAt,keyslotGen,pCommit,recipientKeyId,sealedDigest,serverId,sig,umkEpoch,v";

export function diskBackupPCommit(serverId, keyslotGen, passphrase) {
  if (!isHexOf(serverId, 32) || !isCount(keyslotGen) || passphrase.length !== DISK_BACKUP_PASSPHRASE_LEN) fail("bad-encoding");
  const tag = enc.encode(TAG_DISK_BACKUP_PCOMMIT);
  const msg = new Uint8Array(1 + tag.length + 40 + passphrase.length);
  msg[0] = tag.length;
  msg.set(tag, 1);
  msg.set(fromHex(serverId), 1 + tag.length);
  new DataView(msg.buffer).setBigUint64(1 + tag.length + 32, BigInt(keyslotGen));
  msg.set(passphrase, 1 + tag.length + 40);
  try {
    return toHex(sha256(msg));
  } finally {
    msg.fill(0);
  }
}

function checkFields(f) {
  if (!isHexOf(f.accountId, 16) || !isHexOf(f.serverId, 32) || !isHexOf(f.recipientKeyId, 32)) fail("bad-encoding");
  if (!isCount(f.umkEpoch) || !isCount(f.keyslotGen)) fail("bad-encoding");
  if (!isHexOf(f.pCommit, 32) || !isHexOf(f.sealedDigest, 32)) fail("bad-encoding");
  if (typeof f.issuedAt !== "number" || !Number.isSafeInteger(f.issuedAt) || f.issuedAt < 0) fail("bad-encoding");
}

export function diskBackupManifestStatement(f) {
  checkFields(f);
  return enc.encode(
    [PURPOSE_DISK_BACKUP_MANIFEST, f.accountId, f.serverId, f.recipientKeyId, f.umkEpoch, f.keyslotGen, f.pCommit, f.sealedDigest, f.issuedAt].join("|"),
  );
}

export function parseDiskBackupManifest(wire) {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) fail("bad-encoding");
  if (wire.v !== 1) fail(typeof wire.v === "number" ? "unsupported-version" : "bad-encoding");
  if (Object.keys(wire).sort().join(",") !== WIRE_KEYS) fail("bad-encoding");
  checkFields(wire);
  if (!isHexOf(wire.sig, HYBRID_SIG_LEN)) fail("bad-encoding");
  return wire;
}

/** Verifies a copy before opening it, under the STK the effective head lists (§31.2 R2). */
export function verifyDiskBackupCopy({ head, backup, manifest, expect }) {
  if (head.accountId !== expect.accountId) fail("wrong-server");
  const server = head.servers.find((s) => s.serverId === expect.serverId);
  if (!server) fail("wrong-server");
  const m = parseDiskBackupManifest(manifest);
  const b = parseDiskBackup(backup);
  if (!hybridVerify(fromHex(server.stkEd + server.stkMldsa), PURPOSE_DISK_BACKUP_MANIFEST, diskBackupManifestStatement(m), fromHex(m.sig))) fail("bad-signature");
  if (m.accountId !== b.accountId || m.serverId !== b.serverId || m.recipientKeyId !== b.recipientKeyId || m.umkEpoch !== b.umkEpoch) fail("bad-encoding");
  if (m.sealedDigest !== toHex(sha256(fromHex(b.sealed)))) fail("bad-encoding");
  if (m.serverId !== expect.serverId) fail("wrong-server");
  if (m.accountId !== expect.accountId) fail("bad-encoding");
  if (m.recipientKeyId !== head.accountBackupRecipient.keyId || m.umkEpoch !== head.umkEpoch) fail("bad-encoding");
  if (expect.minKeyslotGen !== undefined && m.keyslotGen < expect.minKeyslotGen) fail("backup-generation");
  return { manifest: m, backup: b };
}

/** Verify, open with the UMK and check the commitment. */
export function openVerifiedDiskBackup({ umk, head, backup, manifest, expect }) {
  const v = verifyDiskBackupCopy({ head, backup, manifest, expect });
  const passphrase = openDiskBackup({ umk, wire: v.backup, expect: { accountId: expect.accountId, serverId: expect.serverId } });
  if (diskBackupPCommit(v.manifest.serverId, v.manifest.keyslotGen, passphrase) !== v.manifest.pCommit) {
    passphrase.fill(0);
    fail("decrypt-failed");
  }
  return { passphrase, manifest: v.manifest };
}
