// The two files of a server backup (docs/server-backup-and-clone.md), the
// webapp's port of packages/protocol/src/serverBackup.ts. The key wraps and the
// backup file itself are v3 (serverBackupV3.js, pq-suites.md section 31); what
// stays here is the passcode, the picked files, the data file check and the
// restore order. Must pass test-vectors/server-backup (passcodes) and
// server-restore, like the box, iOS and Android.
//
//   <name>.flagship-backup  small JSON: key slots + a body sealed under the content key
//   <name>.flagship-data    the apps, sealed in frames (only the box opens them)
//
// The webapp opens the backup file (account slot first, else the passcode),
// checks the data file by streaming its SHA-256 (never holding it), makes the
// slots for a new backup, and signs the restore order a new server waits on.

import { argon2idAsync } from "../vendor/noble-hashes/argon2.js";
import { sha256 } from "../vendor/noble-hashes/sha2.js";
import { bytesToHex, hexToBytes } from "../keystore.js";

import { tr } from "./i18n.js";
import { BackupV3Error, openBackupBodyV3, openBackupWithPasscodeV3, openBackupWithUmk, parseBackupFileV3, sealBackupFileV3 } from "./serverBackupV3.js";
export const BACKUP_MAGIC = "flagship-backup";
export const BACKUP_VERSION = 3;
export const BACKUP_DATA_MAGIC = "flagship-backup-data/v2\n";
export const BACKUP_FILE_EXTENSION = ".flagship-backup";
export const BACKUP_DATA_EXTENSION = ".flagship-data";
export const BACKUP_FILE_MAX_BYTES = 256 * 1024;
export const BACKUP_ARGON_PARAMS = { m: 65536, t: 3, p: 4 };
export const BACKUP_PASSCODE_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
export const TAG_SERVER_RESTORE = "flagship/server-restore/v1";

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX24 = /^[0-9a-f]{24}$/;
const HEX96 = /^[0-9a-f]{96}$/;
const HEX = /^(?:[0-9a-f]{2})+$/;
const enc = (s) => new TextEncoder().encode(s);

export class BackupError extends Error {
  /** @param {string} message @param {"malformed"|"version"|"locked"|"damaged"} code */
  constructor(message, code) {
    super(message);
    this.name = "BackupError";
    this.code = code;
    this.userMessage = message;
  }
}

// ---------------------------------------------------------------------------
// Passcodes
// ---------------------------------------------------------------------------

export function normalizePasscode(passcode) {
  return String(passcode).normalize("NFC").trim();
}

/** Why a passcode the user chose is too weak, or null. */
export function passcodeProblem(passcode) {
  const p = normalizePasscode(passcode);
  const len = [...p].length;
  if (len >= 20) return null;
  if (len < 12) return tr("Use at least 12 characters (or 20 if it's all one kind, like words).");
  let kinds = 0;
  if (/[a-z]/.test(p)) kinds++;
  if (/[A-Z]/.test(p)) kinds++;
  if (/[0-9]/.test(p)) kinds++;
  if (/[^A-Za-z0-9]/.test(p)) kinds++;
  return kinds >= 3 ? null : tr("Mix at least three of: lowercase, uppercase, digits, symbols (or use 20 characters).");
}

/** A suggested passcode: five groups of four, 100 bits. */
export function generatePasscode(rng = (n) => crypto.getRandomValues(new Uint8Array(n))) {
  const groups = [];
  for (let g = 0; g < 5; g++) {
    const b = rng(4);
    groups.push(Array.from(b, (x) => BACKUP_PASSCODE_ALPHABET[x & 31]).join(""));
  }
  return groups.join("-");
}

function validParams(k) {
  const ok = (v, lo, hi) => Number.isSafeInteger(v) && v >= lo && v <= hi;
  return !!k && ok(k.p, 1, 16) && ok(k.t, 1, 16) && ok(k.m, 8, 1048576) && k.m >= 8 * k.p;
}

/** Argon2id of the normalized passcode (yields to the page while it works). */
export async function passcodeKek(passcode, kdf) {
  if (!validParams(kdf) || !HEX32.test(String(kdf.saltHex))) throw new BackupError(tr("The passcode settings in this backup are damaged."), "malformed");
  return argon2idAsync(enc(normalizePasscode(passcode)), hexToBytes(kdf.saltHex), { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
}

// ---------------------------------------------------------------------------
// The backup file (v3)
// ---------------------------------------------------------------------------

const V3_CODES = { "unsupported-version": "version", locked: "locked", damaged: "damaged", "decrypt-failed": "damaged" };

function asBackupError(e) {
  if (!(e instanceof BackupV3Error)) return e;
  const code = V3_CODES[e.code] ?? "malformed";
  const text = {
    version: tr("This backup is from an older version of Flagship and can't be restored."),
    locked: tr("That passcode doesn't open this backup."),
    damaged: tr("This backup file was changed or is damaged."),
    malformed: tr("That isn't a Flagship backup file."),
  }[code];
  return Object.assign(new BackupError(text, code), { v3Code: e.code });
}

/** The outer layer of a backup file. Throws a readable BackupError. */
export function parseBackupFile(text) {
  try {
    return parseBackupFileV3(text);
  } catch (e) {
    throw asBackupError(e);
  }
}

export function parseBackupBody(text) {
  let o;
  try {
    o = JSON.parse(text);
  } catch {
    return null;
  }
  const str = (v) => typeof v === "string";
  const s = o?.server;
  const d = o?.data;
  if (!o || !Number.isSafeInteger(o.createdAt)) return null;
  if (!s || !str(s.name) || !str(s.domain)) return null;
  if (s.bootUnlockMode !== "auto" && s.bootUnlockMode !== "approve") return null;
  if (s.diskEncryption !== "luks" && s.diskEncryption !== "none") return null;
  if (!d || !str(d.fileName) || !str(d.sha256) || !HEX64.test(d.sha256)) return null;
  if (!Number.isSafeInteger(d.bytes) || d.bytes < BACKUP_DATA_MAGIC.length) return null;
  if (!Number.isSafeInteger(d.frameBytes) || d.frameBytes < 1024 || d.frameBytes > 16 * 1024 * 1024) return null;
  if (!Array.isArray(o.apps) || !o.apps.every((a) => a && str(a.serviceId) && str(a.name))) return null;
  const left = Array.isArray(o.left) ? o.left : [];
  if (!left.every((a) => a && str(a.serviceId) && str(a.name) && str(a.reason))) return null;
  const strings = (v) => (Array.isArray(v) ? v.filter(str) : []);
  return {
    createdAt: o.createdAt,
    server: { name: s.name, domain: s.domain, bootUnlockMode: s.bootUnlockMode, diskEncryption: s.diskEncryption },
    apps: o.apps.map((a) => ({ serviceId: a.serviceId, name: a.name })),
    left: left.map((a) => ({ serviceId: a.serviceId, name: a.name, reason: a.reason })),
    includes: strings(o.includes),
    excludes: strings(o.excludes),
    data: { fileName: d.fileName, bytes: d.bytes, sha256: d.sha256, frameBytes: d.frameBytes },
  };
}

export function openBackupBody(file, contentKey) {
  try {
    return openBackupBodyV3(file, contentKey);
  } catch (e) {
    throw asBackupError(e);
  }
}

/**
 * Open with this account's key, then with each key the account had before a change of account key (newest first):
 * a backup made before the change has its account wrap sealed to the older key (docs/account-key-rotation.md).
 * `umks` is `[current, ...retired]`. Null if none opens it (another account's backup, or a wrap for another device only).
 */
export function openWithAccountKeys(file, umks, accountId) {
  for (const umk of umks) {
    if (!(umk instanceof Uint8Array)) continue;
    try {
      return openBackupWithUmk(file, umk, { accountId });
    } catch (e) {
      if (!(e instanceof BackupV3Error) || e.code === "damaged") throw asBackupError(e);
    }
  }
  return null;
}

/** Open with the passcode. Throws `locked` for a wrong one. */
export async function openWithPasscode(file, passcode) {
  try {
    return await openBackupWithPasscodeV3(file, passcode);
  } catch (e) {
    throw asBackupError(e);
  }
}

export { sealBackupFileV3 };

// ---------------------------------------------------------------------------
// Picked files
// ---------------------------------------------------------------------------

// The one file people keep: "FLGSHBK1", a u64 big-endian metadata length L,
// the backup file (L bytes), then the data file to the end. Must pass
// packages/protocol/test-vectors/server-backup-bundle/vectors.json.
export const BACKUP_BUNDLE_EXTENSION = ".flagship";
export const BACKUP_BUNDLE_MAGIC = "FLGSHBK1";
export const BACKUP_BUNDLE_HEADER_BYTES = 16;

/** Where the parts of a `.flagship` file of `fileBytes` start, from its first 16 bytes. Throws a sentence. */
export function parseBundleHeader(head, fileBytes) {
  if (!head || head.length < BACKUP_BUNDLE_HEADER_BYTES) throw new BackupError(tr("This file is too short to be a Flagship backup."), "malformed");
  if (new TextDecoder().decode(head.subarray(0, 8)) !== BACKUP_BUNDLE_MAGIC) throw new BackupError(tr("This file isn't a Flagship backup."), "malformed");
  const len = new DataView(head.buffer, head.byteOffset, head.byteLength).getBigUint64(8, false);
  if (len < 1n || len > BigInt(BACKUP_FILE_MAX_BYTES)) throw new BackupError(tr("This backup's header is damaged."), "damaged");
  const metaLength = Number(len);
  const dataOffset = BACKUP_BUNDLE_HEADER_BYTES + metaLength;
  if (!Number.isSafeInteger(fileBytes) || fileBytes <= dataOffset) throw new BackupError(tr("This backup is cut short: it ends before its data."), "damaged");
  return { metaOffset: BACKUP_BUNDLE_HEADER_BYTES, metaLength, dataOffset, dataLength: fileBytes - dataOffset };
}

/**
 * Open a picked `.flagship` file without reading it into memory: the backup
 * file's text (small) and the data part as a lazy Blob slice, which the check
 * and the upload stream.
 */
export async function splitBundle(file) {
  let head;
  try {
    head = new Uint8Array(await file.slice(0, BACKUP_BUNDLE_HEADER_BYTES).arrayBuffer());
  } catch {
    throw new BackupError(tr("This file can't be read (was its drive removed?)."), "damaged");
  }
  const h = parseBundleHeader(head, file.size);
  const backupText = await file.slice(h.metaOffset, h.metaOffset + h.metaLength).text();
  return { backupText, data: file.slice(h.dataOffset, file.size), dataOffset: h.dataOffset };
}

/** "backup" | "data" | null from a picked file's first bytes. */
export async function classifyPicked(file) {
  const head = new Uint8Array(await file.slice(0, BACKUP_DATA_MAGIC.length).arrayBuffer());
  if (new TextDecoder().decode(head) === BACKUP_DATA_MAGIC) return "data";
  if (head[0] === 0x7b && file.size <= BACKUP_FILE_MAX_BYTES) {
    try {
      return JSON.parse(await file.text())?.magic === BACKUP_MAGIC ? "backup" : null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Check the data file against the backup file without holding it: its size,
 * its first line, and its SHA-256, read in slices. Throws a readable error.
 */
export async function checkDataFile(blob, data, { onProgress, sliceBytes = 8 * 1024 * 1024, isCancelled = () => false } = {}) {
  if (blob.size !== data.bytes) {
    throw new BackupError(tr("This backup is damaged: its data part has the wrong size."), "damaged");
  }
  const h = sha256.create();
  for (let at = 0; at < blob.size; at += sliceBytes) {
    if (isCancelled()) throw Object.assign(new Error("cancelled"), { code: "cancelled" });
    let part;
    try {
      part = new Uint8Array(await blob.slice(at, at + sliceBytes).arrayBuffer());
    } catch {
      throw new BackupError(tr("The backup can't be read any more (was its drive removed?)."), "damaged");
    }
    if (at === 0 && new TextDecoder().decode(part.subarray(0, BACKUP_DATA_MAGIC.length)) !== BACKUP_DATA_MAGIC) {
      throw new BackupError(tr("This backup is damaged: its data part isn't a Flagship backup's."), "damaged");
    }
    h.update(part);
    onProgress?.(Math.min(at + part.length, blob.size), blob.size);
  }
  if (bytesToHex(h.digest()) !== data.sha256) {
    throw new BackupError(tr("This backup is damaged or was changed: its data doesn't match its checksum."), "damaged");
  }
}

// ---------------------------------------------------------------------------
// The restore order (rides beside the create-time pairing order)
// ---------------------------------------------------------------------------

export function serverRestoreCanonicalBytes(o) {
  if (!o.serverDomain || /[|\r\n]/.test(o.serverDomain) || /[\u0000-\u001f\u007f]/.test(o.serverDomain)) throw new Error("server-restore: bad serverDomain");
  if (!HEX32.test(o.archiveId)) throw new Error("server-restore: bad archiveId");
  if (!Number.isSafeInteger(o.bytes) || o.bytes < 1) throw new Error("server-restore: bad bytes");
  if (!HEX64.test(o.sha256)) throw new Error("server-restore: bad sha256");
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt < 0) throw new Error("server-restore: bad issuedAt");
  return enc([TAG_SERVER_RESTORE, o.serverDomain, o.archiveId, String(o.bytes), o.sha256, String(o.issuedAt)].join("|"));
}

/** The pairing order JSON with the signed restore order beside it. */
export async function attachRestoreOrder(pairingOrderJson, { serverDomain, archiveId, bytes, sha256: hash, issuedAt = Date.now(), sign }) {
  const order = { serverDomain, archiveId, bytes, sha256: hash, issuedAt };
  const signature = await sign(serverRestoreCanonicalBytes(order));
  const o = JSON.parse(pairingOrderJson);
  o.restore = { order, signatureHex: bytesToHex(signature) };
  return JSON.stringify(o);
}
