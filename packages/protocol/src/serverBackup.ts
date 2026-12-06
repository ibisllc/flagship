/**
 * A server backup is two files (docs/server-backup-and-clone.md):
 *
 *   <name>-<date>.flagship-backup   the backup file: small JSON, opened with a
 *                                   passcode or the owner's account key
 *   <name>-<date>.flagship-data     the data file: the apps, sealed in frames
 *
 * One random content key seals both. The backup file carries it in key slots
 * (like LUKS): a `passcode` slot (Argon2id of the passcode wraps it) so a backup
 * can be shared or restored after the account is lost, and an `account` slot
 * (the UMK-derived `deriveServerArchiveKey` wraps it) so the owner never types
 * the passcode for their own backups. The rest of the backup file (the saved
 * server's settings, its apps, and the data file's exact size, SHA-256 and
 * frame size) is sealed under the content key, so a changed size or hash fails
 * to open. The data file is checked by streaming its SHA-256, never by loading
 * it; the box that restores it opens it frame by frame.
 *
 * The restore: a server created to restore a backup is told so by a `server.restore` command (pq-suites.md §29.5,
 * §31.8) sent once the box has joined the account; it binds the new server to one data file (id, size, SHA-256) and one
 * key envelope, so the box accepts that file and no other.
 */
import { argon2id } from "@noble/hashes/argon2";
import { gcm } from "@noble/ciphers/aes";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import type { Bytes } from "./types.js";

export const BACKUP_MAGIC = "flagship-backup";
export const BACKUP_VERSION = 2;
/** The data file's first line, so a picker can tell the two files apart. */
export const BACKUP_DATA_MAGIC = "flagship-backup-data/v2\n";
export const BACKUP_FILE_EXTENSION = ".flagship-backup";
export const BACKUP_DATA_EXTENSION = ".flagship-data";
/**
 * The one file people keep (owner, 2026-10-16): `FLGSHBK1`, the metadata
 * part's length L as a u64 big-endian, the metadata part (the backup file's
 * bytes), then the data part (the data file's bytes) to the end. Nothing else.
 */
export const BACKUP_BUNDLE_EXTENSION = ".flagship";
export const BACKUP_BUNDLE_MAGIC = "FLGSHBK1";
export const BACKUP_BUNDLE_HEADER_BYTES = 16;
export const BACKUP_FRAME_BYTES = 1024 * 1024;
/** The backup file is small; anything bigger isn't one. */
export const BACKUP_FILE_MAX_BYTES = 256 * 1024;

export interface BackupArgonParams {
  /** memory in KiB */ m: number;
  t: number;
  p: number;
}
/** The keyfile's profile: a guess costs about a second on a phone. */
export const BACKUP_ARGON_PARAMS: BackupArgonParams = { m: 65536, t: 3, p: 4 };

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX24 = /^[0-9a-f]{24}$/;
const HEX96 = /^[0-9a-f]{96}$/;
const HEX = /^(?:[0-9a-f]{2})+$/;

export class BackupFormatError extends Error {
  constructor(
    message: string,
    readonly code: "malformed" | "version" | "locked" | "damaged",
  ) {
    super(message);
    this.name = "BackupFormatError";
  }
}

export interface PasscodeSlot {
  kind: "passcode";
  kdf: { algo: "argon2id"; m: number; t: number; p: number; saltHex: string };
  nonceHex: string;
  wrappedHex: string;
}
export interface BackupServerSettings {
  /** The saved server's name (its first DNS label): the restore form fills it in. */
  name: string;
  /** Its full address, for "from ..." lines. */
  domain: string;
  bootUnlockMode: "auto" | "approve";
  diskEncryption: "luks" | "none";
}

export interface BackupBody {
  createdAt: number;
  server: BackupServerSettings;
  apps: Array<{ serviceId: string; name: string }>;
  left: Array<{ serviceId: string; name: string; reason: string }>;
  includes: string[];
  excludes: string[];
  data: { fileName: string; bytes: number; sha256: string; frameBytes: number };
}

const enc = (s: string): Bytes => new TextEncoder().encode(s);

// ---------------------------------------------------------------------------
// Passcodes
// ---------------------------------------------------------------------------

/** What every app types into the KDF: NFC, surrounding whitespace dropped. */
export function normalizeBackupPasscode(passcode: string): string {
  return passcode.normalize("NFC").trim();
}

/**
 * Why a passcode the user chose is too weak, or null. The file can be copied
 * anywhere, so guesses are offline and unlimited: at least 12 characters with
 * three kinds (lower, upper, digits, symbols), or 20 characters of anything.
 */
export function backupPasscodeProblem(passcode: string): string | null {
  const p = normalizeBackupPasscode(passcode);
  const len = [...p].length;
  if (len >= 20) return null;
  if (len < 12) return "Use at least 12 characters (or 20 if it's all one kind, like words).";
  let kinds = 0;
  if (/[a-z]/.test(p)) kinds++;
  if (/[A-Z]/.test(p)) kinds++;
  if (/[0-9]/.test(p)) kinds++;
  if (/[^A-Za-z0-9]/.test(p)) kinds++;
  return kinds >= 3 ? null : "Mix at least three of: lowercase, uppercase, digits, symbols (or use 20 characters).";
}

/** No 0/o, 1/l: easy to read back and type. 32 symbols = 5 bits each. */
export const BACKUP_PASSCODE_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";

/** A suggested passcode: five groups of four, 100 bits (`k7qm-2xhd-...`). */
export function generateBackupPasscode(rng: (n: number) => Bytes = defaultRng): string {
  const groups: string[] = [];
  for (let g = 0; g < 5; g++) {
    const b = rng(4);
    if (b.length !== 4) throw new Error("rng must return the requested length");
    groups.push(Array.from(b, (x) => BACKUP_PASSCODE_ALPHABET[x & 31]).join(""));
  }
  return groups.join("-");
}

function defaultRng(n: number): Bytes {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

function validParams(k: { m?: unknown; t?: unknown; p?: unknown }): boolean {
  const ok = (v: unknown, lo: number, hi: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
  return ok(k.p, 1, 16) && ok(k.t, 1, 16) && ok(k.m, 8, 1048576) && (k.m as number) >= 8 * (k.p as number);
}

/** The passcode slot's key: Argon2id(normalized passcode, salt). */
export function backupPasscodeKek(passcode: string, kdf: PasscodeSlot["kdf"]): Bytes {
  if (!validParams(kdf) || !HEX32.test(kdf.saltHex)) throw new BackupFormatError("the passcode settings are damaged", "malformed");
  return argon2id(enc(normalizeBackupPasscode(passcode)), hexToBytes(kdf.saltHex), { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
}

export function parseBackupBody(text: string): BackupBody | null {
  let o: Record<string, unknown>;
  try {
    o = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (typeof o !== "object" || o === null) return null;
  const str = (v: unknown): v is string => typeof v === "string";
  const s = o.server as Record<string, unknown> | null;
  const d = o.data as Record<string, unknown> | null;
  if (typeof o.createdAt !== "number" || !Number.isSafeInteger(o.createdAt)) return null;
  if (!s || typeof s !== "object" || !str(s.name) || !str(s.domain)) return null;
  if (s.bootUnlockMode !== "auto" && s.bootUnlockMode !== "approve") return null;
  if (s.diskEncryption !== "luks" && s.diskEncryption !== "none") return null;
  if (!d || typeof d !== "object" || !str(d.fileName) || !str(d.sha256) || !HEX64.test(d.sha256)) return null;
  if (typeof d.bytes !== "number" || !Number.isSafeInteger(d.bytes) || d.bytes < BACKUP_DATA_MAGIC.length) return null;
  if (typeof d.frameBytes !== "number" || !Number.isSafeInteger(d.frameBytes) || d.frameBytes < 1024 || d.frameBytes > 16 * 1024 * 1024) return null;
  const apps = Array.isArray(o.apps) ? o.apps : null;
  if (!apps || !apps.every((a) => a && str(a.serviceId) && str(a.name))) return null;
  const left = Array.isArray(o.left) ? o.left : [];
  if (!left.every((a) => a && str(a.serviceId) && str(a.name) && str(a.reason))) return null;
  const strings = (v: unknown) => (Array.isArray(v) ? v.filter(str) : []);
  return {
    createdAt: o.createdAt,
    server: { name: s.name, domain: s.domain, bootUnlockMode: s.bootUnlockMode, diskEncryption: s.diskEncryption },
    apps: apps.map((a) => ({ serviceId: a.serviceId, name: a.name })),
    left: left.map((a) => ({ serviceId: a.serviceId, name: a.name, reason: a.reason })),
    includes: strings(o.includes),
    excludes: strings(o.excludes),
    data: { fileName: d.fileName, bytes: d.bytes, sha256: d.sha256, frameBytes: d.frameBytes },
  };
}

// ---------------------------------------------------------------------------
// The one file: header + metadata part + data part
// ---------------------------------------------------------------------------

/** The 16-byte header for a metadata part of `metaLength` bytes. */
export function backupBundleHeader(metaLength: number): Bytes {
  if (!Number.isSafeInteger(metaLength) || metaLength < 1 || metaLength > BACKUP_FILE_MAX_BYTES) {
    throw new BackupFormatError("the backup's metadata part has a bad length", "malformed");
  }
  const out = new Uint8Array(BACKUP_BUNDLE_HEADER_BYTES);
  out.set(new TextEncoder().encode(BACKUP_BUNDLE_MAGIC), 0);
  new DataView(out.buffer).setBigUint64(8, BigInt(metaLength), false);
  return out;
}

/**
 * Read a `.flagship` file's header: where the metadata part ends and the data
 * part starts. Throws a BackupFormatError with a sentence for anything that
 * isn't a Flagship backup or is cut short (`fileBytes` is the whole file's size).
 */
export function parseBackupBundleHeader(
  head: Bytes,
  fileBytes: number,
): { metaOffset: number; metaLength: number; dataOffset: number; dataLength: number } {
  if (head.length < BACKUP_BUNDLE_HEADER_BYTES) throw new BackupFormatError("this file is too short to be a Flagship backup", "malformed");
  if (new TextDecoder().decode(head.subarray(0, 8)) !== BACKUP_BUNDLE_MAGIC) {
    throw new BackupFormatError("this file isn't a Flagship backup", "malformed");
  }
  const len = new DataView(head.buffer, head.byteOffset, head.byteLength).getBigUint64(8, false);
  if (len < 1n || len > BigInt(BACKUP_FILE_MAX_BYTES)) throw new BackupFormatError("this backup's header is damaged", "damaged");
  const metaLength = Number(len);
  const dataOffset = BACKUP_BUNDLE_HEADER_BYTES + metaLength;
  if (!Number.isSafeInteger(fileBytes) || fileBytes <= dataOffset) {
    throw new BackupFormatError("this backup is cut short: it ends before its data", "damaged");
  }
  return { metaOffset: BACKUP_BUNDLE_HEADER_BYTES, metaLength, dataOffset, dataLength: fileBytes - dataOffset };
}

/** The `.flagship` name for a backup whose parts are named `<stem>.flagship-backup` / `.flagship-data`. */
export function backupBundleFileName(partName: string): string {
  return partName.replace(/\.flagship-(backup|data)$/, "") + BACKUP_BUNDLE_EXTENSION;
}
