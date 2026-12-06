/**
 * Server backups v3 (pq-suites.md §31.3-§31.4; Q01 P24, owner decision D3). A backup has a random 32-byte content key
 * `CK`; nothing derives it from the account key any more. The box wraps `CK` (`flagship/hybrid-seal/v1`, purpose
 * `flagship/server-backup-wrap/v3`, sender key id = the box's server id) for:
 *
 *   - `account`     the account backup recipient (§31.1), so the account's UMK holders can always open it;
 *   - `credential`  the `kemBackupPub` of every credential that holds `backup-open:<serverId>` or `backup-open:*` in the
 *                   box's effective head, so an enrolled member opens a backup with its own key and the admin phone
 *                   offline;
 *   - `passcode`    an Argon2id slot, so a shared copy opens after the account is lost.
 *
 * The wrap context is [accountId(16), serverId(32), archiveId(16), utf8(role), recipientId(32)]; `recipientId` is the
 * recipient's key id for `account` and the credential id for `credential`. A wrap lifted into another backup, server,
 * account, role or recipient fails to open.
 *
 * Data: `dataKey = HKDF-SHA256(IKM = CK, salt = "flagship/server-backup-data/v3", info = archiveId, 32)`, frames as v2
 * (nonce = frame index, AAD names the backup and whether the frame is the last). The file's body (the settings, the
 * apps, the data file's size and hash) is sealed under `bodyKey` (the same derivation with the body salt).
 *
 * Restore (§31.4): a device that opened `CK` hands it to the destination box in a restore envelope, sealed to the box's
 * receive key with context [accountId, destination serverId, archiveId, "restore", archiveDigest]. The box opens it
 * only with a verified `server.restore` command naming the same archive, digest and `SHA-256(envelope)`.
 *
 * Exposure (§33.4): an `account` wrap is re-sealed to the new recipient after a UMK rotation (`rewrapAccountWrap`, the
 * box then signs `archiveRewrapStatement`, umkRotation.ts). `CK` itself cannot change without re-encrypting the data, so
 * a backup whose key a revoked or compromised holder could open is marked, never silently trusted (`backupKeyExposure`).
 * Vectors: test-vectors/server-backup-v3 (scripts/q01-vectors/server-backup-v3.mjs).
 */
import { gcm } from "@noble/ciphers/aes";
import { argon2id } from "@noble/hashes/argon2";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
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
import { deriveAccountBackupSeed } from "./accountBackupRecipient.js";
import { BACKUP_ARGON_PARAMS, backupPasscodeKek, type BackupArgonParams, type BackupBody, type PasscodeSlot, parseBackupBody } from "./serverBackup.js";
import type { Bytes } from "./types.js";

export const SERVER_BACKUP_FORMAT_V3 = 3;
export const PURPOSE_SERVER_BACKUP_WRAP_V3 = "flagship/server-backup-wrap/v3";
export const SALT_BACKUP_DATA_V3 = "flagship/server-backup-data/v3";
export const SALT_BACKUP_BODY_V3 = "flagship/server-backup-body/v3";
const TAG_SLOT_V3 = "flagship/server-backup-slot/v3";
const TAG_BODY_V3 = "flagship/server-backup-body/v3";
const TAG_FRAME_V3 = "flagship/server-backup-data/v3";
export const BACKUP_V3_MAGIC = "flagship-backup";
/** The data file's first bytes; v2 files start with `flagship-backup-data/v2\n` and are refused. */
export const BACKUP_DATA_MAGIC_V3 = "flagship-backup-data/v3\n";
export const BACKUP_V3_MAX_CREDENTIAL_WRAPS = 64;
const BACKUP_V3_FILE_MAX = 256 * 1024;
const WRAP_PLAINTEXT_LEN = 32;

export type BackupV3Code =
  | "bad-encoding"
  | "unsupported-version"
  | "bad-public-key"
  | "wrong-account"
  | "wrong-server"
  | "wrong-archive"
  | "no-wrap"
  | "decrypt-failed"
  | "locked"
  | "damaged"
  | "restore-mismatch";

export class BackupV3Error extends Error {
  constructor(readonly code: BackupV3Code) {
    super(code);
    this.name = "BackupV3Error";
  }
}
const fail = (code: BackupV3Code): never => {
  throw new BackupV3Error(code);
};

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b: Bytes) => bytesToHex(b);
const fromHex = (h: string): Bytes => hexToBytes(h);
const isHexOf = (v: unknown, bytes: number): v is string => typeof v === "string" && v.length === bytes * 2 && HEX.test(v);
const eq = (a: Bytes, b: Bytes) => a.length === b.length && a.every((x, i) => x === b[i]);

// ── keys ───────────────────────────────────────────────────────────────────

/** `HKDF-SHA256(CK, salt, info = archiveId)`: the frames' key (data) or the body's key. */
function derive(contentKey: Bytes, archiveId: string, salt: string): Bytes {
  if (contentKey.length !== 32 || !isHexOf(archiveId, 16)) return fail("bad-encoding");
  return hkdf(sha256, contentKey, enc.encode(salt), fromHex(archiveId), 32);
}
export const backupDataKeyV3 = (contentKey: Bytes, archiveId: string): Bytes => derive(contentKey, archiveId, SALT_BACKUP_DATA_V3);
export const backupBodyKeyV3 = (contentKey: Bytes, archiveId: string): Bytes => derive(contentKey, archiveId, SALT_BACKUP_BODY_V3);

/** The 12-byte nonce of frame `index` (as v2). */
export function backupFrameNonceV3(index: number): Bytes {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(index));
  return n;
}
/** Frames are bound to the backup and to whether they are the last one. */
export const backupFrameAadV3 = (archiveId: string, last: boolean): Bytes => enc.encode(`${TAG_FRAME_V3}|${archiveId}|${last ? 1 : 0}`);

// ── wraps ──────────────────────────────────────────────────────────────────

export type BackupWrapRole = "account" | "credential";

export interface BackupWrapIds {
  accountId: string;
  /** The box that made the backup (the wrap's sender key id). */
  serverId: string;
  archiveId: string;
}

function checkIds(i: BackupWrapIds): void {
  if (!isHexOf(i.accountId, 16) || !isHexOf(i.serverId, 32) || !isHexOf(i.archiveId, 16)) fail("bad-encoding");
}

function wrapContext(i: BackupWrapIds, role: BackupWrapRole, recipientId: string): Bytes[] {
  if (!isHexOf(recipientId, 32)) return fail("bad-encoding");
  return [fromHex(i.accountId), fromHex(i.serverId), fromHex(i.archiveId), enc.encode(role), fromHex(recipientId)];
}

export interface BackupWrap {
  kind: BackupWrapRole;
  /** `credential` only: the credential this wrap is for. */
  credId?: string;
  /** The recipient key's id (the envelope header's). */
  recipientKeyId: string;
  sealedHex: string;
}

/** Seals `CK` to one recipient. `recipientPub` is an X-Wing public key (the account recipient's or a credential's `kemBackupPub`). */
export function sealBackupWrap(args: BackupWrapIds & {
  role: BackupWrapRole;
  /** The account recipient's key id (`account`) or the credential id (`credential`). */
  recipientId: string;
  recipientPub: Bytes;
  contentKey: Bytes;
  issuedAt: number;
  /** Vectors only. */
  eseed?: Bytes;
}): BackupWrap {
  checkIds(args);
  if (args.contentKey.length !== WRAP_PLAINTEXT_LEN) fail("bad-encoding");
  if (!Number.isSafeInteger(args.issuedAt) || args.issuedAt < 0) fail("bad-encoding");
  let pk: Bytes;
  try {
    pk = parseHybridSealPublicKey(args.recipientPub);
  } catch {
    return fail("bad-public-key");
  }
  const opts = { purpose: PURPOSE_SERVER_BACKUP_WRAP_V3, senderKeyId: fromHex(args.serverId), issuedAt: args.issuedAt };
  const ctx = wrapContext(args, args.role, args.recipientId);
  const sealed = args.eseed ? hybridSealWithRandomness(pk, opts, ctx, args.contentKey, args.eseed) : hybridSeal(pk, opts, ctx, args.contentKey);
  const recipientKeyId = toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk));
  return args.role === "account"
    ? { kind: "account", recipientKeyId, sealedHex: toHex(sealed) }
    : { kind: "credential", credId: args.recipientId, recipientKeyId, sealedHex: toHex(sealed) };
}

/** Opens one wrap with the recipient's X-Wing seed; `CK` or a `BackupV3Error`. */
export function openBackupWrap(args: BackupWrapIds & { wrap: BackupWrap; recipientSeed: Bytes }): Bytes {
  checkIds(args);
  const recipientId = args.wrap.kind === "account" ? args.wrap.recipientKeyId : args.wrap.credId;
  if (recipientId === undefined) return fail("bad-encoding");
  try {
    const { header, plaintext } = hybridOpen(args.recipientSeed, PURPOSE_SERVER_BACKUP_WRAP_V3, wrapContext(args, args.wrap.kind, recipientId), fromHex(args.wrap.sealedHex));
    if (!eq(header.senderKeyId, fromHex(args.serverId)) || plaintext.length !== WRAP_PLAINTEXT_LEN) return fail("decrypt-failed");
    return plaintext;
  } catch (e) {
    if (e instanceof BackupV3Error) throw e;
    if (e instanceof PqHybridError) return fail("decrypt-failed");
    throw e;
  }
}

/**
 * Shape and header check of a wrap (the box before writing a file, a reader before opening): the envelope's suite,
 * purpose, sender (= the box) and recipient agree with the wrap, and its body holds exactly a 32-byte key.
 */
export function checkBackupWrap(wrap: unknown, serverId: string): BackupWrap {
  if (typeof wrap !== "object" || wrap === null || Array.isArray(wrap)) return fail("bad-encoding");
  const o = wrap as Record<string, unknown>;
  const credential = o.kind === "credential";
  if (o.kind !== "account" && !credential) return fail("bad-encoding");
  if (Object.keys(o).sort().join(",") !== (credential ? "credId,kind,recipientKeyId,sealedHex" : "kind,recipientKeyId,sealedHex")) return fail("bad-encoding");
  if (credential && !isHexOf(o.credId, 32)) return fail("bad-encoding");
  if (!isHexOf(o.recipientKeyId, 32) || typeof o.sealedHex !== "string" || !HEX.test(o.sealedHex) || o.sealedHex.length > 8192) return fail("bad-encoding");
  let header;
  try {
    header = decodeEnvelope(fromHex(o.sealedHex)).header;
  } catch {
    return fail("bad-encoding");
  }
  if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== PURPOSE_SERVER_BACKUP_WRAP_V3) return fail("unsupported-version");
  if (!eq(header.senderKeyId, fromHex(serverId))) return fail("wrong-server");
  if (!header.recipientKeyId || toHex(header.recipientKeyId) !== o.recipientKeyId) return fail("bad-encoding");
  if (header.bodyLen !== HYBRID_SEAL_ENC_LEN + WRAP_PLAINTEXT_LEN + HYBRID_SEAL_TAG_LEN) return fail("bad-encoding");
  return credential
    ? { kind: "credential", credId: o.credId as string, recipientKeyId: o.recipientKeyId as string, sealedHex: o.sealedHex }
    : { kind: "account", recipientKeyId: o.recipientKeyId as string, sealedHex: o.sealedHex as string };
}

// ── passcode slot (v3 tag) ─────────────────────────────────────────────────

function passcodeAad(archiveId: string, kdf: PasscodeSlot["kdf"]): Bytes {
  return enc.encode([TAG_SLOT_V3, "passcode", archiveId, kdf.algo, `m=${kdf.m}`, `t=${kdf.t}`, `p=${kdf.p}`, kdf.saltHex].join("|"));
}

/** Wraps `CK` under a passcode (Argon2id). */
export function wrapPasscodeSlotV3(archiveId: string, contentKey: Bytes, passcode: string, salt: Bytes, nonce: Bytes, params: BackupArgonParams = BACKUP_ARGON_PARAMS): PasscodeSlot {
  if (!isHexOf(archiveId, 16) || contentKey.length !== 32 || nonce.length !== 12 || salt.length !== 16) return fail("bad-encoding");
  const kdf = { algo: "argon2id" as const, m: params.m, t: params.t, p: params.p, saltHex: toHex(salt) };
  const kek = backupPasscodeKek(passcode, kdf);
  return { kind: "passcode", kdf, nonceHex: toHex(nonce), wrappedHex: toHex(gcm(kek, nonce, passcodeAad(archiveId, kdf)).encrypt(contentKey)) };
}

function openPasscodeSlotV3(archiveId: string, slot: PasscodeSlot, passcode: string): Bytes | null {
  try {
    const key = gcm(backupPasscodeKek(passcode, slot.kdf), fromHex(slot.nonceHex), passcodeAad(archiveId, slot.kdf)).decrypt(fromHex(slot.wrappedHex));
    return key.length === 32 ? key : null;
  } catch {
    return null;
  }
}

// ── the backup file ────────────────────────────────────────────────────────

export type BackupSlotV3 = BackupWrap | PasscodeSlot;

export interface BackupFileV3 {
  magic: typeof BACKUP_V3_MAGIC;
  v: typeof SERVER_BACKUP_FORMAT_V3;
  accountId: string;
  serverId: string;
  archiveId: string;
  slots: BackupSlotV3[];
  bodyNonceHex: string;
  bodyHex: string;
}

function parseSlot(raw: unknown, serverId: string): BackupSlotV3 {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return fail("damaged");
  const s = raw as Record<string, unknown>;
  if (s.kind === "passcode") {
    const k = s.kdf as Record<string, unknown> | null;
    if (typeof s.nonceHex !== "string" || !isHexOf(s.nonceHex, 12) || typeof s.wrappedHex !== "string" || !isHexOf(s.wrappedHex, 48)) return fail("damaged");
    if (!k || typeof k !== "object" || k.algo !== "argon2id" || !isHexOf(k.saltHex, 16)) return fail("damaged");
    const ok = (v: unknown, lo: number, hi: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
    if (!ok(k.p, 1, 16) || !ok(k.t, 1, 16) || !ok(k.m, 8, 1048576) || (k.m as number) < 8 * (k.p as number)) return fail("damaged");
    return { kind: "passcode", kdf: { algo: "argon2id", m: k.m as number, t: k.t as number, p: k.p as number, saltHex: k.saltHex as string }, nonceHex: s.nonceHex, wrappedHex: s.wrappedHex };
  }
  try {
    return checkBackupWrap(s, serverId);
  } catch {
    return fail("damaged");
  }
}

/** Reads a backup file's outer layer: any other version is `unsupported-version`, any damage `damaged`. */
export function parseBackupFileV3(text: string): BackupFileV3 {
  if (typeof text !== "string" || text.length > BACKUP_V3_FILE_MAX) return fail("bad-encoding");
  let o: Record<string, unknown>;
  try {
    o = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return fail("bad-encoding");
  }
  if (typeof o !== "object" || o === null || Array.isArray(o) || o.magic !== BACKUP_V3_MAGIC) return fail("bad-encoding");
  if (o.v !== SERVER_BACKUP_FORMAT_V3) return fail("unsupported-version");
  if (Object.keys(o).sort().join(",") !== "accountId,archiveId,bodyHex,bodyNonceHex,magic,serverId,slots,v") return fail("damaged");
  if (!isHexOf(o.accountId, 16) || !isHexOf(o.serverId, 32) || !isHexOf(o.archiveId, 16) || !isHexOf(o.bodyNonceHex, 12)) return fail("damaged");
  if (typeof o.bodyHex !== "string" || !HEX.test(o.bodyHex) || o.bodyHex.length < 34) return fail("damaged");
  if (!Array.isArray(o.slots) || o.slots.length < 1 || o.slots.length > BACKUP_V3_MAX_CREDENTIAL_WRAPS + 2) return fail("damaged");
  const slots = o.slots.map((s) => parseSlot(s, o.serverId as string));
  const seen = new Set<string>();
  for (const s of slots) {
    const key = s.kind === "credential" ? `credential:${s.credId}` : s.kind;
    if (seen.has(key)) return fail("damaged");
    seen.add(key);
  }
  return { magic: BACKUP_V3_MAGIC, v: 3, accountId: o.accountId, serverId: o.serverId, archiveId: o.archiveId, slots, bodyNonceHex: o.bodyNonceHex, bodyHex: o.bodyHex };
}

const orderedSlot = (s: BackupSlotV3) =>
  s.kind === "passcode"
    ? { kind: s.kind, kdf: { algo: s.kdf.algo, m: s.kdf.m, t: s.kdf.t, p: s.kdf.p, saltHex: s.kdf.saltHex }, nonceHex: s.nonceHex, wrappedHex: s.wrappedHex }
    : s.kind === "credential"
      ? { kind: s.kind, credId: s.credId, recipientKeyId: s.recipientKeyId, sealedHex: s.sealedHex }
      : { kind: s.kind, recipientKeyId: s.recipientKeyId, sealedHex: s.sealedHex };

/** The file's text: one JSON object, keys (and each slot's keys) in a fixed order, one trailing newline. */
export function serializeBackupFileV3(f: BackupFileV3): string {
  return `${JSON.stringify({ magic: f.magic, v: f.v, accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, slots: f.slots.map(orderedSlot), bodyNonceHex: f.bodyNonceHex, bodyHex: f.bodyHex })}\n`;
}

const bodyAad = (f: { accountId: string; serverId: string; archiveId: string }) => enc.encode(`${TAG_BODY_V3}|${f.accountId}|${f.serverId}|${f.archiveId}`);

/** Seals the body under `bodyKey(CK)`; the ids are in its AAD, so a body moved to another backup does not open. */
export function sealBackupFileV3(args: BackupWrapIds & { contentKey: Bytes; slots: BackupSlotV3[]; body: BackupBody; nonce: Bytes }): BackupFileV3 {
  checkIds(args);
  if (args.nonce.length !== 12) fail("bad-encoding");
  const key = backupBodyKeyV3(args.contentKey, args.archiveId);
  // The body is serialized in parseBackupBody's fixed key order, so every port seals the same bytes.
  const body = parseBackupBody(JSON.stringify(args.body));
  if (!body) return fail("bad-encoding");
  const ct = gcm(key, args.nonce, bodyAad(args)).encrypt(enc.encode(JSON.stringify(body)));
  key.fill(0);
  return { magic: BACKUP_V3_MAGIC, v: 3, accountId: args.accountId, serverId: args.serverId, archiveId: args.archiveId, slots: args.slots, bodyNonceHex: toHex(args.nonce), bodyHex: toHex(ct) };
}

/** Opens the body with `CK`; `damaged` when it was changed. */
export function openBackupBodyV3(f: BackupFileV3, contentKey: Bytes): BackupBody {
  const key = backupBodyKeyV3(contentKey, f.archiveId);
  let plain: Bytes;
  try {
    plain = gcm(key, fromHex(f.bodyNonceHex), bodyAad(f)).decrypt(fromHex(f.bodyHex));
  } catch {
    return fail("damaged");
  } finally {
    key.fill(0);
  }
  const body = parseBackupBody(new TextDecoder().decode(plain));
  return body ?? fail("damaged");
}

// ── opening ────────────────────────────────────────────────────────────────

export interface OpenedBackupV3 {
  file: BackupFileV3;
  body: BackupBody;
  contentKey: Bytes;
  via: "account" | "credential" | "passcode";
}

function opened(file: BackupFileV3, contentKey: Bytes, via: OpenedBackupV3["via"]): OpenedBackupV3 {
  return { file, body: openBackupBodyV3(file, contentKey), contentKey, via };
}

/** What the caller expects from its own state: a file for another account or server is refused before any wrap is tried. */
function checkExpect(f: BackupFileV3, expect: { accountId: string; serverId?: string }): void {
  if (f.accountId !== expect.accountId) fail("wrong-account");
  if (expect.serverId !== undefined && f.serverId !== expect.serverId) fail("wrong-server");
}

/** Any UMK holder: the `account` wrap, opened with the account backup recipient's seed (from the UMK). */
export function openBackupWithUmk(f: BackupFileV3, umk: Bytes, expect: { accountId: string; serverId?: string }): OpenedBackupV3 {
  checkExpect(f, expect);
  const wrap = f.slots.find((s): s is BackupWrap => s.kind === "account");
  if (!wrap) return fail("no-wrap");
  const seed = deriveAccountBackupSeed(umk);
  try {
    return opened(f, openBackupWrap({ accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, wrap, recipientSeed: seed }), "account");
  } finally {
    seed.fill(0);
  }
}

/** An enrolled device: its own `credential` wrap, opened with its `kemBackup` seed. `no-wrap` when it was not granted this backup. */
export function openBackupWithCredential(f: BackupFileV3, cred: { credId: string; kemBackupSeed: Bytes }, expect: { accountId: string; serverId?: string }): OpenedBackupV3 {
  checkExpect(f, expect);
  const wrap = f.slots.find((s): s is BackupWrap => s.kind === "credential" && s.credId === cred.credId);
  if (!wrap) return fail("no-wrap");
  return opened(f, openBackupWrap({ accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, wrap, recipientSeed: cred.kemBackupSeed }), "credential");
}

/** Anyone with the passcode. */
export function openBackupWithPasscodeV3(f: BackupFileV3, passcode: string): OpenedBackupV3 {
  const slot = f.slots.find((s): s is PasscodeSlot => s.kind === "passcode");
  if (!slot) return fail("no-wrap");
  const key = openPasscodeSlotV3(f.archiveId, slot, passcode);
  if (!key) return fail("locked");
  return opened(f, key, "passcode");
}

// ── rewrap and exposure (§33.2 step 5, §33.4) ──────────────────────────────

/**
 * After a UMK rotation: opens the `account` wrap with the old UMK and seals `CK` to the new recipient. The box swaps the
 * slot, records `archiveRewrapStatement` over `wrapDigest(new wrap)`, and the old wrap is gone from the file.
 */
export function rewrapAccountWrap(args: BackupWrapIds & { file: BackupFileV3; oldUmk: Bytes; newRecipient: { keyId: string; xwingPub: string }; issuedAt: number; eseed?: Bytes }): BackupWrap {
  const old = openBackupWithUmk(args.file, args.oldUmk, { accountId: args.accountId, serverId: args.serverId });
  try {
    if (args.file.archiveId !== args.archiveId) return fail("wrong-archive");
    return sealBackupWrap({
      accountId: args.accountId,
      serverId: args.serverId,
      archiveId: args.archiveId,
      role: "account",
      recipientId: args.newRecipient.keyId,
      recipientPub: fromHex(args.newRecipient.xwingPub),
      contentKey: old.contentKey,
      issuedAt: args.issuedAt,
      ...(args.eseed ? { eseed: args.eseed } : {}),
    });
  } finally {
    old.contentKey.fill(0);
  }
}

/** The file with its `account` wrap replaced (other slots stay). */
export function replaceAccountWrap(f: BackupFileV3, wrap: BackupWrap): BackupFileV3 {
  if (wrap.kind !== "account") return fail("bad-encoding");
  const slots = f.slots.filter((s) => s.kind !== "account");
  return { ...f, slots: [wrap, ...slots] };
}

/** `SHA-256` of a wrap's envelope (the `wrapDigest` of `archiveRewrapStatement`). */
export const backupWrapDigest = (w: BackupWrap): string => toHex(sha256(fromHex(w.sealedHex)));

/**
 * §33.4: whether anyone who is not a current holder could still open this backup's key. A backup made at `madeAt` is
 * exposed when a compromise rotation committed after it (a copy of the old UMK opens the old account wrap), or when a
 * credential that holds a wrap in it was revoked (`revokedCredIds`). A rewrap does not clear it: `CK` is unchanged.
 */
export function backupKeyExposure(file: BackupFileV3, madeAt: number, compromiseCommittedAt: readonly number[], revokedCredIds: readonly string[]): { exposed: boolean; reasons: ("compromise" | "revoked-holder")[] } {
  const reasons: ("compromise" | "revoked-holder")[] = [];
  if (compromiseCommittedAt.some((t) => madeAt < t)) reasons.push("compromise");
  const revoked = new Set(revokedCredIds);
  if (file.slots.some((s) => s.kind === "credential" && revoked.has(s.credId!))) reasons.push("revoked-holder");
  return { exposed: reasons.length > 0, reasons };
}

// ── restore (§31.4) ────────────────────────────────────────────────────────

function restoreContext(i: { accountId: string; destinationServerId: string; archiveId: string; archiveDigest: string }): Bytes[] {
  if (!isHexOf(i.accountId, 16) || !isHexOf(i.destinationServerId, 32) || !isHexOf(i.archiveId, 16) || !isHexOf(i.archiveDigest, 32)) return fail("bad-encoding");
  return [fromHex(i.accountId), fromHex(i.destinationServerId), fromHex(i.archiveId), enc.encode("restore"), fromHex(i.archiveDigest)];
}

export interface RestoreBinding {
  accountId: string;
  destinationServerId: string;
  archiveId: string;
  /** SHA-256 over the whole `.flagship` file, hex. */
  archiveDigest: string;
}

/**
 * The restoring device's envelope: `CK` sealed to the destination box's receive key. The sender key id is the opening
 * credential's id (or 32 zero bytes for a UMK holder without one), so the box can see who handed it the key.
 */
export function sealRestoreEnvelope(args: RestoreBinding & { boxKemPub: Bytes; senderId: string; contentKey: Bytes; issuedAt: number; eseed?: Bytes }): string {
  if (args.contentKey.length !== 32 || !isHexOf(args.senderId, 32)) fail("bad-encoding");
  let pk: Bytes;
  try {
    pk = parseHybridSealPublicKey(args.boxKemPub);
  } catch {
    return fail("bad-public-key");
  }
  const opts = { purpose: PURPOSE_SERVER_BACKUP_WRAP_V3, senderKeyId: fromHex(args.senderId), issuedAt: args.issuedAt };
  const ctx = restoreContext(args);
  return toHex(args.eseed ? hybridSealWithRandomness(pk, opts, ctx, args.contentKey, args.eseed) : hybridSeal(pk, opts, ctx, args.contentKey));
}

/** What a `server.restore` command's `keyEnvelopeDigest` names. */
export const restoreEnvelopeDigest = (envelopeHex: string): string => toHex(sha256(fromHex(envelopeHex)));

/**
 * The destination box: opens the envelope only for the binding it was made for and only when the command's
 * `keyEnvelopeDigest` is this envelope's digest (the box checked the command itself, §29.3). Any mismatch is
 * `restore-mismatch` before a key is released; the sender must be an id the box accepted (`allowedSender`).
 */
export function openRestoreEnvelope(args: RestoreBinding & { boxKemSeed: Bytes; envelopeHex: string; keyEnvelopeDigest: string; allowedSender?: (senderId: string) => boolean }): { contentKey: Bytes; senderId: string } {
  if (!HEX.test(args.envelopeHex) || restoreEnvelopeDigest(args.envelopeHex) !== args.keyEnvelopeDigest) return fail("restore-mismatch");
  try {
    const { header, plaintext } = hybridOpen(args.boxKemSeed, PURPOSE_SERVER_BACKUP_WRAP_V3, restoreContext(args), fromHex(args.envelopeHex));
    const senderId = toHex(header.senderKeyId);
    if (plaintext.length !== 32) return fail("decrypt-failed");
    if (args.allowedSender && !args.allowedSender(senderId)) return fail("restore-mismatch");
    return { contentKey: plaintext, senderId };
  } catch (e) {
    if (e instanceof BackupV3Error) throw e;
    if (e instanceof PqHybridError) return fail("restore-mismatch");
    throw e;
  }
}

/** `hybridSealKeygen(seed).publicKey` as hex, for a credential or the box. */
export const backupRecipientPubHex = (seed: Bytes): string => toHex(hybridSealKeygen(seed).publicKey);
