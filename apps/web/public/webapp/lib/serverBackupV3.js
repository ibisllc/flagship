// Server backups v3 (pq-suites.md §31.3-§31.4, §33.4; Q01 P24, owner decision D3): the webapp's port of
// packages/protocol/src/serverBackupV3.ts. Same bytes and codes, checked against test-vectors/server-backup-v3.
//
// A backup has a random content key CK. The box wraps it (flagship/hybrid-seal/v1, purpose
// flagship/server-backup-wrap/v3, sender = the box's server id) for the account backup recipient and for every
// credential holding backup-open for that server, plus an Argon2id passcode slot. A browser credential opens its own
// wrap with its kemBackup seed, the admin phone offline. A restore hands CK to the destination box in an envelope
// bound to the archive, the destination, the archive digest and the `server.restore` command's keyEnvelopeDigest.

import { gcm, hkdf, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { bytesToHex, hexToBytes } from "../keystore.js";
import { deriveAccountBackupSeed } from "./accountBackupRecipient.js";
import { BACKUP_ARGON_PARAMS, parseBackupBody, passcodeKek } from "./serverBackupFormat.js";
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

export const SERVER_BACKUP_FORMAT_V3 = 3;
export const PURPOSE_SERVER_BACKUP_WRAP_V3 = "flagship/server-backup-wrap/v3";
export const SALT_BACKUP_DATA_V3 = "flagship/server-backup-data/v3";
export const SALT_BACKUP_BODY_V3 = "flagship/server-backup-body/v3";
const TAG_SLOT_V3 = "flagship/server-backup-slot/v3";
const TAG_BODY_V3 = "flagship/server-backup-body/v3";
const TAG_FRAME_V3 = "flagship/server-backup-data/v3";
export const BACKUP_V3_MAGIC = "flagship-backup";
export const BACKUP_V3_MAX_CREDENTIAL_WRAPS = 64;
const BACKUP_V3_FILE_MAX = 256 * 1024;
const WRAP_PLAINTEXT_LEN = 32;

/** `code`: bad-encoding | unsupported-version | bad-public-key | wrong-account | wrong-server | wrong-archive | no-wrap | decrypt-failed | locked | damaged | restore-mismatch. */
export class BackupV3Error extends Error {
  constructor(code) {
    super(code);
    this.name = "BackupV3Error";
    this.code = code;
  }
}
const fail = (code) => {
  throw new BackupV3Error(code);
};

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})+$/;
const toHex = (b) => bytesToHex(b);
const fromHex = (h) => hexToBytes(h);
const isHexOf = (v, bytes) => typeof v === "string" && v.length === bytes * 2 && HEX.test(v);
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

function derive(contentKey, archiveId, salt) {
  if (!(contentKey instanceof Uint8Array) || contentKey.length !== 32 || !isHexOf(archiveId, 16)) fail("bad-encoding");
  return hkdf(sha256, contentKey, enc.encode(salt), fromHex(archiveId), 32);
}
export const backupDataKeyV3 = (contentKey, archiveId) => derive(contentKey, archiveId, SALT_BACKUP_DATA_V3);
export const backupBodyKeyV3 = (contentKey, archiveId) => derive(contentKey, archiveId, SALT_BACKUP_BODY_V3);

/** The 12-byte nonce of frame `index`. */
export function backupFrameNonceV3(index) {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(index));
  return n;
}
export const backupFrameAadV3 = (archiveId, last) => enc.encode(`${TAG_FRAME_V3}|${archiveId}|${last ? 1 : 0}`);

// ── wraps ──────────────────────────────────────────────────────────────────

function checkIds(i) {
  if (!isHexOf(i.accountId, 16) || !isHexOf(i.serverId, 32) || !isHexOf(i.archiveId, 16)) fail("bad-encoding");
}
function wrapContext(i, role, recipientId) {
  if (!isHexOf(recipientId, 32)) fail("bad-encoding");
  return [fromHex(i.accountId), fromHex(i.serverId), fromHex(i.archiveId), enc.encode(role), fromHex(recipientId)];
}

/** `{ accountId, serverId, archiveId, role: "account"|"credential", recipientId, recipientPub, contentKey, issuedAt, eseed? }` → a wrap. */
export function sealBackupWrap(args) {
  checkIds(args);
  if (args.role !== "account" && args.role !== "credential") fail("bad-encoding");
  if (!(args.contentKey instanceof Uint8Array) || args.contentKey.length !== WRAP_PLAINTEXT_LEN) fail("bad-encoding");
  if (!Number.isSafeInteger(args.issuedAt) || args.issuedAt < 0) fail("bad-encoding");
  let pk;
  try {
    pk = parseHybridSealPublicKey(args.recipientPub);
  } catch {
    fail("bad-public-key");
  }
  const opts = { purpose: PURPOSE_SERVER_BACKUP_WRAP_V3, senderKeyId: fromHex(args.serverId), issuedAt: args.issuedAt };
  const ctx = wrapContext(args, args.role, args.recipientId);
  const sealed = args.eseed ? hybridSealWithRandomness(pk, opts, ctx, args.contentKey, args.eseed) : hybridSeal(pk, opts, ctx, args.contentKey);
  const recipientKeyId = toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk));
  return args.role === "account"
    ? { kind: "account", recipientKeyId, sealedHex: toHex(sealed) }
    : { kind: "credential", credId: args.recipientId, recipientKeyId, sealedHex: toHex(sealed) };
}

/** Opens one wrap with the recipient's X-Wing seed. */
export function openBackupWrap({ accountId, serverId, archiveId, wrap, recipientSeed }) {
  checkIds({ accountId, serverId, archiveId });
  const recipientId = wrap.kind === "account" ? wrap.recipientKeyId : wrap.credId;
  if (recipientId === undefined) fail("bad-encoding");
  try {
    const { header, plaintext } = hybridOpen(recipientSeed, PURPOSE_SERVER_BACKUP_WRAP_V3, wrapContext({ accountId, serverId, archiveId }, wrap.kind, recipientId), fromHex(wrap.sealedHex));
    if (!eq(header.senderKeyId, fromHex(serverId)) || plaintext.length !== WRAP_PLAINTEXT_LEN) fail("decrypt-failed");
    return plaintext;
  } catch (e) {
    if (e instanceof BackupV3Error) throw e;
    if (e instanceof PqHybridError) fail("decrypt-failed");
    throw e;
  }
}

/** Shape and header check of a wrap (the sender must be `serverId`). */
export function checkBackupWrap(wrap, serverId) {
  if (typeof wrap !== "object" || wrap === null || Array.isArray(wrap)) fail("bad-encoding");
  const credential = wrap.kind === "credential";
  if (wrap.kind !== "account" && !credential) fail("bad-encoding");
  if (Object.keys(wrap).sort().join(",") !== (credential ? "credId,kind,recipientKeyId,sealedHex" : "kind,recipientKeyId,sealedHex")) fail("bad-encoding");
  if (credential && !isHexOf(wrap.credId, 32)) fail("bad-encoding");
  if (!isHexOf(wrap.recipientKeyId, 32) || typeof wrap.sealedHex !== "string" || !HEX.test(wrap.sealedHex) || wrap.sealedHex.length > 8192) fail("bad-encoding");
  let header;
  try {
    header = decodeEnvelope(fromHex(wrap.sealedHex)).header;
  } catch {
    fail("bad-encoding");
  }
  if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== PURPOSE_SERVER_BACKUP_WRAP_V3) fail("unsupported-version");
  if (!eq(header.senderKeyId, fromHex(serverId))) fail("wrong-server");
  if (!header.recipientKeyId || toHex(header.recipientKeyId) !== wrap.recipientKeyId) fail("bad-encoding");
  if (header.bodyLen !== HYBRID_SEAL_ENC_LEN + WRAP_PLAINTEXT_LEN + HYBRID_SEAL_TAG_LEN) fail("bad-encoding");
  return credential
    ? { kind: "credential", credId: wrap.credId, recipientKeyId: wrap.recipientKeyId, sealedHex: wrap.sealedHex }
    : { kind: "account", recipientKeyId: wrap.recipientKeyId, sealedHex: wrap.sealedHex };
}

// ── passcode slot (v3 tag; async: Argon2id yields to the page) ─────────────

const passcodeAad = (archiveId, kdf) => enc.encode([TAG_SLOT_V3, "passcode", archiveId, kdf.algo, `m=${kdf.m}`, `t=${kdf.t}`, `p=${kdf.p}`, kdf.saltHex].join("|"));

export async function wrapPasscodeSlotV3(archiveId, contentKey, passcode, salt, nonce, params = BACKUP_ARGON_PARAMS) {
  if (!isHexOf(archiveId, 16) || contentKey.length !== 32 || nonce.length !== 12 || salt.length !== 16) fail("bad-encoding");
  const kdf = { algo: "argon2id", m: params.m, t: params.t, p: params.p, saltHex: toHex(salt) };
  const kek = await passcodeKek(passcode, kdf);
  return { kind: "passcode", kdf, nonceHex: toHex(nonce), wrappedHex: toHex(gcm(kek, nonce, passcodeAad(archiveId, kdf)).encrypt(contentKey)) };
}

async function openPasscodeSlotV3(archiveId, slot, passcode) {
  try {
    const key = gcm(await passcodeKek(passcode, slot.kdf), fromHex(slot.nonceHex), passcodeAad(archiveId, slot.kdf)).decrypt(fromHex(slot.wrappedHex));
    return key.length === 32 ? key : null;
  } catch {
    return null;
  }
}

// ── the backup file ────────────────────────────────────────────────────────

function parseSlot(s, serverId) {
  if (typeof s !== "object" || s === null || Array.isArray(s)) fail("damaged");
  if (s.kind === "passcode") {
    const k = s.kdf;
    if (!isHexOf(s.nonceHex, 12) || !isHexOf(s.wrappedHex, 48)) fail("damaged");
    if (!k || typeof k !== "object" || k.algo !== "argon2id" || !isHexOf(k.saltHex, 16)) fail("damaged");
    const ok = (v, lo, hi) => Number.isSafeInteger(v) && v >= lo && v <= hi;
    if (!ok(k.p, 1, 16) || !ok(k.t, 1, 16) || !ok(k.m, 8, 1048576) || k.m < 8 * k.p) fail("damaged");
    return { kind: "passcode", kdf: { algo: "argon2id", m: k.m, t: k.t, p: k.p, saltHex: k.saltHex }, nonceHex: s.nonceHex, wrappedHex: s.wrappedHex };
  }
  try {
    return checkBackupWrap(s, serverId);
  } catch {
    return fail("damaged");
  }
}

/** Reads a backup file's outer layer: any other version is `unsupported-version`, any damage `damaged`. */
export function parseBackupFileV3(text) {
  if (typeof text !== "string" || text.length > BACKUP_V3_FILE_MAX) fail("bad-encoding");
  let o;
  try {
    o = JSON.parse(text);
  } catch {
    fail("bad-encoding");
  }
  if (typeof o !== "object" || o === null || Array.isArray(o) || o.magic !== BACKUP_V3_MAGIC) fail("bad-encoding");
  if (o.v !== SERVER_BACKUP_FORMAT_V3) fail("unsupported-version");
  if (Object.keys(o).sort().join(",") !== "accountId,archiveId,bodyHex,bodyNonceHex,magic,serverId,slots,v") fail("damaged");
  if (!isHexOf(o.accountId, 16) || !isHexOf(o.serverId, 32) || !isHexOf(o.archiveId, 16) || !isHexOf(o.bodyNonceHex, 12)) fail("damaged");
  if (typeof o.bodyHex !== "string" || !HEX.test(o.bodyHex) || o.bodyHex.length < 34) fail("damaged");
  if (!Array.isArray(o.slots) || o.slots.length < 1 || o.slots.length > BACKUP_V3_MAX_CREDENTIAL_WRAPS + 2) fail("damaged");
  const slots = o.slots.map((s) => parseSlot(s, o.serverId));
  const seen = new Set();
  for (const s of slots) {
    const key = s.kind === "credential" ? `credential:${s.credId}` : s.kind;
    if (seen.has(key)) fail("damaged");
    seen.add(key);
  }
  return { magic: BACKUP_V3_MAGIC, v: 3, accountId: o.accountId, serverId: o.serverId, archiveId: o.archiveId, slots, bodyNonceHex: o.bodyNonceHex, bodyHex: o.bodyHex };
}

const orderedSlot = (s) =>
  s.kind === "passcode"
    ? { kind: s.kind, kdf: { algo: s.kdf.algo, m: s.kdf.m, t: s.kdf.t, p: s.kdf.p, saltHex: s.kdf.saltHex }, nonceHex: s.nonceHex, wrappedHex: s.wrappedHex }
    : s.kind === "credential"
      ? { kind: s.kind, credId: s.credId, recipientKeyId: s.recipientKeyId, sealedHex: s.sealedHex }
      : { kind: s.kind, recipientKeyId: s.recipientKeyId, sealedHex: s.sealedHex };

/** The file's text: keys (and each slot's) in a fixed order, one trailing newline. */
export function serializeBackupFileV3(f) {
  return `${JSON.stringify({ magic: f.magic, v: f.v, accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, slots: f.slots.map(orderedSlot), bodyNonceHex: f.bodyNonceHex, bodyHex: f.bodyHex })}\n`;
}

const bodyAad = (f) => enc.encode(`${TAG_BODY_V3}|${f.accountId}|${f.serverId}|${f.archiveId}`);

/** Seals the body under bodyKey(CK). */
export function sealBackupFileV3({ accountId, serverId, archiveId, contentKey, slots, body, nonce }) {
  checkIds({ accountId, serverId, archiveId });
  if (nonce.length !== 12) fail("bad-encoding");
  const normalized = parseBackupBody(JSON.stringify(body));
  if (!normalized) fail("bad-encoding");
  const key = backupBodyKeyV3(contentKey, archiveId);
  const ct = gcm(key, nonce, bodyAad({ accountId, serverId, archiveId })).encrypt(enc.encode(JSON.stringify(normalized)));
  key.fill(0);
  return { magic: BACKUP_V3_MAGIC, v: 3, accountId, serverId, archiveId, slots, bodyNonceHex: toHex(nonce), bodyHex: toHex(ct) };
}

export function openBackupBodyV3(f, contentKey) {
  const key = backupBodyKeyV3(contentKey, f.archiveId);
  let plain;
  try {
    plain = gcm(key, fromHex(f.bodyNonceHex), bodyAad(f)).decrypt(fromHex(f.bodyHex));
  } catch {
    fail("damaged");
  } finally {
    key.fill(0);
  }
  return parseBackupBody(new TextDecoder().decode(plain)) ?? fail("damaged");
}

// ── opening ────────────────────────────────────────────────────────────────

const opened = (file, contentKey, via) => ({ file, body: openBackupBodyV3(file, contentKey), contentKey, via });

function checkExpect(f, expect) {
  if (f.accountId !== expect.accountId) fail("wrong-account");
  if (expect.serverId !== undefined && f.serverId !== expect.serverId) fail("wrong-server");
}

/** Any UMK holder (admin phone, recovery window): the `account` wrap. */
export function openBackupWithUmk(f, umk, expect) {
  checkExpect(f, expect);
  const wrap = f.slots.find((s) => s.kind === "account");
  if (!wrap) fail("no-wrap");
  const seed = deriveAccountBackupSeed(umk);
  try {
    return opened(f, openBackupWrap({ accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, wrap, recipientSeed: seed }), "account");
  } finally {
    seed.fill(0);
  }
}

/** An enrolled device: its own wrap, opened with its kemBackup seed. `no-wrap` when it was not granted this backup. */
export function openBackupWithCredential(f, cred, expect) {
  checkExpect(f, expect);
  const wrap = f.slots.find((s) => s.kind === "credential" && s.credId === cred.credId);
  if (!wrap) fail("no-wrap");
  return opened(f, openBackupWrap({ accountId: f.accountId, serverId: f.serverId, archiveId: f.archiveId, wrap, recipientSeed: cred.kemBackupSeed }), "credential");
}

export async function openBackupWithPasscodeV3(f, passcode) {
  const slot = f.slots.find((s) => s.kind === "passcode");
  if (!slot) fail("no-wrap");
  const key = await openPasscodeSlotV3(f.archiveId, slot, passcode);
  if (!key) fail("locked");
  return opened(f, key, "passcode");
}

// ── rewrap and exposure ────────────────────────────────────────────────────

export function rewrapAccountWrap({ accountId, serverId, archiveId, file, oldUmk, newRecipient, issuedAt, eseed }) {
  const old = openBackupWithUmk(file, oldUmk, { accountId, serverId });
  try {
    if (file.archiveId !== archiveId) fail("wrong-archive");
    return sealBackupWrap({ accountId, serverId, archiveId, role: "account", recipientId: newRecipient.keyId, recipientPub: fromHex(newRecipient.xwingPub), contentKey: old.contentKey, issuedAt, ...(eseed ? { eseed } : {}) });
  } finally {
    old.contentKey.fill(0);
  }
}

export function replaceAccountWrap(f, wrap) {
  if (wrap.kind !== "account") fail("bad-encoding");
  return { ...f, slots: [wrap, ...f.slots.filter((s) => s.kind !== "account")] };
}

export const backupWrapDigest = (w) => toHex(sha256(fromHex(w.sealedHex)));

export function backupKeyExposure(file, madeAt, compromiseCommittedAt, revokedCredIds) {
  const reasons = [];
  if (compromiseCommittedAt.some((t) => madeAt < t)) reasons.push("compromise");
  const revoked = new Set(revokedCredIds);
  if (file.slots.some((s) => s.kind === "credential" && revoked.has(s.credId))) reasons.push("revoked-holder");
  return { exposed: reasons.length > 0, reasons };
}

// ── restore ────────────────────────────────────────────────────────────────

function restoreContext(i) {
  if (!isHexOf(i.accountId, 16) || !isHexOf(i.destinationServerId, 32) || !isHexOf(i.archiveId, 16) || !isHexOf(i.archiveDigest, 32)) fail("bad-encoding");
  return [fromHex(i.accountId), fromHex(i.destinationServerId), fromHex(i.archiveId), enc.encode("restore"), fromHex(i.archiveDigest)];
}

/** CK sealed to the destination box's receive key; `senderId` is the opening credential's id (32 hex bytes). */
export function sealRestoreEnvelope(args) {
  if (args.contentKey.length !== 32 || !isHexOf(args.senderId, 32)) fail("bad-encoding");
  let pk;
  try {
    pk = parseHybridSealPublicKey(args.boxKemPub);
  } catch {
    fail("bad-public-key");
  }
  const opts = { purpose: PURPOSE_SERVER_BACKUP_WRAP_V3, senderKeyId: fromHex(args.senderId), issuedAt: args.issuedAt };
  const ctx = restoreContext(args);
  return toHex(args.eseed ? hybridSealWithRandomness(pk, opts, ctx, args.contentKey, args.eseed) : hybridSeal(pk, opts, ctx, args.contentKey));
}

/** What a `server.restore` command's `keyEnvelopeDigest` names. */
export const restoreEnvelopeDigest = (envelopeHex) => toHex(sha256(fromHex(envelopeHex)));

export function openRestoreEnvelope(args) {
  if (typeof args.envelopeHex !== "string" || !HEX.test(args.envelopeHex) || restoreEnvelopeDigest(args.envelopeHex) !== args.keyEnvelopeDigest) fail("restore-mismatch");
  try {
    const { header, plaintext } = hybridOpen(args.boxKemSeed, PURPOSE_SERVER_BACKUP_WRAP_V3, restoreContext(args), fromHex(args.envelopeHex));
    const senderId = toHex(header.senderKeyId);
    if (plaintext.length !== 32) fail("decrypt-failed");
    if (args.allowedSender && !args.allowedSender(senderId)) fail("restore-mismatch");
    return { contentKey: plaintext, senderId };
  } catch (e) {
    if (e instanceof BackupV3Error) throw e;
    if (e instanceof PqHybridError) fail("restore-mismatch");
    throw e;
  }
}

export const backupRecipientPubHex = (seed) => toHex(hybridSealKeygen(seed).publicKey);
