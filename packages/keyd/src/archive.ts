/**
 * Server-archive keys held by keyd (plan G6/R6; pq-suites.md §31.3-§31.4, Q01 P24). The daemon makes a
 * backup and opens one without ever holding the archive's content key CK: it gets an opaque handle and
 * asks keyd to seal and open the data file's frames and the backup file's body under the keys derived
 * from CK. CK is random per backup and leaves keyd only inside wraps for the account backup recipient
 * and the credentials the owner granted `backup-open`.
 *
 *   archive.create       {archiveId, accountId, serverId, issuedAt, recipients:[{role, recipientId, pub}]}
 *                                                               → {handle, wraps}
 *   archive.passcodeSlot {handle, passcode}                    → {slot} (Argon2id; the passcode is not kept)
 *   archive.import      {archiveId, accountId, serverId, key}   a content key the daemon's local custody tests use
 *   archive.restoreOpen {archiveId, accountId, serverId, archiveDigest, keyEnvelopeDigest, envelope}
 *                                                               opens a restore envelope with the box receive key
 *                                                               → {handle, senderId}
 *   archive.sealFrame / openFrame / sealBody / openBody / close  as before, under the v3 keys and AAD
 *
 * Sealing in order is enforced here because the nonce is the frame index. Rust twin:
 * rust/crates/flagship-keyd/src/archive.rs.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  BackupV3Error,
  backupBodyKeyV3,
  backupDataKeyV3,
  backupFrameAadV3,
  backupFrameNonceV3,
  openRestoreEnvelope,
  sealBackupWrap,
  wrapPasscodeSlotV3,
} from "@flagship/protocol";
import { KeydError, hexArg, noExtraArgs, strArg, toHex } from "./wire.js";

export const ARCHIVE_MAX_HANDLES = 8;
export const ARCHIVE_HANDLE_IDLE_MS = 2 * 60 * 60_000;
export const ARCHIVE_MAX_FRAME = 1024 * 1024 + 16;
export const ARCHIVE_MAX_BODY = 256 * 1024;
export const ARCHIVE_MAX_RECIPIENTS = 65;

const ID16 = /^[0-9a-f]{32}$/;
const ID32 = /^[0-9a-f]{64}$/;

interface Handle {
  archiveId: string;
  dataKey: Buffer;
  bodyKey: Buffer;
  contentKey: Buffer;
  accountId: string;
  serverId: string;
  nextSeal: number;
  sealedLast: boolean;
  usedAt: number;
}

function seal(key: Buffer, nonce: Uint8Array, aad: Uint8Array, plain: Buffer): Buffer {
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}

function open(key: Buffer, nonce: Uint8Array, aad: Uint8Array, ct: Buffer): Buffer {
  if (ct.length < 16) throw new KeydError("failed", "authentication failed");
  const d = createDecipheriv("aes-256-gcm", key, nonce);
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - 16));
  try {
    return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  } catch {
    throw new KeydError("failed", "authentication failed");
  }
}

const bodyAad = (h: Handle) => Buffer.from(`flagship/server-backup-body/v3|${h.accountId}|${h.serverId}|${h.archiveId}`, "utf8");

function indexArg(a: Record<string, unknown>): number {
  const v = a.index;
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new KeydError("bad-request", "index must be a non-negative integer");
  return v;
}

function lastArg(a: Record<string, unknown>): boolean {
  if (typeof a.last !== "boolean") throw new KeydError("bad-request", "last must be true or false");
  return a.last;
}

function idArg(a: Record<string, unknown>, name: string, pattern: RegExp, what: string): string {
  const id = strArg(a, name, 64);
  if (!pattern.test(id)) throw new KeydError("bad-request", `${name} must be ${what} of lowercase hex`);
  return id;
}

export class ArchiveKeys {
  readonly #now: () => number;
  readonly #kemSeed: () => Uint8Array;
  readonly #handles = new Map<string, Handle>();

  /** `kemSeed` returns the box receive key's seed (throws not-provisioned without one). */
  constructor(kemSeed: () => Uint8Array, now: () => number = Date.now) {
    this.#kemSeed = kemSeed;
    this.#now = now;
  }

  #prune(): void {
    const t = this.#now();
    for (const [h, v] of this.#handles) {
      if (t - v.usedAt > ARCHIVE_HANDLE_IDLE_MS) {
        wipe(v);
        this.#handles.delete(h);
      }
    }
  }

  #open(contentKey: Buffer, ids: { archiveId: string; accountId: string; serverId: string }): string {
    this.#prune();
    if (this.#handles.size >= ARCHIVE_MAX_HANDLES) {
      contentKey.fill(0);
      throw new KeydError("rate-limited", "too many archive keys are open");
    }
    const h = randomBytes(16).toString("hex");
    this.#handles.set(h, {
      ...ids,
      contentKey,
      dataKey: Buffer.from(backupDataKeyV3(contentKey, ids.archiveId)),
      bodyKey: Buffer.from(backupBodyKeyV3(contentKey, ids.archiveId)),
      nextSeal: 0,
      sealedLast: false,
      usedAt: this.#now(),
    });
    return h;
  }

  #handle(a: Record<string, unknown>): Handle {
    this.#prune();
    const h = strArg(a, "handle", 32);
    const v = this.#handles.get(h);
    if (!v) throw new KeydError("not-provisioned", "no such archive key");
    v.usedAt = this.#now();
    return v;
  }

  destroy(): void {
    for (const v of this.#handles.values()) wipe(v);
    this.#handles.clear();
  }

  handle(op: string, a: Record<string, unknown>): Record<string, unknown> {
    switch (op) {
      case "archive.create": {
        noExtraArgs(a, ["archiveId", "accountId", "serverId", "issuedAt", "recipients"]);
        const ids = {
          archiveId: idArg(a, "archiveId", ID16, "16 bytes"),
          accountId: idArg(a, "accountId", ID16, "16 bytes"),
          serverId: idArg(a, "serverId", ID32, "32 bytes"),
        };
        const issuedAt = a.issuedAt;
        if (typeof issuedAt !== "number" || !Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new KeydError("bad-request", "issuedAt must be a time");
        const recipients = a.recipients;
        if (!Array.isArray(recipients) || recipients.length === 0 || recipients.length > ARCHIVE_MAX_RECIPIENTS) throw new KeydError("bad-request", "recipients must be a list of backup recipients");
        const contentKey = randomBytes(32);
        const wraps: unknown[] = [];
        let accounts = 0;
        try {
          for (const r of recipients) {
            if (typeof r !== "object" || r === null || Array.isArray(r)) throw new KeydError("bad-request", "recipients must be a list of backup recipients");
            const o = r as Record<string, unknown>;
            noExtraArgs(o, ["role", "recipientId", "pub"]);
            const role = o.role;
            if (role !== "account" && role !== "credential") throw new KeydError("bad-request", "role must be account or credential");
            if (role === "account") accounts++;
            wraps.push(
              sealBackupWrap({
                ...ids,
                role,
                recipientId: idArg(o, "recipientId", ID32, "32 bytes"),
                recipientPub: hexArg(o, "pub", { min: 1216, max: 1216 }),
                contentKey,
                issuedAt,
              }),
            );
          }
        } catch (e) {
          contentKey.fill(0);
          if (e instanceof BackupV3Error) throw new KeydError("bad-request", `a recipient was refused: ${e.code}`);
          throw e;
        }
        if (accounts !== 1) {
          contentKey.fill(0);
          throw new KeydError("bad-request", "exactly one account recipient is required");
        }
        return { handle: this.#open(contentKey, ids), wraps };
      }
      case "archive.passcodeSlot": {
        noExtraArgs(a, ["handle", "passcode"]);
        const h = this.#handle(a);
        const passcode = strArg(a, "passcode", 256);
        return { slot: wrapPasscodeSlotV3(h.archiveId, h.contentKey, passcode, randomBytes(16), randomBytes(12)) };
      }
      case "archive.import": {
        noExtraArgs(a, ["archiveId", "accountId", "serverId", "key"]);
        const ids = {
          archiveId: idArg(a, "archiveId", ID16, "16 bytes"),
          accountId: idArg(a, "accountId", ID16, "16 bytes"),
          serverId: idArg(a, "serverId", ID32, "32 bytes"),
        };
        return { handle: this.#open(Buffer.from(hexArg(a, "key", { exact: 32 })), ids) };
      }
      case "archive.restoreOpen": {
        noExtraArgs(a, ["archiveId", "accountId", "serverId", "archiveDigest", "keyEnvelopeDigest", "envelope"]);
        const archiveId = idArg(a, "archiveId", ID16, "16 bytes");
        const accountId = idArg(a, "accountId", ID16, "16 bytes");
        const serverId = idArg(a, "serverId", ID32, "32 bytes");
        const archiveDigest = idArg(a, "archiveDigest", ID32, "32 bytes");
        const keyEnvelopeDigest = idArg(a, "keyEnvelopeDigest", ID32, "32 bytes");
        const envelopeHex = strArg(a, "envelope", 16384);
        let opened: { contentKey: Uint8Array; senderId: string };
        try {
          opened = openRestoreEnvelope({ accountId, destinationServerId: serverId, archiveId, archiveDigest, boxKemSeed: this.#kemSeed(), envelopeHex, keyEnvelopeDigest });
        } catch (e) {
          if (e instanceof BackupV3Error) throw new KeydError("failed", e.code);
          throw e;
        }
        return { handle: this.#open(Buffer.from(opened.contentKey), { archiveId, accountId, serverId }), senderId: opened.senderId };
      }
      case "archive.sealFrame": {
        noExtraArgs(a, ["handle", "index", "last", "plain"]);
        const h = this.#handle(a);
        const index = indexArg(a);
        const last = lastArg(a);
        const plain = Buffer.from(hexArg(a, "plain", { max: ARCHIVE_MAX_FRAME }));
        if (h.sealedLast || index !== h.nextSeal) throw new KeydError("forbidden", "frames are sealed once each, in order");
        const frame = seal(h.dataKey, backupFrameNonceV3(index), backupFrameAadV3(h.archiveId, last), plain);
        h.nextSeal = index + 1;
        if (last) h.sealedLast = true;
        return { frame: toHex(frame) };
      }
      case "archive.openFrame": {
        noExtraArgs(a, ["handle", "index", "last", "frame"]);
        const h = this.#handle(a);
        const index = indexArg(a);
        const last = lastArg(a);
        const frame = Buffer.from(hexArg(a, "frame", { min: 16, max: ARCHIVE_MAX_FRAME + 16 }));
        return { plain: toHex(open(h.dataKey, backupFrameNonceV3(index), backupFrameAadV3(h.archiveId, last), frame)) };
      }
      case "archive.sealBody": {
        noExtraArgs(a, ["handle", "body"]);
        const h = this.#handle(a);
        const body = Buffer.from(hexArg(a, "body", { max: ARCHIVE_MAX_BODY }));
        const nonce = randomBytes(12);
        return { nonce: toHex(nonce), sealed: toHex(seal(h.bodyKey, nonce, bodyAad(h), body)) };
      }
      case "archive.openBody": {
        noExtraArgs(a, ["handle", "nonce", "sealed"]);
        const h = this.#handle(a);
        const nonce = Buffer.from(hexArg(a, "nonce", { exact: 12 }));
        const sealed = Buffer.from(hexArg(a, "sealed", { min: 16, max: ARCHIVE_MAX_BODY + 16 }));
        return { body: toHex(open(h.bodyKey, nonce, bodyAad(h), sealed)) };
      }
      case "archive.close": {
        noExtraArgs(a, ["handle"]);
        const h = strArg(a, "handle", 32);
        const v = this.#handles.get(h);
        if (v) wipe(v);
        return { closed: this.#handles.delete(h) };
      }
      default:
        throw new KeydError("unknown-op", "unknown operation");
    }
  }
}

function wipe(v: Handle): void {
  v.contentKey.fill(0);
  v.dataKey.fill(0);
  v.bodyKey.fill(0);
}
