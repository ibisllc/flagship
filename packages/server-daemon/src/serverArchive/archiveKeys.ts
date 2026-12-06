/**
 * Who holds a server archive's keys (plan G6/R6). Where flagship-keyd runs, the content key of every
 * backup this box makes or opens, and the account keys an admin device deposited for scheduled
 * backups, live in keyd: this process gets an opaque handle and asks keyd to seal or open each frame
 * and the backup file's body. A key the owner's app sends (Back up now, a restore) is handed to keyd
 * at once and the copy here zeroed before the request returns. Without keyd (a classic box, a
 * developer run) the keys stay in this process as before.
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
  type BackupWrap,
  type PasscodeSlot,
} from "@flagship/protocol";
import { KeydClient } from "@flagship/keyd";
import { ArchiveError } from "./format.js";
import { archiveIsolationStats } from "./isolation.js";

/** Whose backup this is: the account, the box that made it, and its random id. */
export interface ArchiveIds {
  archiveId: string;
  accountId: string;
  serverId: string;
}

/** A key a backup's content key is wrapped for: the account recipient, or one credential's kemBackup. */
export interface WrapRecipient {
  role: "account" | "credential";
  recipientId: string;
  /** The X-Wing public key, hex. */
  pub: string;
}

/** Seals and opens one archive's frames and body, under a key it may not hold itself. */
export interface ArchiveCipher {
  readonly archiveId: string;
  readonly custody: "keyd" | "daemon";
  sealFrame(index: number, last: boolean, plain: Buffer): Promise<Buffer>;
  openFrame(index: number, last: boolean, body: Buffer): Promise<Buffer>;
  sealBody(plain: Buffer): Promise<{ nonce: Buffer; sealed: Buffer }>;
  openBody(nonce: Buffer, sealed: Buffer): Promise<Buffer>;
  /** The Argon2id passcode slot for the content key (the passcode is not kept). */
  passcodeSlot(passcode: string): Promise<PasscodeSlot>;
  /** Forget the key (zeroed here, or the keyd handle closed). */
  close(): Promise<void>;
}

const WHAT_DATA = "the backup's data file can't be opened: wrong key, or it was changed or cut short";
const WHAT_BODY = "the backup file's sealed part does not open with the backup's key";

/** The content key in this process (classic boxes, tests). Takes the buffer; `close` zeroes it. */
export function localCipher(contentKey: Buffer, ids: ArchiveIds): ArchiveCipher {
  if (contentKey.length !== 32) throw new ArchiveError("the backup key must be 32 bytes");
  const dataKey = Buffer.from(backupDataKeyV3(contentKey, ids.archiveId));
  const bodyKey = Buffer.from(backupBodyKeyV3(contentKey, ids.archiveId));
  const bodyAad = Buffer.from(`flagship/server-backup-body/v3|${ids.accountId}|${ids.serverId}|${ids.archiveId}`, "utf8");
  const gcm = (key: Buffer, nonce: Uint8Array, aad: Uint8Array, plain: Buffer): Buffer => {
    const c = createCipheriv("aes-256-gcm", key, nonce);
    c.setAAD(aad);
    return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  };
  const ungcm = (key: Buffer, nonce: Uint8Array, aad: Uint8Array, body: Buffer, what: string): Buffer => {
    if (body.length < 16) throw new ArchiveError(what);
    const d = createDecipheriv("aes-256-gcm", key, nonce);
    d.setAAD(aad);
    d.setAuthTag(body.subarray(body.length - 16));
    try {
      return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
    } catch {
      throw new ArchiveError(what);
    }
  };
  return {
    archiveId: ids.archiveId,
    custody: "daemon",
    sealFrame: async (index, last, plain) => gcm(dataKey, backupFrameNonceV3(index), backupFrameAadV3(ids.archiveId, last), plain),
    openFrame: async (index, last, body) => ungcm(dataKey, backupFrameNonceV3(index), backupFrameAadV3(ids.archiveId, last), body, WHAT_DATA),
    sealBody: async (plain) => {
      const nonce = randomBytes(12);
      return { nonce, sealed: gcm(bodyKey, nonce, bodyAad, plain) };
    },
    openBody: async (nonce, sealed) => ungcm(bodyKey, nonce, bodyAad, sealed, WHAT_BODY),
    passcodeSlot: async (passcode) => wrapPasscodeSlotV3(ids.archiveId, contentKey, passcode, randomBytes(16), randomBytes(12)),
    close: async () => {
      contentKey.fill(0);
      dataKey.fill(0);
      bodyKey.fill(0);
    },
  };
}

/** What the archive code needs of a keyd connection. */
export interface KeydCaller {
  call(op: string, args: Record<string, unknown>): Promise<Record<string, unknown>>;
}


function keydCipher(c: KeydCaller, handle: string, archiveId: string): ArchiveCipher {
  const call = async (op: string, args: Record<string, unknown>, what: string) => {
    try {
      return await c.call(op, { handle, ...args });
    } catch (e) {
      archiveIsolationStats.keydRefusals++;
      const code = (e as { code?: string }).code;
      throw new ArchiveError(code === "failed" ? what : `${what} (${(e as Error).message})`);
    }
  };
  return {
    archiveId,
    custody: "keyd",
    async sealFrame(index, last, plain) {
      archiveIsolationStats.keydFrames++;
      const r = await call("archive.sealFrame", { index, last, plain: plain.toString("hex") }, "the backup couldn't be sealed");
      return Buffer.from(String(r.frame), "hex");
    },
    async openFrame(index, last, body) {
      archiveIsolationStats.keydFrames++;
      const r = await call("archive.openFrame", { index, last, frame: body.toString("hex") }, "the backup's data file can't be opened: wrong key, or it was changed or cut short");
      return Buffer.from(String(r.plain), "hex");
    },
    async sealBody(plain) {
      const r = await call("archive.sealBody", { body: plain.toString("hex") }, "the backup file couldn't be sealed");
      return { nonce: Buffer.from(String(r.nonce), "hex"), sealed: Buffer.from(String(r.sealed), "hex") };
    },
    async openBody(nonce, sealed) {
      const r = await call("archive.openBody", { nonce: nonce.toString("hex"), sealed: sealed.toString("hex") }, "the backup file's sealed part does not open with the backup's key");
      return Buffer.from(String(r.body), "hex");
    },
    async passcodeSlot(passcode) {
      const r = await call("archive.passcodeSlot", { passcode }, "the passcode slot couldn't be made");
      return r.slot as PasscodeSlot;
    },
    async close() {
      await c.call("archive.close", { handle }).catch(() => undefined);
    },
  };
}

/** Where this box's archive keys live: keyd, or this process. */
export interface ArchiveKeyCustody {
  readonly kind: "keyd" | "daemon";
  /** A random content key, wrapped for each recipient: the cipher and the wraps (account first). */
  create(ids: ArchiveIds, recipients: WrapRecipient[], issuedAt: number): Promise<{ cipher: ArchiveCipher; wraps: BackupWrap[] }>;
  /** A content key the caller already holds (tests, classic boxes). The buffer is zeroed before this returns. */
  importKey(ids: ArchiveIds, key: Buffer): Promise<ArchiveCipher>;
  /** Open a restore envelope with this box's receive key (`restore-mismatch` unless it binds these ids). */
  restoreOpen(ids: ArchiveIds, b: { archiveDigest: string; keyEnvelopeDigest: string; envelope: string }): Promise<{ cipher: ArchiveCipher; senderId: string }>;
}

export const daemonCustody = (boxKemSeed: () => Uint8Array): ArchiveKeyCustody => ({
  kind: "daemon",
  async create(ids, recipients, issuedAt) {
    const key = randomBytes(32);
    try {
      const wraps = recipients.map((r) =>
        sealBackupWrap({ ...ids, role: r.role, recipientId: r.recipientId, recipientPub: Uint8Array.from(Buffer.from(r.pub, "hex")), contentKey: key, issuedAt }),
      );
      return { cipher: localCipher(Buffer.from(key), ids), wraps };
    } catch (e) {
      if (e instanceof BackupV3Error) throw new ArchiveError(`a backup recipient was refused: ${e.code}`);
      throw e;
    } finally {
      key.fill(0);
    }
  },
  importKey: async (ids, key) => swap(key, ids),
  async restoreOpen(ids, b) {
    try {
      const o = openRestoreEnvelope({
        accountId: ids.accountId,
        destinationServerId: ids.serverId,
        archiveId: ids.archiveId,
        archiveDigest: b.archiveDigest,
        boxKemSeed: boxKemSeed(),
        envelopeHex: b.envelope,
        keyEnvelopeDigest: b.keyEnvelopeDigest,
      });
      return { cipher: localCipher(Buffer.from(o.contentKey), ids), senderId: o.senderId };
    } catch (e) {
      if (e instanceof BackupV3Error) throw new ArchiveError(`the restore key was refused: ${e.code}`);
      throw e;
    }
  },
});

/** Copy the key into a buffer the cipher owns and zero the caller's. */
function swap(key: Buffer, ids: ArchiveIds): ArchiveCipher {
  const own = Buffer.from(key);
  key.fill(0);
  return localCipher(own, ids);
}

export function keydCustody(c: KeydCaller): ArchiveKeyCustody {
  return {
    kind: "keyd",
    async create(ids, recipients, issuedAt) {
      const r = await c.call("archive.create", { ...ids, issuedAt, recipients });
      archiveIsolationStats.keydArchives++;
      return { cipher: keydCipher(c, String(r.handle), ids.archiveId), wraps: r.wraps as BackupWrap[] };
    },
    async importKey(ids, key) {
      const hexKey = key.toString("hex");
      key.fill(0);
      const r = await c.call("archive.import", { ...ids, key: hexKey });
      archiveIsolationStats.keydArchives++;
      return keydCipher(c, String(r.handle), ids.archiveId);
    },
    async restoreOpen(ids, b) {
      try {
        const r = await c.call("archive.restoreOpen", { ...ids, archiveDigest: b.archiveDigest, keyEnvelopeDigest: b.keyEnvelopeDigest, envelope: b.envelope });
        archiveIsolationStats.keydArchives++;
        return { cipher: keydCipher(c, String(r.handle), ids.archiveId), senderId: String(r.senderId) };
      } catch (e) {
        throw new ArchiveError(`the restore key was refused (${(e as Error).message})`);
      }
    },
  };
}

/** A keyd connection that (re)connects on use, for the archive operations. */
export function keydCallerFor(socketPath: string, component = "daemon-archive"): KeydCaller {
  let client: KeydClient | null = null;
  let connecting: Promise<KeydClient> | null = null;
  const get = async (): Promise<KeydClient> => {
    if (client) return client;
    connecting ??= (async () => {
      const c = new KeydClient({ socketPath, component, timeoutMs: 60_000 });
      await c.connect();
      client = c;
      return c;
    })().finally(() => {
      connecting = null;
    });
    return connecting;
  };
  return {
    async call(op, args) {
      const c = await get();
      try {
        return await c.call(op as never, args);
      } catch (e) {
        if (/connection closed|not connected/.test((e as Error).message)) {
          c.close();
          client = null;
        }
        throw e;
      }
    },
  };
}
