/**
 * The disk's keyslot after an account-key change (docs/account-key-rotation.md "Servers").
 *
 * A removed device that once opened `.com`'s copy of the disk key may have kept the passphrase. After a
 * change the box swaps it: an admin device sends the passphrase the disk opens with now (a `disk-rekey`
 * re-key, verified like the others in serverRekeyConsumer.ts and confirmed by the new account key), the
 * box makes a fresh one and the root steps (privd `host diskkey`, policy.ts DISK_REKEY_SCRIPT) run in an
 * order where every crash leaves a disk that `.com`'s copy opens:
 *
 *   started    the new passphrase is chosen and journaled
 *   added      `diskkey add`: a keyslot for it, proven to open the volume (`cryptsetup open --test-passphrase`,
 *              both passphrases open it): the passphrase is tested against LUKS before it is sealed (§31.2 R2)
 *   deposited  `.com`'s copy is the new passphrase as a `flagship/disk-backup/v3` backup (pq-suites.md §31.2), sealed
 *              to the account backup recipient of the box's verified authorization state, with keyd's manifest
 *              (`disk.backup.sign`: the STK-signed statement naming keyslot generation + 1 and committing to it)
 *   rewrapped  keyd stages the new passphrase (`disk.keyslot.stage`) and every unlock holder's wrap of
 *              S = P xor K_boot is made under it and deposited at `.com`: from here a boot's wrap opens the new
 *              keyslot (both still open the disk). Not journaled: it is repeated until the deposit is stored.
 *   done       `diskkey kill`: every other keyslot is gone, the old passphrase no longer opens the volume,
 *              exactly one keyslot is left (the burn-time proof, docs/luks-burn-passphrase-removal.md); then keyd
 *              moves P to the staged passphrase at the next generation (`disk.keyslot.advance`)
 *
 * Rollback (`diskkey drop-new`) only before the copy on `.com` could have changed: a failed add, or a
 * deposit `.com` refused. A deposit whose answer was lost stays `added` and is sent again (both keys
 * open the disk meanwhile); a failed kill stays `deposited` and is run again.
 *
 * The journal (`<dataDir>/disk-rekey.key`, 0600) holds both passphrases until done: it lives on the
 * volume they open, so it reveals nothing a reader of the volume lacks; `.key` keeps the broker from
 * ever being asked to read it. The broker reads the two passphrases from DISK_REKEY_DIR (a RAM disk),
 * written for each step and removed after it.
 */
import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { DISK_REKEY_DIR, DISK_REKEY_SCRIPT } from "@flagship/privd";
import {
  canonicalPutSealedLuksKey,
  checkAccountBackupRecipient,
  sealDiskBackup,
  type AccountBackupRecipient,
  type AuthState,
  type DiskBackupManifestWire,
  type DiskBackupWire,
} from "@flagship/protocol";
import { readStateFile, removeDurable, writeFileDurable } from "./durableFile.js";
import { privd, runsUnprivileged } from "./privileged.js";

export type DiskRekeyStep = "add" | "test" | "kill" | "drop-new" | "reencrypt-start" | "reencrypt-status";

export interface DiskKeyslotRunner {
  /** Runs one root step; throws with the step's own message when it fails. */
  step(s: DiskRekeyStep): Promise<string>;
}

/** What `.com` said to the new copy: kept, refused (not stored), or no answer (it may have been stored). */
export type DepositVerdict = "stored" | "refused" | "unknown";

export interface DiskRekeyOptions {
  journalPath: string;
  keyDir?: string;
  runner: DiskKeyslotRunner;
  /** This box's name. */
  serverFqdn: string;
  /**
   * Where the backup goes, from the box's verified authorization state (`diskBackupTarget`), never from a relay
   * answer. Throws while the box holds no verified state naming it; the deposit is then tried again.
   */
  backupTarget(): Promise<DiskBackupTarget>;
  /** keyd's manifest for the copy of `next` (`disk.backup.sign`), at the generation the change moves to. */
  signManifest(backup: DiskBackupWire, next: Uint8Array): Promise<DiskBackupManifestWire>;
  /**
   * Before the kill: keyd stages `next` (`disk.keyslot.stage`) and the unlock wraps under it are deposited at `.com`.
   * Throws while they are not stored, so the old keyslot stays (idempotent).
   */
  rewrap(current: Uint8Array, next: Uint8Array): Promise<void>;
  /** keyd's P becomes the staged `next` once the old keyslot is gone (`disk.keyslot.advance`; idempotent). */
  advance(current: Uint8Array, next: Uint8Array): Promise<void>;
  /** Posts `.com`'s copy and its manifest (`POST /api/server/:host/sealed-luks-key`, box-signed). */
  deposit(copy: DiskBackupDeposit): Promise<DepositVerdict>;
  randomKey?: () => Uint8Array;
  log?: (m: string) => void;
}

type State = "started" | "added" | "deposited" | "done";
interface Journal {
  v: 1;
  toEpoch: number;
  state: State;
  oldKeyHex?: string;
  newKeyHex?: string;
}

export function defaultDiskRekeyJournalPath(dataDir: string): string {
  return join(dataDir, "disk-rekey.key");
}

const HEX = /^(?:[0-9a-f]{2}){16,256}$/;

async function readJournal(path: string): Promise<Journal | null> {
  const r = await readStateFile(path);
  if (r.kind !== "ok") return null;
  try {
    const j = JSON.parse(r.text) as Journal;
    if (j.v !== 1 || !Number.isSafeInteger(j.toEpoch) || !["started", "added", "deposited", "done"].includes(j.state)) return null;
    if (j.state !== "done" && !(typeof j.oldKeyHex === "string" && HEX.test(j.oldKeyHex) && typeof j.newKeyHex === "string" && HEX.test(j.newKeyHex))) return null;
    return j;
  } catch {
    return null;
  }
}

/**
 * Moves the disk to a fresh passphrase for the change to `toEpoch`. `currentKey` is what the admin device
 * sent; a journal for the same change already holds its own and wins. "already" when this change is done.
 */
export async function changeDiskKeyslot(o: DiskRekeyOptions, req: { toEpoch: number; currentKey: Uint8Array }): Promise<"done" | "already"> {
  const log = o.log ?? (() => {});
  const keyDir = o.keyDir ?? DISK_REKEY_DIR;
  const write = (j: Journal) => writeFileDurable(o.journalPath, JSON.stringify(j));
  const putKeys = async (j: Journal) => {
    await mkdir(keyDir, { recursive: true, mode: 0o700 });
    await writeFileDurable(join(keyDir, "old.key"), Buffer.from(j.oldKeyHex!, "hex"));
    await writeFileDurable(join(keyDir, "new.key"), Buffer.from(j.newKeyHex!, "hex"));
  };
  const scrub = () => rm(keyDir, { recursive: true, force: true }).catch(() => {});
  const rollBack = async (j: Journal, why: string) => {
    log(`[disk-rekey] rolling the new keyslot back (${why})`);
    await o.runner.step("drop-new").catch((e: Error) => log(`[disk-rekey] rollback: ${e.message}`));
    // A keyslot the rollback could not drop goes with the next change's kill, which keeps only its own.
    await removeDurable(o.journalPath).catch(() => {});
  };

  let j = await readJournal(o.journalPath);
  if (j?.state === "done" && j.toEpoch >= req.toEpoch) return "already";
  try {
    if (j && j.state !== "done" && j.toEpoch !== req.toEpoch) {
      // A change left from an earlier epoch: finish it if `.com` may hold its key, else take it back.
      // The key the admin device found on `.com` says which of the two its copy holds.
      const sent = Buffer.from(req.currentKey).toString("hex");
      await putKeys(j);
      if (j.state === "deposited" || (j.state === "added" && sent === j.newKeyHex)) {
        await o.rewrap(Buffer.from(j.oldKeyHex!, "hex"), Buffer.from(j.newKeyHex!, "hex"));
        await o.runner.step("kill");
        await o.advance(Buffer.from(j.oldKeyHex!, "hex"), Buffer.from(j.newKeyHex!, "hex"));
      }
      else if (j.state === "started" || sent === j.oldKeyHex) await rollBack(j, "an earlier change is replaced");
      else throw new Error("an earlier disk key change is unfinished and the key sent is neither of its keys");
      j = null;
    }
    if (!j || j.state === "done") {
      const fresh = (o.randomKey ?? (() => randomBytes(64)))();
      j = { v: 1, toEpoch: req.toEpoch, state: "started", oldKeyHex: Buffer.from(req.currentKey).toString("hex"), newKeyHex: Buffer.from(fresh).toString("hex") };
      await write(j);
    }
    await putKeys(j);
    if (j.state === "started") {
      try {
        await o.runner.step("add");
      } catch (e) {
        await rollBack(j, (e as Error).message);
        throw e;
      }
      j = { ...j, state: "added" };
      await write(j);
    }
    if (j.state === "added") {
      const newKey = Buffer.from(j.newKeyHex!, "hex");
      const verdict = await o
        .backupTarget()
        .then(async (t) => {
          const backup = sealDiskBackup({ ...t, issuedAt: Date.now(), passphrase: newKey });
          return o.deposit({ backup, manifest: await o.signManifest(backup, newKey) });
        })
        .catch((): DepositVerdict => "unknown");
      if (verdict === "refused") {
        await rollBack(j, "the new copy was refused");
        throw new Error("the new disk key's copy was refused");
      }
      if (verdict === "unknown") throw new Error("the new disk key's copy is not stored yet; it is sent again");
      j = { ...j, state: "deposited" };
      await write(j);
    }
    await o.rewrap(Buffer.from(j.oldKeyHex!, "hex"), Buffer.from(j.newKeyHex!, "hex"));
    await o.runner.step("kill");
    await o.advance(Buffer.from(j.oldKeyHex!, "hex"), Buffer.from(j.newKeyHex!, "hex"));
    await write({ v: 1, toEpoch: j.toEpoch, state: "done" });
    log(`[disk-rekey] the disk opens with its new key only (one keyslot)`);
    return "done";
  } finally {
    await scrub();
  }
}

/**
 * `.com`'s copy of the disk key, replaced by the box (`flagship/put-sealed-luks-key/v1` over the envelope, as at
 * install). A 4xx is a refusal (nothing stored); no answer, a 5xx, 408 or 429 may have been stored.
 */
export interface DiskBackupDeposit {
  backup: DiskBackupWire;
  manifest: DiskBackupManifestWire;
}

export async function depositSealedDiskKey(o: { controlPlaneBaseUrl: string; serverFqdn: string; copy: DiskBackupDeposit; signAsBox(m: Uint8Array): Uint8Array; fetchImpl?: typeof fetch; now?: () => number }): Promise<DepositVerdict> {
  const issuedAt = (o.now ?? Date.now)();
  const serverId = o.serverFqdn.toLowerCase();
  const signature = o.signAsBox(canonicalPutSealedLuksKey({ serverId, sealedKey: Buffer.from(o.copy.backup.sealed, "hex"), issuedAt }));
  const url = `${o.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/${encodeURIComponent(serverId)}/sealed-luks-key`;
  try {
    const res = await (o.fetchImpl ?? fetch)(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request: { serverId, backup: o.copy.backup, manifest: o.copy.manifest, issuedAt }, signature: Buffer.from(signature).toString("hex") }),
    });
    if (res.ok) return "stored";
    if (res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429) return "refused";
    return "unknown";
  } catch {
    return "unknown";
  }
}

export interface DiskBackupTarget {
  recipient: AccountBackupRecipient;
  accountId: string;
  serverId: string;
  umkEpoch: number;
}

/**
 * The backup's recipient, account, server id and UMK epoch from the box's verified head (pq-suites.md §31.1: a
 * sealer takes the recipient from a verified state). Throws without a head, or when the head does not list this box.
 */
export function diskBackupTarget(head: AuthState | null, serverFqdn: string): DiskBackupTarget {
  if (!head) throw new Error("no verified authorization state yet");
  const me = head.body.servers.find((s) => s.domain === serverFqdn.toLowerCase());
  if (!me) throw new Error("the authorization state does not list this server");
  const recipient = { keyId: head.body.accountBackupRecipient.keyId, xwingPub: head.body.accountBackupRecipient.xwingPub };
  checkAccountBackupRecipient(recipient);
  return { recipient, accountId: head.body.accountId, serverId: me.serverId, umkEpoch: head.body.umkEpoch };
}

/** The broker's step when the daemon runs unprivileged; as root the same script runs here. */
export const hostDiskKeyslotRunner: DiskKeyslotRunner = {
  async step(s) {
    if (runsUnprivileged()) return (await privd().host("diskkey", [s])).stdout ?? "";
    return await new Promise<string>((resolve, reject) => {
      execFile("/bin/sh", ["-c", DISK_REKEY_SCRIPT, "_", s], { timeout: 10 * 60_000 }, (err, stdout, stderr) => {
        if (err) reject(new Error(`diskkey ${s}: ${String(stderr).trim() || err.message}`));
        else resolve(String(stdout));
      });
    });
  },
};

/** Whether `/` sits on a LUKS mapping (the boxes whose disk key has a copy on `.com`). */
export async function rootIsEncrypted(): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    execFile("findmnt", ["-n", "-o", "SOURCE", "/"], { timeout: 10_000 }, (err, stdout) => resolve(!err && String(stdout).trim().startsWith("/dev/mapper/")));
  });
}
