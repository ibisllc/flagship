/**
 * This server's part of a UMK rotation (pq-suites.md §33.2 step 4, §33.3-§33.4 R2, re-review finding 7; Q01 P27).
 *
 * The journal (`<dataDir>/umk-migration.key`, 0600, written through `durableFile` before and after every step) is the
 * truth; `.com`'s copy of the step (the heartbeat's `umkMigration`) is a hint for the apps. Each step checks its own
 * postcondition against the real system and is safe to run again after a crash:
 *
 *   state-advanced    the box's verified effective head names the new epoch (the rotation is committed)
 *   slot-staged       compromise only: a new random passphrase P' in a new LUKS keyslot beside the old (`diskkey add`)
 *   slot-verified     compromise only: P' opens its own keyslot, not the old one (`diskkey test`)
 *   backup-sealed     a disk backup of the passphrase the disk will open with (P', or the unchanged P) sealed to the new
 *                     account backup recipient with keyd's manifest, deposited and stored by `.com`
 *   backup-verified   a UMK holder opened that backup and sent `server.disk-backup-verified` for exactly this
 *                     manifest and generation (finding 7: recovery is proved against the real copy, not cloud metadata)
 *   wraps-committed   compromise only: keyd's P becomes P' (a new generation and `K_boot`) and the holders' wraps for it
 *                     are deposited and acknowledged; without a compromise the wraps do not change
 *   old-slot-retired  compromise only: every other keyslot is killed (`diskkey kill`: exactly one is left)
 *   reencrypt-running compromise and the owner asked: a full online `cryptsetup reencrypt` (a transient unit), polled
 *   done              the passphrases are dropped from the journal; the record stays for the exposure label
 *
 * At every step at least one recovery path works: until `old-slot-retired` the old passphrase still opens the disk
 * and its backup (sealed to the old recipient) is kept by `.com` beside the new one; after it, the verified new backup
 * opens the disk. The old passphrase reaches this box only from a UMK holder (opened from `.com`'s copy with the old
 * UMK and sealed to the box's receive key), so the driver resumes from any holder after the initiator is lost.
 */
import { randomBytes } from "node:crypto";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { DISK_REKEY_DIR } from "@flagship/privd";
import {
  advanceMigration,
  canonicalJson,
  diskExposure,
  nextMigrationStep,
  parseMigrationRecord,
  sealDiskBackup,
  setReencrypt,
  type AuthState,
  type DiskBackupManifestWire,
  type DiskBackupWire,
  type MigrationStep,
  type UmkMigrationRecord,
} from "@flagship/protocol";
import { readStateFile, writeFileDurable } from "./durableFile.js";
import { diskBackupTarget, type DepositVerdict, type DiskBackupDeposit } from "./diskRekey.js";

export type DiskMigrationStep = "add" | "test" | "kill" | "drop-new" | "reencrypt-start" | "reencrypt-status";

export interface DiskMigrationRunner {
  step(s: DiskMigrationStep): Promise<string>;
}

export interface UmkMigrationOptions {
  journalPath: string;
  keyDir?: string;
  runner: DiskMigrationRunner;
  serverFqdn: string;
  /** The box's verified effective head (the holder's). */
  head(): AuthState | null;
  /** keyd's manifest for a backup of `passphrase` (`disk.backup.sign`; `next` = the passphrase the disk moves to). */
  signManifest(backup: DiskBackupWire, passphrase: Uint8Array): Promise<DiskBackupManifestWire>;
  /** `.com` stores the copy and its manifest. */
  deposit(copy: DiskBackupDeposit): Promise<DepositVerdict>;
  /** keyd's P becomes `next` (a new generation); idempotent. Returns keyd's generation after the call. */
  advance(current: Uint8Array, next: Uint8Array): Promise<number>;
  /** The holders' unlock wraps for the current P are deposited at `.com` and acknowledged (P17's `unlock.wraps`). */
  wrapsCommitted(): Promise<boolean>;
  /** keyd's current keyslot generation. */
  keyslotGen(): Promise<number>;
  /** The saved backups whose account wrap an admin device makes again (P27's per-archive step); default none. */
  archiveIds?: () => Promise<string[]>;
  /** A compromise rotation began: backups made before `at` have a content key the old UMK could open (§33.4). */
  onCompromise?: (at: number) => Promise<void>;
  randomKey?: () => Uint8Array;
  now?: () => number;
  log?: (m: string) => void;
}

interface Journal {
  record: UmkMigrationRecord;
  /** The passphrase the disk opens with at the start (from a UMK holder); dropped at `done`. */
  oldKeyHex?: string;
  /** Compromise: the new passphrase P'. */
  newKeyHex?: string;
  /** The manifest of the deposited backup `backup-verified` waits for. */
  manifestDigest?: string;
  /** Set by `server.disk-backup-verified` for exactly that manifest. */
  verified?: boolean;
  /** Keep the exact exposure cutoff until the archive store has committed it. */
  pendingCompromiseAt?: number;
}

export class UmkMigrationError extends Error {
  constructor(readonly code: "migration-mismatch" | "migration-waiting" | "migration-step" | "migration-failed", message: string) {
    super(message);
    this.name = "UmkMigrationError";
  }
}

const HEX64 = /^[0-9a-f]{128}$/;
const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex");

export function defaultUmkMigrationJournalPath(dataDir: string): string {
  return join(dataDir, "umk-migration.key");
}

export class UmkMigrationDriver {
  #mutationTail: Promise<void> = Promise.resolve();

  private mutate<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.#mutationTail.then(operation);
    this.#mutationTail = result.then(() => {}, () => {});
    return result;
  }

  #running: Promise<UmkMigrationRecord | null> | null = null;
  #view: Record<string, unknown> | null = null;
  constructor(private readonly o: UmkMigrationOptions) {}

  /** The last view read (the heartbeat is synchronous); refreshed by every start, step and choice. */
  cachedView(): Record<string, unknown> | null {
    return this.#view;
  }

  private now(): number {
    return (this.o.now ?? Date.now)();
  }

  async read(): Promise<Journal | null> {
    const r = await readStateFile(this.o.journalPath);
    if (r.kind !== "ok") return null;
    try {
      const j = JSON.parse(r.text) as Journal;
      j.record = parseMigrationRecord(j.record);
      if (j.oldKeyHex !== undefined && !HEX64.test(j.oldKeyHex)) return null;
      if (j.newKeyHex !== undefined && !HEX64.test(j.newKeyHex)) return null;
      if (j.pendingCompromiseAt !== undefined && (!j.record.compromise || !Number.isSafeInteger(j.pendingCompromiseAt) || j.pendingCompromiseAt < 0)) return null;
      return j;
    } catch {
      return null;
    }
  }

  private async write(j: Journal): Promise<void> {
    await writeFileDurable(this.o.journalPath, JSON.stringify(j));
    this.#view = viewOf(j.record);
  }

  /** The heartbeat's hint (`.com` relays it on `/pods`), or null with no migration. */
  async view(): Promise<Record<string, unknown> | null> {
    const j = await this.read();
    this.#view = j ? viewOf(j.record) : null;
    return this.#view;
  }

  /**
   * `server.umk-migrate` (verified by the command gate): starts this server's part, or resumes it (the same migration
   * again, from any UMK holder, is a no-op beyond waking the driver). `currentKey` is the passphrase the disk opens with
   * now, opened by keyd from the sealed attachment the command's `keyDigest` names.
   */
  async start(req: { accountId: string; serverId: string; migrationId: string; toEpoch: number; compromise: boolean; currentKey: Uint8Array }): Promise<UmkMigrationRecord> {
    return this.mutate(() => this.startLocked(req));
  }

  private async startLocked(req: { accountId: string; serverId: string; migrationId: string; toEpoch: number; compromise: boolean; currentKey: Uint8Array }): Promise<UmkMigrationRecord> {
    if (req.currentKey.length !== 64) throw new UmkMigrationError("migration-mismatch", "the disk passphrase must be 64 bytes");
    const previous = await this.read();
    const j = previous && await this.commitCompromiseExposure(previous);
    if (j && j.record.migrationId === req.migrationId) {
      if (j.record.step !== "done" && j.oldKeyHex && j.oldKeyHex !== Buffer.from(req.currentKey).toString("hex") && j.newKeyHex !== Buffer.from(req.currentKey).toString("hex")) {
        throw new UmkMigrationError("migration-mismatch", "the passphrase sent is neither of this migration's");
      }
      return j.record;
    }
    if (j && j.record.step !== "done") {
      if (req.toEpoch <= j.record.toEpoch) throw new UmkMigrationError("migration-mismatch", "a migration to this epoch or a later one is already running");
      // A newer rotation supersedes an unfinished one only before its keyslot changed; after that the old one must finish.
      if (j.record.compromise && ["slot-staged", "slot-verified", "backup-sealed", "backup-verified", "wraps-committed"].includes(j.record.step)) {
        throw new UmkMigrationError("migration-step", "the previous migration is changing the disk's keyslot; it finishes first");
      }
    }
    const head = this.o.head();
    const gen = await this.o.keyslotGen();
    if (!this.o.archiveIds) throw new UmkMigrationError("migration-failed", "saved backup inventory is unavailable");
    const ids = await this.o.archiveIds();
    if (!Array.isArray(ids) || ids.some(id => typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id))) throw new UmkMigrationError("migration-failed", "saved backup inventory is invalid");
    const archives: Record<string, "pending" | "rewrapped"> = {};
    for (const id of ids) archives[id] = "pending";
    const record: UmkMigrationRecord = {
      v: 1,
      accountId: req.accountId,
      migrationId: req.migrationId,
      serverId: req.serverId,
      fromEpoch: req.toEpoch - 1,
      toEpoch: req.toEpoch,
      compromise: req.compromise,
      step: "staged",
      keyslotGen: gen,
      archives,
      reencrypt: req.compromise ? "requested" : "not-needed",
      updatedAt: this.now(),
    };
    if (head && head.body.accountId !== req.accountId) throw new UmkMigrationError("migration-mismatch", "another account");
    const fresh: Journal = {
      record,
      oldKeyHex: Buffer.from(req.currentKey).toString("hex"),
      ...(req.compromise ? { newKeyHex: Buffer.from((this.o.randomKey ?? (() => randomBytes(64)))()).toString("hex") } : {}),
      ...(req.compromise && this.o.onCompromise ? { pendingCompromiseAt: record.updatedAt } : {}),
    };
    await this.write(fresh);
    await this.commitCompromiseExposure(fresh);
    this.o.log?.(`[umk-migration] ${req.migrationId} to epoch ${req.toEpoch}${req.compromise ? " (compromise)" : ""} started`);
    return record;
  }

  private async commitCompromiseExposure(journal: Journal): Promise<Journal> {
    const { pendingCompromiseAt, ...committed } = journal;
    if (pendingCompromiseAt === undefined) return journal;
    if (!this.o.onCompromise) throw new UmkMigrationError("migration-failed", "saved backup exposure tracking is unavailable");
    await this.o.onCompromise(pendingCompromiseAt);
    await this.write(committed);
    return committed;
  }

  async authorizesArchiveRecipient(migrationId: string, archiveId: string, recipientKeyId: string): Promise<boolean> {
    const journal = await this.read();
    return !!journal && this.matchesArchiveRecipient(journal, migrationId, archiveId, recipientKeyId);
  }

  private matchesArchiveRecipient(journal: Journal, migrationId: string, archiveId: string, recipientKeyId: string): boolean {
    const head = this.o.head();
    if (!head) return false;
    const record = journal.record;
    return journal.pendingCompromiseAt === undefined
      && record.migrationId === migrationId
      && Object.hasOwn(record.archives, archiveId)
      && head.body.accountId === record.accountId
      && head.body.umkEpoch === record.toEpoch
      && head.body.accountBackupRecipient.keyId === recipientKeyId
      && head.body.servers.some(server => server.serverId === record.serverId && server.domain === this.o.serverFqdn);
  }

  /** An admin device made saved backup `archiveId`'s account wrap again (the box signed its statement). */
  async archiveRewrapped(migrationId: string, archiveId: string, recipientKeyId: string): Promise<void> {
    return this.mutate(() => this.archiveRewrappedLocked(migrationId, archiveId, recipientKeyId));
  }

  private async archiveRewrappedLocked(migrationId: string, archiveId: string, recipientKeyId: string): Promise<void> {
    const j = await this.read();
    if (!j || !this.matchesArchiveRecipient(j, migrationId, archiveId, recipientKeyId)) throw new UmkMigrationError("migration-mismatch", "archive rewrap no longer matches the committed migration");
    await this.write({ ...j, record: { ...j.record, archives: { ...j.record.archives, [archiveId]: "rewrapped" }, updatedAt: this.now() } });
  }

  /** `server.disk-backup-verified`: true when it names the backup the journal waits for. */
  async backupVerified(keyslotGen: number, manifestDigest: string): Promise<boolean> {
    return this.mutate(() => this.backupVerifiedLocked(keyslotGen, manifestDigest));
  }

  private async backupVerifiedLocked(keyslotGen: number, manifestDigest: string): Promise<boolean> {
    const j = await this.read();
    if (!j || j.record.step !== "backup-sealed" || j.manifestDigest !== manifestDigest || j.record.keyslotGen !== keyslotGen) return false;
    await this.write({ ...j, verified: true });
    return true;
  }

  /** `server.reencrypt` (O-3). */
  async reencrypt(migrationId: string, action: "start" | "decline"): Promise<UmkMigrationRecord> {
    return this.mutate(() => this.reencryptLocked(migrationId, action));
  }

  private async reencryptLocked(migrationId: string, action: "start" | "decline"): Promise<UmkMigrationRecord> {
    const j = await this.read();
    if (!j || j.record.migrationId !== migrationId) throw new UmkMigrationError("migration-mismatch", "no such migration");
    let next: UmkMigrationRecord;
    try {
      next = setReencrypt(j.record, action === "start" ? "requested" : "declined", this.now());
    } catch {
      throw new UmkMigrationError("migration-step", "the re-encryption can't change now");
    }
    // A re-encryption asked after `done` needs the passphrase again: the key file it runs with is P' (keyd's P).
    await this.write({ ...j, record: next });
    return next;
  }

  /** Runs as many steps as their preconditions allow; one run at a time. Returns the record, or null with none. */
  async step(): Promise<UmkMigrationRecord | null> {
    if (this.#running) return this.#running;
    this.#running = this.mutate(() => this.run()).finally(() => {
      this.#running = null;
    });
    return this.#running;
  }

  private async run(): Promise<UmkMigrationRecord | null> {
    let j = await this.read();
    if (!j) return null;
    j = await this.commitCompromiseExposure(j);
    const keyDir = this.o.keyDir ?? DISK_REKEY_DIR;
    const scrub = () => rm(keyDir, { recursive: true, force: true }).catch(() => {});
    try {
      for (let guard = 0; guard < 16 && j.record.step !== "done"; guard++) {
        const to = j.record.step === "staged" || j.record.step === "delivered" ? "state-advanced" : nextMigrationStep(j.record);
        const done = await this.perform(j, to, keyDir);
        if (!done) break;
        j = done;
        await this.write(j);
        this.o.log?.(`[umk-migration] ${j.record.migrationId}: ${j.record.step}`);
      }
      // The passphrases go at `done`, except P' while a declined re-encryption may still be asked for (it runs with P';
      // the journal lives on the volume P' opens, so it reveals nothing a reader of the volume lacks).
      const keep = j.record.compromise && j.record.reencrypt === "declined";
      if (j.record.step === "done" && (j.oldKeyHex || (j.newKeyHex && !keep))) {
        j = keep ? { record: j.record, newKeyHex: j.newKeyHex! } : { record: j.record };
        await this.write(j);
      }
      return j.record;
    } finally {
      await scrub();
    }
  }

  /** One step: the next journal on success, null while its precondition does not hold yet. Throws on a failure. */
  private async perform(j: Journal, to: MigrationStep, keyDir: string): Promise<Journal | null> {
    const r = j.record;
    const at = this.now();
    const putKeys = async () => {
      await mkdir(keyDir, { recursive: true, mode: 0o700 });
      await writeFileDurable(join(keyDir, "old.key"), Buffer.from(j.oldKeyHex ?? j.newKeyHex!, "hex"));
      await writeFileDurable(join(keyDir, "new.key"), Buffer.from(j.newKeyHex ?? j.oldKeyHex!, "hex"));
    };
    const move = (extra: Partial<Journal> = {}, gen?: number): Journal => {
      const rec = r.step === "staged" || r.step === "delivered" ? { ...r, step: "state-advanced" as const, updatedAt: at } : advanceMigration(r, to, at, gen);
      return { ...j, ...extra, record: rec };
    };
    switch (to) {
      case "state-advanced": {
        const head = this.o.head();
        if (!head || head.body.umkEpoch < r.toEpoch) return null;
        return move();
      }
      case "slot-staged":
        await putKeys();
        await this.o.runner.step("add");
        return move();
      case "slot-verified":
        await putKeys();
        await this.o.runner.step("test");
        return move();
      case "backup-sealed": {
        if (!j.oldKeyHex) throw new UmkMigrationError("migration-failed", "the journal lost the passphrase before its backup");
        const passphrase = Buffer.from(j.newKeyHex ?? j.oldKeyHex, "hex");
        const target = diskBackupTarget(this.o.head(), this.o.serverFqdn);
        if (target.umkEpoch < r.toEpoch) return null;
        const backup = sealDiskBackup({ ...target, issuedAt: at, passphrase });
        const manifest = await this.o.signManifest(backup, passphrase);
        const verdict = await this.o.deposit({ backup, manifest });
        if (verdict === "refused") throw new UmkMigrationError("migration-failed", "the new disk-key copy was refused");
        if (verdict === "unknown") return null;
        const gen = (manifest as unknown as { keyslotGen: number }).keyslotGen;
        return move({ manifestDigest: sha256hex(canonicalJson(manifest)), verified: false }, gen);
      }
      case "backup-verified":
        return j.verified ? move() : null;
      case "wraps-committed": {
        if (r.compromise) {
          const gen = await this.o.advance(Buffer.from(j.oldKeyHex!, "hex"), Buffer.from(j.newKeyHex!, "hex"));
          if (gen !== r.keyslotGen) throw new UmkMigrationError("migration-failed", `keyd moved to generation ${gen}, the backup names ${r.keyslotGen}`);
          if (!(await this.o.wrapsCommitted())) return null;
        }
        return move();
      }
      case "old-slot-retired":
        await putKeys();
        await this.o.runner.step("kill");
        return move();
      case "reencrypt-running": {
        if (r.step !== "reencrypt-running") {
          if (!j.newKeyHex) throw new UmkMigrationError("migration-failed", "no passphrase to re-encrypt with");
          await putKeys();
          await this.o.runner.step("reencrypt-start");
          return move();
        }
        return null;
      }
      case "done": {
        if (r.step === "reencrypt-running") {
          const s = (await this.o.runner.step("reencrypt-status")).trim();
          if (s === "running") return null;
          if (s === "interrupted") {
            await putKeys();
            await this.o.runner.step("reencrypt-start");
            return null;
          }
          if (s !== "done") throw new UmkMigrationError("migration-failed", `the re-encryption ended: ${s}`);
        }
        return move();
      }
      default:
        throw new UmkMigrationError("migration-step", `unexpected step ${to}`);
    }
  }
}

function viewOf(r: UmkMigrationRecord): Record<string, unknown> {
  return {
    migrationId: r.migrationId,
    toEpoch: r.toEpoch,
    step: r.step,
    compromise: r.compromise,
    reencrypt: r.reencrypt,
    exposure: diskExposure(r),
    keyslotGen: r.keyslotGen,
    archivesPending: Object.values(r.archives).filter((a) => a === "pending").length,
  };
}

/**
 * The box's executor for the three ops of a server's part (registered with the command gate, `BoxCommandGate`, once
 * box orders run on command v1): `server.umk-migrate` (with the sealed passphrase attachment its `keyDigest` names),
 * `server.disk-backup-verified` and `server.reencrypt`. Returns the op's result; throws a refusal the gate records.
 */
export async function executeUmkMigrationOp(
  d: UmkMigrationDriver,
  cmd: { op: string; accountId: string; serverId: string; payload: Record<string, unknown> },
  ctx: { serverFqdn: string; attachment?: string; openSealedKey(blob: Uint8Array): Uint8Array; parseKey(plain: Uint8Array, serverFqdn: string, toEpoch: number): Uint8Array | null },
): Promise<Record<string, unknown>> {
  const p = cmd.payload;
  switch (cmd.op) {
    case "server.umk-migrate": {
      const blobHex = ctx.attachment ?? "";
      if (!/^(?:[0-9a-f]{2})+$/.test(blobHex) || createHash("sha256").update(Buffer.from(blobHex, "hex")).digest("hex") !== p.keyDigest) {
        throw new UmkMigrationError("migration-mismatch", "the sealed passphrase does not match the order");
      }
      const plain = ctx.openSealedKey(Buffer.from(blobHex, "hex"));
      const key = ctx.parseKey(plain, ctx.serverFqdn, p.toEpoch as number);
      plain.fill(0);
      if (!key || key.length !== 64) throw new UmkMigrationError("migration-mismatch", "the sealed passphrase is not for this server and epoch");
      try {
        const r = await d.start({ accountId: cmd.accountId, serverId: cmd.serverId, migrationId: p.migrationId as string, toEpoch: p.toEpoch as number, compromise: p.compromise === true, currentKey: key });
        void d.step().catch(() => {});
        return { step: r.step };
      } finally {
        key.fill(0);
      }
    }
    case "server.disk-backup-verified": {
      const ok = await d.backupVerified(p.keyslotGen as number, p.manifestDigest as string);
      if (ok) void d.step().catch(() => {});
      return { recorded: ok };
    }
    case "server.reencrypt": {
      const r = await d.reencrypt(p.migrationId as string, p.action === "start" ? "start" : "decline");
      void d.step().catch(() => {});
      return { step: r.step, reencrypt: r.reencrypt };
    }
    default:
      throw new UmkMigrationError("migration-step", `not a migration op: ${cmd.op}`);
  }
}
