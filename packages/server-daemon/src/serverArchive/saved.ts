import { withFileLock, writeFileDurable } from "../durableFile.js";
/**
 * The server's saved backups on its own disk (docs/server-backup-and-clone.md,
 * "Scheduled backups"): `<dir>/<archiveId>/` holds the two files and a
 * `meta.json`, and `<dir>/state.json` the schedule, the last runs and when the
 * account's key was last compromised. A backup needs no deposited key: the box
 * wraps each content key for the account recipient and the granted devices
 * itself (pq-suites.md §31.3).
 */
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DEFAULT_SCHEDULE, parseSchedule, type BackupSchedule, type RunHistory } from "./schedule.js";

export const SAVED_BACKUP_FILE = "backup.flagship-backup";
export const SAVED_DATA_FILE = "data.flagship-data";
/** Ids already used, remembered so a backup id is never made twice. */
const USED_IDS_MAX = 4000;

export interface SavedBackupMeta {
  archiveId: string;
  createdAt: number;
  /** "schedule" for a scheduled run, "now" for Back up now. */
  trigger: "schedule" | "now";
  /** When the finished file was read back and opened (every frame, the hash). Absent on older backups. */
  checkedAt?: number;
  bytes: number;
  sha256: string;
  backupBytes: number;
  /** The one `.flagship` file the owner downloads: header + backup file + data file. */
  bundleFileName: string;
  bundleBytes: number;
  bundleSha256: string;
  backupFileName: string;
  dataFileName: string;
  apps: Array<{ serviceId: string; name: string }>;
  left: Array<{ serviceId: string; name: string; reason: string }>;
  /** When an admin device last made the account wrap again for a new recipient (P27); `CK` is unchanged. */
  rewrappedAt?: number;
}

export interface LastRun {
  at: number;
  ok: boolean;
  trigger: "schedule" | "now";
  archiveId?: string;
  /** The box's sentence when it failed. */
  reason?: string;
}

export interface SavedState {
  schedule: BackupSchedule;
  history: RunHistory;
  lastRun: LastRun | null;
  usedIds: string[];
  /** When a UMK compromise rotation committed (§33.4): a backup made before one has a content key the old UMK could open. */
  compromiseAt: number[];
}

const EMPTY_HISTORY: RunHistory = { lastAttemptAt: null, lastOk: null, triesThisSlot: 0, triesSlot: null };

export function freshState(): SavedState {
  return { schedule: { ...DEFAULT_SCHEDULE }, history: { ...EMPTY_HISTORY }, lastRun: null, usedIds: [], compromiseAt: [] };
}

export class SavedBackups {
  constructor(readonly dir: string) {}

  private statePath() {
    return join(this.dir, "state.json");
  }
  entryDir(archiveId: string) {
    return join(this.dir, archiveId);
  }
  buildingDir(archiveId: string) {
    return join(this.dir, `.building-${archiveId}`);
  }

  /** Make the folder and drop what an interrupted run left behind. */
  async init(): Promise<void> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    for (const name of await readdir(this.dir)) {
      if (name.startsWith(".building-") || name.endsWith(".tmp")) await rm(join(this.dir, name), { recursive: true, force: true });
    }
  }

  async loadState(): Promise<SavedState> {
    try {
      const raw = JSON.parse(await readFile(this.statePath(), "utf8")) as Partial<SavedState>;
      const schedule = parseSchedule(raw.schedule);
      const base = freshState();
      return {
        schedule: typeof schedule === "string" ? base.schedule : schedule,
        history: { ...base.history, ...(raw.history ?? {}) },
        lastRun: raw.lastRun ?? null,
        usedIds: Array.isArray(raw.usedIds) ? raw.usedIds.filter((x) => typeof x === "string") : [],
        compromiseAt: Array.isArray(raw.compromiseAt) ? raw.compromiseAt.filter((x) => Number.isSafeInteger(x) && x >= 0).slice(-64) : [],
      };
    } catch {
      return freshState();
    }
  }

  async saveState(s: SavedState): Promise<void> {
    if (s.usedIds.length > USED_IDS_MAX) s.usedIds = s.usedIds.slice(-USED_IDS_MAX);
    await writeFileDurable(this.statePath(), JSON.stringify(s));
  }

  /** Every complete saved backup, newest first. */
  async list(strict = false): Promise<SavedBackupMeta[]> {
    const out: SavedBackupMeta[] = [];
    let names: string[] = [];
    try {
      names = await readdir(this.dir);
    } catch (error) {
      if (strict) throw error;
      return [];
    }
    for (const name of names) {
      if (!/^[0-9a-f]{32}$/.test(name)) continue;
      try {
        const meta = JSON.parse(await readFile(join(this.dir, name, "meta.json"), "utf8")) as SavedBackupMeta;
        const data = await stat(join(this.dir, name, SAVED_DATA_FILE));
        if (strict && (meta?.archiveId !== name || !data.isFile() || !(await stat(join(this.dir, name, SAVED_BACKUP_FILE))).isFile())) {
          throw new Error("saved backup inventory is invalid");
        }
        out.push(meta);
      } catch (error) {
        if (strict) throw error;
        /* a half-written entry is not a backup */
      }
    }
    return out.sort((a, b) => b.createdAt - a.createdAt);
  }

  /** Move a finished build into place under its id. */
  async commit(meta: SavedBackupMeta): Promise<void> {
    const from = this.buildingDir(meta.archiveId);
    await writeFile(join(from, "meta.json"), JSON.stringify(meta), { mode: 0o600 });
    await rename(from, this.entryDir(meta.archiveId));
  }

  /** Rewrite one backup's `meta.json` (its backup file changed). */
  async writeMeta(meta: SavedBackupMeta): Promise<void> {
    const to = join(this.entryDir(meta.archiveId), "meta.json");
    await writeFileDurable(to, JSON.stringify(meta));
  }

  async remove(archiveId: string): Promise<void> {
    // Retention and owner deletion must wait for in-flight rewrap and journal acknowledgement.
    await withFileLock(join(this.entryDir(archiveId), SAVED_BACKUP_FILE), () =>
      rm(this.entryDir(archiveId), { recursive: true, force: true }),
    );
  }
}
