/**
 * A server created to restore a backup waits for it (docs/server-backup-and-
 * clone.md, "Restore a backup"; pq-suites.md §31.8). Once the new box has joined
 * the account, the owner's phone sends it a `server.restore` command (§29.5) naming
 * one data file (id, size, SHA-256) and the key envelope that opens it; the
 * command's executor puts the box in the waiting state here. Nothing rides in the
 * recipe or the pairing order any more: a command lives ten minutes and a box
 * that has not joined is not in the account's history to verify it.
 *
 * The box then accepts that data file and no other. The state is kept on disk until the backup is in: a failed or
 * abandoned upload leaves the box waiting (Home says so; the owner can send
 * the backup again or delete the server). Once the apps are restored it is
 * cleared for good (a done marker keeps a replayed command from re-arming it).
 */
import { readFile } from "node:fs/promises";
import type { Command } from "@flagship/protocol";
import { removeDurable, writeFileDurable } from "../durableFile.js";
import type { AwaitingBackup } from "../daemonStatusHeartbeat.js";

export interface RestoreWaitState {
  archiveId: string;
  /** The data file's exact size and SHA-256 (the command's `bytes` and `archiveDigest`). */
  bytes: number;
  sha256: string;
  /** The credential whose `server.restore` command opened the wait. */
  signer: string;
  adoptedAt: number;
}

export interface RestoreWait {
  load(): Promise<void>;
  /** The order this box waits for, or null. */
  current(): RestoreWaitState | null;
  /**
   * The effect of a verified `server.restore` command: wait for exactly this archive. Null when it took (or the same
   * archive was already awaited), else the sentence why not.
   */
  adoptCommand(cmd: Command): Promise<string | null>;
  /** The import is running (Home says "Restoring its backup"). */
  setRestoring(on: boolean): void;
  /** The backup is in: stop waiting, for good. */
  finish(archiveId: string): Promise<void>;
  /** Whether this server has restored a backup (Migrate's pre-seed is done). */
  restoredAny(): boolean;
  /** For the heartbeat. */
  heartbeatView(): AwaitingBackup | null;
}

export function buildRestoreWait(opts: {
  /** `<dataDir>/restore-wait.json` */
  path: string;
  /** `<dataDir>/restore-done.json` */
  donePath: string;
  /** Whether this server already runs apps: a whole server's backup goes only to a server with none. */
  hasApps?: () => boolean;
  onChange?: () => void;
  note?: (kind: string, detail: string) => void;
  now?: () => number;
  log?: (m: string) => void;
}): RestoreWait {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? (() => {});
  let state: RestoreWaitState | null = null;
  let restoring = false;
  const done = new Set<string>();
  const changed = () => {
    try {
      opts.onChange?.();
    } catch {
      /* a heartbeat nudge never fails the caller */
    }
  };

  async function readJson(path: string): Promise<unknown> {
    try {
      return JSON.parse(await readFile(path, "utf8")) as unknown;
    } catch {
      return null;
    }
  }

  return {
    async load() {
      const d = (await readJson(opts.donePath)) as { archiveIds?: unknown } | null;
      if (Array.isArray(d?.archiveIds)) for (const id of d.archiveIds) if (typeof id === "string") done.add(id);
      const raw = (await readJson(opts.path)) as Partial<RestoreWaitState> | null;
      if (!raw) return;
      if (
        typeof raw.archiveId === "string" && /^[0-9a-f]{32}$/.test(raw.archiveId) &&
        typeof raw.sha256 === "string" && /^[0-9a-f]{64}$/.test(raw.sha256) &&
        typeof raw.bytes === "number" && Number.isSafeInteger(raw.bytes) && raw.bytes >= 1 &&
        typeof raw.signer === "string" && !done.has(raw.archiveId)
      ) {
        state = { archiveId: raw.archiveId, bytes: raw.bytes, sha256: raw.sha256, signer: raw.signer, adoptedAt: typeof raw.adoptedAt === "number" ? raw.adoptedAt : now() };
      } else {
        log("[restore-wait] dropped a waiting state that no longer reads");
        await removeDurable(opts.path).catch(() => {});
      }
    },
    current: () => state,
    async adoptCommand(cmd) {
      const p = cmd.payload as { archiveId: string; archiveDigest: string; bytes: number };
      if (done.has(p.archiveId)) return "this server has already restored that backup";
      if (state && state.archiveId === p.archiveId) return null;
      if (state) return "this server is already waiting for another backup";
      if (opts.hasApps?.()) return "this server already has apps, so it can't take a whole server's backup: use a new server";
      const next: RestoreWaitState = { archiveId: p.archiveId, bytes: p.bytes, sha256: p.archiveDigest, signer: cmd.signer, adoptedAt: now() };
      await writeFileDurable(opts.path, JSON.stringify(next));
      state = next;
      log(`[restore-wait] waiting for backup ${p.archiveId} (${p.bytes} bytes)`);
      opts.note?.("server.restore.waiting", "This server is waiting for a backup to restore.");
      changed();
      return null;
    },
    setRestoring(on) {
      if (restoring === on) return;
      restoring = on;
      changed();
    },
    async finish(archiveId) {
      done.add(archiveId);
      await writeFileDurable(opts.donePath, JSON.stringify({ archiveIds: [...done] }));
      if (state?.archiveId === archiveId) {
        await removeDurable(opts.path);
        state = null;
      }
      restoring = false;
      changed();
    },
    restoredAny: () => done.size > 0,
    heartbeatView() {
      return state ? { archiveId: state.archiveId, state: restoring ? "restoring" : "waiting" } : null;
    },
  };
}
