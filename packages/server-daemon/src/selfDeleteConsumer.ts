import { engineArgv } from "./engine/engine.js";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { writeFileDurable } from "./durableFile.js";
import { promisify } from "node:util";
import type { Command } from "@flagship/protocol";
import { isFilesVolume } from "./dataLayer/naming.js";
import { LoopVolumes } from "./appQuota/loopVolumes.js";
import { routePrivileged } from "./privileged.js";
import { CommandEffectError, type CommandExecution } from "./commandRoute.js";

const execFileLocal = promisify(execFile);
const execFileP = async (cmd: string, args: string[], o: { timeout: number }): Promise<{ stdout: string; stderr: string }> =>
  (await routePrivileged(cmd, args)) ?? (await execFileLocal(cmd, args, o));

/**
 * Box-side execution of the account-death content wipe (docs/account-deletion-and-name-reclaim.md §5) as the effect
 * of a `server.self-delete` command v1 (pq-suites.md §29.5: account target, `order:lifecycle`, F, window D; q01-plan-v2
 * P29). The owner's last device signs it while deleting the account and deposits it in `.com`'s box command lane,
 * which every server of the account reads (also after the account and the server are gone from `.com`). The box
 * command gate verifies it on the box's own head and reserves the operation; this executor refuses an order signed
 * before this server was created (it names the account, not the server), wipes, records the marker, and powers off
 * once the outcome is on disk. Idempotent: the marker stops a second wipe.
 */

/** Records that a wipe already ran, so the consumer never re-wipes. */
export interface SelfDeleteMarkerStore {
  has(): Promise<boolean>;
  mark(order: { issuedAt: number }): Promise<void>;
}

/** Default file-backed marker (a small JSON sentinel under the data dir). */
export function fileMarkerStore(markerPath: string): SelfDeleteMarkerStore {
  return {
    async has() {
      try {
        await readFile(markerPath, "utf-8");
        return true;
      } catch {
        return false;
      }
    },
    async mark(order) {
      await writeFileDurable(
        markerPath,
        JSON.stringify({ wipedAt: order.issuedAt }),
      );
    },
  };
}

export interface SelfDeleteCommandOptions {
  /** When this server was created (its AuthCode's `issuedAt`): an older order was never meant for it. */
  notBefore?: number;
  /** The destructive content wipe (best effort, idempotent); production `realWipeContent`. */
  wipeContent: () => Promise<void>;
  /** Power off after the outcome is recorded. */
  powerOff?: () => Promise<void>;
  markerStore: SelfDeleteMarkerStore;
  onLog?: (m: string) => void;
}

/** The executor of `server.self-delete` (registered with the box command route). */
export async function executeSelfDeleteCommand(opts: SelfDeleteCommandOptions, cmd: Command): Promise<CommandExecution> {
  const log = opts.onLog ?? (() => {});
  try {
    if (await opts.markerStore.has()) return { outcome: { wiped: false, already: true } };
  } catch {
    /* a missing/unreadable marker is treated as "not yet wiped" */
  }
  if (opts.notBefore !== undefined && cmd.issuedAt < opts.notBefore) {
    throw new CommandEffectError("before-this-server", "the order was signed before this server was created");
  }
  log("[self-delete] the account's content-wipe order verified; wiping content");
  try {
    await opts.wipeContent();
  } catch (e) {
    // Best effort: the account is gone and the box will be reburned; the marker stops a loop.
    log(`[self-delete] wipeContent failed (continuing): ${(e as Error).message}`);
  }
  try {
    await opts.markerStore.mark({ issuedAt: cmd.issuedAt });
  } catch (e) {
    log(`[self-delete] failed to write wipe marker: ${(e as Error).message}`);
  }
  const off = opts.powerOff;
  return {
    outcome: { wiped: true },
    ...(off ? { afterRecorded: () => void off().catch((e: Error) => log(`[self-delete] powerOff failed: ${e.message}`)) } : {}),
  };
}

/** The two docker calls `removeFilesVolumes` needs (argv only, no shell). */
export interface WipeDockerRunner {
  run(cmd: string, args: string[]): Promise<void>;
  capture(cmd: string, args: string[]): Promise<string>;
}

/**
 * Remove every app's files volume (`flagship-files-*` and the dev `flagship-devfiles-*`), and
 * first every container still using one, since a volume in use can't be
 * removed. `docker volume prune` would miss them: on Docker 23+ it removes
 * only anonymous volumes. Best-effort per volume; returns the ones left.
 */
export async function removeFilesVolumes(
  docker: WipeDockerRunner,
  log: (m: string) => void = (m) => console.log(m),
): Promise<string[]> {
  const left: string[] = [];
  let names: string[];
  try {
    names = (await docker.capture("docker", ["volume", "ls", "-q"]))
      .split("\n")
      .map((l) => l.trim())
      .filter((n) => isFilesVolume(n));
  } catch (e) {
    log(`[self-delete] couldn't list the files volumes: ${(e as Error).message}`);
    return left;
  }
  for (const volume of names) {
    try {
      const users = (await docker.capture("docker", ["ps", "-aq", "--filter", `volume=${volume}`]))
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      if (users.length > 0) await docker.run("docker", ["rm", "-f", ...users]);
      await docker.run("docker", ["volume", "rm", "-f", volume]);
    } catch (e) {
      left.push(volume);
      log(`[self-delete] files volume ${volume} not removed (continuing): ${(e as Error).message}`);
    }
  }
  return left;
}

/**
 * The production content wipe: stop the data-services stack and tear it down
 * (`docker compose down -v`), remove every app's files volume, then drop the
 * data dir, which holds the Postgres and Forgejo bind mounts that ARE the
 * box's content plus the per-app state. Each step is independent +
 * best-effort via execFile (argv, no shell) — a missing docker /
 * already-stopped unit is not an error. The encrypted root volume + the LUKS
 * re-seal/reburn are out of scope here (deferred to transfer-a-box); this
 * wipes the live content, which is what the §5 order asks for.
 */
export async function realWipeContent(
  composePath = "/opt/flagship/installer/data-services/docker-compose.yml",
  dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship",
): Promise<void> {
  const run = async (cmd: string, args: string[]): Promise<void> => {
    try {
      await execFileP(...engineArgv(cmd, args), { timeout: 120_000 });
    } catch (e) {
      console.log(`[self-delete] ${cmd} ${args.join(" ")} failed (continuing): ${(e as Error).message}`);
    }
  };
  await run("systemctl", ["stop", "flagship-data-services"]);
  await run("docker", ["compose", "-f", composePath, "down", "-v", "--remove-orphans"]);
  await removeFilesVolumes({
    run: async (cmd, args) => {
      await execFileP(...engineArgv(cmd, args), { timeout: 120_000 });
    },
    capture: async (cmd, args) => (await execFileP(...engineArgv(cmd, args), { timeout: 120_000 })).stdout,
  });
  // The files folders' disk images (appQuota/loopVolumes.ts) hold the
  // apps' files: removing the volumes leaves them, so unmount and delete.
  await new LoopVolumes(
    {
      run: async (cmd, args) => {
        await execFileP(...engineArgv(cmd, args), { timeout: 120_000 });
      },
      capture: async (cmd, args) => {
        const r = await execFileP(...engineArgv(cmd, args), { timeout: 120_000 });
        return { stdout: r.stdout, stderr: r.stderr };
      },
    },
    { log: (m) => console.log(`[self-delete] ${m}`) },
  )
    .dropAll()
    .catch((e: Error) => console.log(`[self-delete] files images not removed (continuing): ${e.message}`));
  // Best-effort prune of any dangling anonymous volumes the teardown left.
  await run("docker", ["volume", "prune", "-f"]);
  // Remove the daemon's per-app data tree (sealed creds, build workspaces, …).
  await run("rm", ["-rf", `${dataDir}/data`]);
}
