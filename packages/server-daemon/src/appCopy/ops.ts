import { engineArgv } from "../engine/engine.js";
/**
 * The Docker and Postgres work a copy needs (docs/app-placement.md §5), behind
 * one interface so the copy logic is tested without a real box.
 *
 *   image  — `docker save` / `docker load`.
 *   db     — `pg_dump -Fc` of the app's own database as the app's own role
 *            (one serialized snapshot, consistent under concurrent writers),
 *            restored with `pg_restore` as the TARGET app's own role into its
 *            fresh database, so every object belongs to that role. Database
 *            and role names differ per box (HMAC under each box's
 *            DATA_NAME_KEY); the extensions each box creates for every app
 *            database are left out of the dump.
 *   files  — the backups' tar container (volumeDump.ts) with the app paused
 *            for the length of the archive; restore unpacks into the fresh,
 *            unused volume the install just made.
 *
 * The app's database password reaches `docker exec` through the environment
 * (`-e PGPASSWORD` takes the CLI's value), never through argv.
 */
import { spawn } from "node:child_process";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { APP_PG_EXTENSIONS, parseProdFilesVolume } from "../dataLayer/naming.js";
import type { PostgresStore } from "../dataLayer/provisioner.js";
import { filesArchiveDockerArgs, filesSizeDockerArgs } from "../volumeDump.js";
import { describe, dockerFailure, dockerRepaired, wakeDocker } from "../dockerHealth.js";
import { routePrivileged } from "../privileged.js";
import { realCommandRunner, type CommandRunner } from "../serviceRunner.js";
import { runsUnprivileged } from "../privileged.js";
import { brokerActive, brokerCall } from "../rustStack/brokerClient.js";
import { BROKER_V1_SOCKET } from "../rustStack/units.js";
import { archiveIsolationStats } from "../serverArchive/isolation.js";

/**
 * On an arch-v2 box (the Rust broker is on and this process is unprivileged) an app's files folder
 * is read, written and measured by the broker's `appdata.files` (plan G6): the request names the
 * app, the broker derives its volume and requires it mounted, runs the helper in its locked shape,
 * and checks a restore's tar while copying it. Elsewhere the helper runs through docker as before.
 */
export function brokerFilesActive(): boolean {
  return runsUnprivileged() && brokerActive();
}

export async function brokerFiles(action: "dump" | "restore" | "size", volume: string, path?: string, socketPath = BROKER_V1_SOCKET): Promise<string> {
  const parsed = parseProdFilesVolume(volume);
  if (!parsed) throw new Error(`not an app's files volume: ${volume}`);
  const { installation, generation } = parsed;
  archiveIsolationStats.brokerFiles++;
  try {
    const r = (await brokerCall("appdata.files", { action, installation, ...(generation > 0 ? { generation } : {}), ...(path ? { path } : {}) }, socketPath, TIMEOUT_MS)) as { stdout?: string };
    console.log(`[server-archive] the broker ${action === "dump" ? "read" : action === "restore" ? "wrote" : "measured"} the files folder of ${installation}`);
    return r?.stdout ?? "";
  } catch (e) {
    archiveIsolationStats.brokerRefusals++;
    throw e;
  }
}

export interface AppCopyOps {
  saveImage(image: string, outPath: string): Promise<void>;
  loadImage(inPath: string): Promise<void>;
  imageExists(image: string): Promise<boolean>;
  removeImage(image: string): Promise<void>;
  dumpDatabase(store: PostgresStore, outPath: string): Promise<void>;
  /** `replace` drops what the dump recreates first (all in one transaction), to put an app's own data back over itself. */
  restoreDatabase(store: PostgresStore, inPath: string, opts?: { replace?: boolean }): Promise<void>;
  /** The dump's table of contents (`pg_restore -l`): lists what it holds, restores nothing. */
  listDump?(store: PostgresStore, inPath: string): Promise<string>;
  /** The content digest (`sha256:…`) of a local image that was pulled from a registry, else null. */
  imageDigest?(image: string): Promise<string | null>;
  /**
   * Pause a running container so its database and files can be read as one moment (N09). Resolves to
   * the way back, or undefined when there was nothing to pause. Optional: an ops without it reads
   * each part separately, as before.
   */
  quiesce?(container: string): Promise<(() => Promise<void>) | undefined>;
  /** `container` is paused while the folder is read, when it runs. */
  archiveFiles(volume: string, container: string, outPath: string): Promise<void>;
  restoreFiles(volume: string, inPath: string): Promise<void>;
  /** Sizes, in bytes, for sizing a whole-server backup before it starts
   *  (serverArchive/build.ts). Each is an upper bound of what the matching
   *  save/dump/archive writes. Optional: without them the backup can't be sized. */
  databaseBytes?(store: PostgresStore): Promise<number>;
  filesBytes?(volume: string): Promise<number>;
}

function bytesFrom(out: string, what: string): number {
  const n = Number.parseInt(out.trim().split(/\s+/)[0] ?? "", 10);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`couldn't read the size of ${what}`);
  return n;
}

const TIMEOUT_MS = 60 * 60_000;

interface SpawnOpts {
  env?: Record<string, string>;
  stdoutTo?: string;
  stdinFrom?: string;
}

/** Run an engine command, routed through the privileged helper where this process is unprivileged. */
export async function exec(cmd: string, args: string[], o: SpawnOpts = {}): Promise<string> {
  const routed = await routePrivileged(cmd, args, {
    ...(o.stdinFrom ? { stdinPath: o.stdinFrom } : {}),
    ...(o.stdoutTo ? { stdoutPath: o.stdoutTo } : {}),
    ...(o.env ? { env: o.env } : {}),
  });
  if (routed) return o.stdoutTo ? "" : routed.stdout;
  return localExec(cmd, args, o);
}

function localExec(cmd: string, args: string[], o: SpawnOpts): Promise<string> {
  return new Promise((resolve, reject) => {
    const p = spawn(...engineArgv(cmd, args), {
      stdio: [o.stdinFrom ? "pipe" : "ignore", "pipe", "pipe"],
      env: o.env ? { ...process.env, ...o.env } : process.env,
    });
    let out = "";
    let err = "";
    const t = setTimeout(() => {
      p.kill("SIGKILL");
      reject(new Error(`${cmd} timed out`));
    }, TIMEOUT_MS);
    t.unref?.();
    let written: Promise<void> = Promise.resolve();
    if (o.stdoutTo) {
      const w = createWriteStream(o.stdoutTo, { mode: 0o600 });
      written = new Promise((res, rej) => {
        w.on("finish", () => res());
        w.on("error", rej);
      });
      p.stdout!.pipe(w);
    } else {
      p.stdout!.on("data", (d: Buffer) => {
        if (out.length < 64 * 1024) out += d.toString();
      });
    }
    p.stderr!.on("data", (d: Buffer) => {
      err = (err + d.toString()).slice(-800);
    });
    if (o.stdinFrom) {
      const r = createReadStream(o.stdinFrom);
      r.on("error", (e) => {
        p.kill("SIGKILL");
        reject(e);
      });
      p.stdin!.on("error", () => {
        // the command exited before reading everything; its exit code says why
      });
      r.pipe(p.stdin!);
    }
    p.on("error", (e) => {
      clearTimeout(t);
      reject(e);
    });
    p.on("close", (code) => {
      clearTimeout(t);
      if (code !== 0) return reject(new Error(`${cmd} ${args[0] ?? ""} exited with code ${code}: ${err.trim()}`));
      written.then(() => resolve(out), reject);
    });
  });
}

/** Run with stdout into `outPath` via a partial file, so a failure leaves nothing. */
export async function execToFile(cmd: string, args: string[], outPath: string, env?: Record<string, string>, stdinFrom?: string): Promise<void> {
  await mkdir(dirname(outPath), { recursive: true, mode: 0o700 });
  const tmp = `${outPath}.partial`;
  // The broker creates the file itself and refuses one that is already there.
  await rm(tmp, { force: true });
  try {
    await exec(cmd, args, { stdoutTo: tmp, ...(env ? { env } : {}), ...(stdinFrom ? { stdinFrom } : {}) });
    await rename(tmp, outPath);
  } catch (e) {
    await rm(tmp, { force: true });
    throw e;
  }
}

/**
 * A copy can arrive while dockerd is down or crash-looping; wake (or repair)
 * it, and say what dockerd itself reported when it won't start, so the owner
 * sees the box's problem, not ours.
 */
export async function ensureDocker(waitMs = 60_000): Promise<void> {
  const h = await wakeDocker({ cmd: realCommandRunner as Required<CommandRunner>, waitMs, log: (m) => console.warn(m) });
  if (!h.ok) throw new Error(h.reason);
  if (h.repaired) {
    dockerRepaired(h.repaired);
    throw new Error(`${h.repaired}. The server is restarting to finish; try again in a minute`);
  }
}

/** Run a docker command, saying what state dockerd is in when it couldn't be reached. */
async function docker(run: () => Promise<unknown>): Promise<void> {
  await ensureDocker();
  try {
    await run();
  } catch (e) {
    if (/Cannot connect to the Docker daemon|Is the docker daemon running/i.test((e as Error).message)) {
      throw new Error(`${(e as Error).message} (${describe(await dockerFailure(realCommandRunner as Required<CommandRunner>))})`);
    }
    throw e;
  }
}

function credsOf(store: PostgresStore): { role: string; password: string } {
  const u = new URL(store.url);
  return { role: decodeURIComponent(u.username) || store.role, password: decodeURIComponent(u.password) };
}

/**
 * How an app that isn't one container is held still (appRuntimes.ts quiesce):
 * every member of an app group, or a WASI app's worker. Undefined: not such
 * an app, pause the container as before.
 */
type QuiesceHook = (serviceId: string) => Promise<(() => Promise<void>) | undefined | null>;
let quiesceHook: QuiesceHook | null = null;
export function setAppQuiesceHook(hook: QuiesceHook | null): void {
  quiesceHook = hook;
}

/** Where a store's dumps and restores run: its own instance when it has one (dataLayer/dedicated.ts). */
export function pgContainerFor(store: PostgresStore, shared = "flagship-postgres"): string {
  if (store.container !== undefined && !/^flagship-pgd-[0-9a-f]{24}$/.test(store.container)) throw new Error("not a database container");
  return store.container ?? shared;
}

export function realAppCopyOps(opts: { postgresContainer?: string; helperImage?: string } = {}): AppCopyOps {
  const shared = opts.postgresContainer ?? "flagship-postgres";
  // An app with its own database instance (dataLayer/dedicated.ts) is dumped and restored there.
  const pgOf = (store: PostgresStore) => pgContainerFor(store, shared);
  const pgArgs = (role: string, db: string) => ["-h", "127.0.0.1", "-U", role, "-d", db];
  return {
    saveImage: (image, outPath) => docker(() => execToFile("docker", ["save", image], outPath)),
    loadImage: (inPath) => docker(() => exec("docker", ["load", "-q"], { stdinFrom: inPath })),
    imageExists: async (image) => {
      try {
        await exec("docker", ["image", "inspect", "--format", "{{.Id}}", image]);
        return true;
      } catch {
        return false;
      }
    },
    removeImage: async (image) => {
      await exec("docker", ["image", "rm", image]);
    },
    listDump: async (store, inPath) => {
      const { role, password } = credsOf(store);
      return exec("docker", ["exec", "-i", "-e", "PGPASSWORD", pgOf(store), "pg_restore", ...pgArgs(role, store.database), "-l"], {
        stdinFrom: inPath,
        env: { PGPASSWORD: password },
      });
    },
    imageDigest: async (image) => {
      try {
        const out = await exec("docker", ["image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image]);
        const m = /@(sha256:[0-9a-f]{64})/.exec(out);
        return m ? m[1]! : null;
      } catch {
        return null;
      }
    },
    dumpDatabase: async (store, outPath) => {
      const { role, password } = credsOf(store);
      await execToFile(
        "docker",
        [
          "exec",
          "-e",
          "PGPASSWORD",
          pgOf(store),
          "pg_dump",
          ...pgArgs(role, store.database),
          "-Fc",
          "--no-owner",
          "--no-privileges",
          ...APP_PG_EXTENSIONS.map((x) => `--exclude-extension=${x}`),
        ],
        outPath,
        { PGPASSWORD: password },
      );
    },
    restoreDatabase: async (store, inPath, opts) => {
      const { role, password } = credsOf(store);
      await exec(
        "docker",
        [
          "exec",
          "-i",
          "-e",
          "PGPASSWORD",
          pgOf(store),
          "pg_restore",
          ...pgArgs(role, store.database),
          "--no-owner",
          "--no-privileges",
          "--single-transaction",
          "--exit-on-error",
          ...(opts?.replace ? ["--clean", "--if-exists"] : []),
        ],
        { stdinFrom: inPath, env: { PGPASSWORD: password } },
      );
    },
    quiesce: async (container) => {
      if (quiesceHook && container.startsWith("flagship-")) {
        const held = await quiesceHook(container.slice("flagship-".length));
        if (held) return held;
      }
      const running = (await exec("docker", ["ps", "-q", "--filter", `name=^${container}$`, "--filter", "status=running"])).trim() !== "";
      if (!running) return undefined;
      await exec("docker", ["pause", container]);
      return async () => {
        await exec("docker", ["unpause", container]).catch(() => "");
      };
    },
    archiveFiles: async (volume, container, outPath) => {
      if (brokerFilesActive()) {
        const running = (await exec("docker", ["ps", "-q", "--filter", `name=^${container}$`, "--filter", "status=running"])).trim() !== "";
        if (running) await exec("docker", ["pause", container]);
        try {
          await mkdir(dirname(outPath), { recursive: true, mode: 0o700 });
          const tmp = `${outPath}.partial`;
          await rm(tmp, { force: true });
          try {
            await brokerFiles("dump", volume, tmp);
            await rename(tmp, outPath);
          } catch (e) {
            await rm(tmp, { force: true });
            throw e;
          }
        } finally {
          if (running) await exec("docker", ["unpause", container]).catch(() => "");
        }
        return;
      }
      // Only a running container is paused here: one the caller already paused (quiesce) is left to it.
      const running = (await exec("docker", ["ps", "-q", "--filter", `name=^${container}$`, "--filter", "status=running"])).trim() !== "";
      if (running) await exec("docker", ["pause", container]);
      try {
        await execToFile("docker", filesArchiveDockerArgs(volume, "dump", opts.helperImage), outPath);
      } finally {
        if (running) await exec("docker", ["unpause", container]).catch(() => "");
      }
    },
    restoreFiles: async (volume, inPath) => {
      if (brokerFilesActive()) {
        await brokerFiles("restore", volume, inPath);
        return;
      }
      await exec("docker", filesArchiveDockerArgs(volume, "restore", opts.helperImage), { stdinFrom: inPath });
    },
    databaseBytes: async (store) => {
      const { role, password } = credsOf(store);
      const out = await exec(
        "docker",
        ["exec", "-e", "PGPASSWORD", pgOf(store), "psql", ...pgArgs(role, store.database), "-tAc", "SELECT pg_database_size(current_database())"],
        { env: { PGPASSWORD: password } },
      );
      return bytesFrom(out, "a database");
    },
    filesBytes: async (volume) =>
      bytesFrom(brokerFilesActive() ? await brokerFiles("size", volume) : await exec("docker", filesSizeDockerArgs(volume, opts.helperImage)), "a files folder"),
  };
}
