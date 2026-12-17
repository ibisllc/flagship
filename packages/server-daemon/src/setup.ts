#!/usr/bin/env node
/**
 * The root steps flagship-privd runs for the daemon once it no longer runs as root
 * (SECURITY-HARDENING-PLAN.md SEC-DAEMON-001): `node dist/setup.js <step>`, from the release, which
 * the daemon cannot change. What a step reads from the daemon's own files is checked again here,
 * against root's own copies of the box's name and the owner's keys. The last line on stdout is the
 * step's JSON result; logs go to stderr.
 */
import { existsSync, realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { parseDebugAccessGrant, verifyDebugAccessGrant, DEBUG_ACCESS_MAX_MS, type DebugAccessGrant } from "@flagship/protocol";
import { authorizeSensitiveOrder } from "./adminAuthorityLocal.js";
import { applyRotationChain, fetchRotationChain } from "./adminRootRotationConsumer.js";
import { applySwitchAsRoot, ownerSwitchAuthorizer, realSwitchFiles, settleSwitchAsRoot, type RootSwitchDeps } from "./archV2Switch.js";
import { rootTrialProbes } from "./archV2SwitchProbes.js";
import { ensureGvisor, gvisorMirrorBases } from "./appSandbox/gvisor.js";
import { refreshBootChainAsRoot } from "./bootChainRefresh.js";
import { loadConfig } from "./config.js";
import { ensureContainerLinksUnmanaged } from "./containerLinks.js";
import { DATA_UNIT_FILE } from "./dataLayer/stack.js";
import { buildDebugSystem, realDebugCommandRunner } from "./debugAccessGate.js";
import { writeFileDurable } from "./durableFile.js";
import { showServerCode } from "./enrollment.js";
import { loadArchV2Config, rootEngine, setActiveEngine } from "./engine/engine.js";
import { migrateDockerToPodman, rollbackToDocker } from "./engine/migrate.js";
import { installHealthReporter } from "./healthReporter.js";
import { cachedHubPort, defaultEndpointsCachePath } from "./servicesEndpoints.js";
import { writeKeydCaKeys } from "./keydCaKeys.js";
import { caTrustChainFromFolder } from "./releaseVerifier.js";
import { installRustStack } from "./rustStack/install.js";
import { DAEMON_USER, SERVER_CODE_REQUEST } from "./privileged.js";
import { ensureWasiRuntime } from "./wasi/install.js";
import { installGpudFromRelease } from "./gpu/wire.js";
import { WASI_APPS_DIR, WASI_MODULES_DIR } from "./wasi/unit.js";
import { localCommandRunner, type CommandRunner } from "./serviceRunner.js";
import { repairRootConfig } from "./rootConfigRepair.js";
import { repairSystemPackages } from "./systemRepair.js";
import { installUpdateGuard } from "./updateGuard.js";
import { refreshDaemonHardening } from "./privdInstall.js";
import { FILES_HELPER_IMAGE } from "./volumeDump.js";
import { RETAIL_STATE_DIR, retailLifecycle, retailPaths } from "./retailClaim/daemon.js";
import { firstBootRestartRefusal } from "./retailClaim/firstBoot.js";
import { claimedRecipeVerifies } from "./retailClaim/recipe.js";
import { readRetailImage, resetKeydAsRoot, retailWipeAsRoot } from "./retailClaim/wipe.js";

const REPO = "/opt/flagship";
const DATA_DIR = "/var/flagship";
const DAEMON_ENV = "/etc/flagship/daemon.env";
const SKEW_MS = 10 * 60_000;

const log = (m: string) => console.error(m);
const run = (cmd: string, args: string[]) => localCommandRunner.run(cmd, args);
const cmd = localCommandRunner as Required<CommandRunner>;

export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const m = /^([A-Z_][A-Z0-9_]*)=(.*)$/.exec(line.trim());
    if (m) out[m[1]!] = m[2]!.replace(/^"(.*)"$/, "$1");
  }
  return out;
}

async function daemonEnv(): Promise<Record<string, string>> {
  return parseEnvFile(await readFile(DAEMON_ENV, "utf8").catch(() => ""));
}

/**
 * Open debug access only for a grant root can verify itself: the one the daemon saved as open, signed
 * by the owner's admin root (followed along its signed rotation chain from root's seed) or, on a box
 * that pins none, the account key in root's config; for this box; not ended.
 */
export async function verifiedDebugGrant(o: {
  state: unknown;
  serverDomain: string;
  ownerIrkPub: Uint8Array;
  adminRootPub?: Uint8Array;
  username: string;
  rotations?: () => Promise<Parameters<typeof applyRotationChain>[0]["chain"]>;
  now: number;
}): Promise<{ ok: true; grant: DebugAccessGrant } | { ok: false; reason: string }> {
  const active = (o.state as { active?: { grant?: unknown; signatureHex?: unknown; ending?: unknown } } | null)?.active;
  if (!active || active.ending) return { ok: false, reason: "no open grant" };
  const grant = parseDebugAccessGrant(active.grant);
  if (!grant) return { ok: false, reason: "the open grant can't be read" };
  if (grant.serverDomain.toLowerCase() !== o.serverDomain.toLowerCase()) return { ok: false, reason: "the grant is for another server" };
  if (grant.expiresAt <= o.now) return { ok: false, reason: "the grant has ended" };
  if (grant.expiresAt - o.now > DEBUG_ACCESS_MAX_MS + SKEW_MS || grant.issuedAt > o.now + SKEW_MS) return { ok: false, reason: "the grant's dates are out of range" };
  const sigHex = String(active.signatureHex ?? "");
  if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, reason: "the grant's signature can't be read" };
  let adminRootPub = o.adminRootPub;
  if (adminRootPub && o.rotations) {
    const pinned = applyRotationChain({ pinnedHex: Buffer.from(adminRootPub).toString("hex"), username: o.username, chain: await o.rotations() }).pinnedHex;
    adminRootPub = Uint8Array.from(Buffer.from(pinned, "hex"));
  }
  const ok = authorizeSensitiveOrder({
    order: grant,
    signature: Uint8Array.from(Buffer.from(sigHex, "hex")),
    verify: verifyDebugAccessGrant,
    ownerIrkPub: o.ownerIrkPub,
    ...(adminRootPub ? { adminRootPub } : {}),
    username: o.username,
    now: o.now,
  });
  return ok ? { ok: true, grant } : { ok: false, reason: "the grant isn't signed by the owner" };
}

async function openDebugAccess(): Promise<unknown> {
  await repairRootConfig({ log });
  const env = await daemonEnv();
  const cfg = await loadConfig(env.FLAGSHIP_CONFIG ?? "/etc/flagship/config.json");
  const state = JSON.parse(await readFile(join(DATA_DIR, "debug-access.json"), "utf8").catch(() => "null")) as unknown;
  const base = env.FLAGSHIP_CONTROL_PLANE_BASE_URL;
  const r = await verifiedDebugGrant({
    state,
    serverDomain: env.FLAGSHIP_SUBDOMAIN ?? "",
    ownerIrkPub: cfg.irkPublicKey,
    ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
    username: cfg.userId,
    ...(base ? { rotations: () => fetchRotationChain(base, cfg.userId, fetch, log) } : {}),
    now: Date.now(),
  });
  const system = buildDebugSystem({ runner: realDebugCommandRunner, log });
  if (!r.ok) {
    await system.close();
    throw new Error(`debug access refused: ${r.reason}`);
  }
  await system.open({ sshPublicKey: r.grant.sshPublicKey, expiresAt: r.grant.expiresAt });
  return { open: true, expiresAt: r.grant.expiresAt };
}

/** The owner's stack switch (archV2Switch.ts), checked here against root's own copy of the owner's keys. */
async function switchDeps(): Promise<RootSwitchDeps> {
  await repairRootConfig({ log });
  const env = await daemonEnv();
  const cfg = await loadConfig(env.FLAGSHIP_CONFIG ?? "/etc/flagship/config.json");
  const base = env.FLAGSHIP_CONTROL_PLANE_BASE_URL;
  return {
    ...rootTrialProbes({ cmd, log }),
    files: realSwitchFiles,
    run,
    serverDomain: env.FLAGSHIP_SUBDOMAIN ?? "",
    repoPath: REPO,
    now: () => Date.now(),
    log,
    authorize: ownerSwitchAuthorizer({
      ownerIrkPub: cfg.irkPublicKey,
      ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
      username: cfg.userId,
      ...(base ? { controlPlaneBaseUrl: base } : {}),
      log,
    }),
  };
}

async function syncDataUnit(): Promise<unknown> {
  const wanted = await readFile(join(REPO, "installer/data-services/flagship-data-services.service"), "utf8");
  const installed = await readFile(DATA_UNIT_FILE, "utf8").catch(() => null);
  if (installed === wanted) return { changed: false };
  await writeFileDurable(DATA_UNIT_FILE, wanted, 0o644);
  await run("systemctl", ["daemon-reload"]);
  return { changed: true };
}

/**
 * The pinned WASI worker and its `flagship-wasi@.service` template, from the release (the daemon
 * hands nothing in), then the apps' and modules' folders to the daemon, which writes each app's
 * module and config there. Per-app drop-ins go through the broker's `wasi.unit` op.
 */
async function wasiRuntime(): Promise<unknown> {
  const r = await ensureWasiRuntime({ repoPath: REPO, run, onLog: log });
  if (r.available) for (const dir of [WASI_APPS_DIR, WASI_MODULES_DIR]) await run("chown", [`${DAEMON_USER}:${DAEMON_USER}`, dir]);
  return r;
}

async function serverCode(): Promise<unknown> {
  const env = await daemonEnv();
  const req = JSON.parse(await readFile(SERVER_CODE_REQUEST, "utf8")) as { stkPubHex?: unknown };
  const stkPubHex = String(req.stkPubHex ?? "");
  if (!/^[0-9a-f]{64}$/.test(stkPubHex) || !env.FLAGSHIP_SUBDOMAIN) throw new Error("no server code to show");
  return { code: await showServerCode({ stkPubHex, serverDomain: env.FLAGSHIP_SUBDOMAIN }) };
}

export const STEPS: Record<string, () => Promise<unknown>> = {
  gvisor: async () =>
    ensureGvisor({ cmd, probeImage: FILES_HELPER_IMAGE, mirrors: gvisorMirrorBases((await daemonEnv()).FLAGSHIP_CONTROL_PLANE_BASE_URL), log }),
  "health-reporter": async () => {
    await repairRootConfig({ log });
    const env = await daemonEnv();
    if (!env.FLAGSHIP_CONTROL_PLANE_BASE_URL || !env.FLAGSHIP_SUBDOMAIN) return false;
    return installHealthReporter({
      controlPlaneBaseUrl: env.FLAGSHIP_CONTROL_PLANE_BASE_URL,
      serverDomain: env.FLAGSHIP_SUBDOMAIN,
      proxyCurlrcPath: join(DATA_DIR, "outbound-proxy.curlrc"),
      tunnelPort: await cachedHubPort(defaultEndpointsCachePath(DATA_DIR)),
      run,
      onLog: log,
    });
  },
  "update-guard": async () => {
    // Runs as root on every boot, so a box installed before its bootstrap wrote root's config gets it on its first boot of this release.
    const rootConfig = await repairRootConfig({ log });
    const guard = await installUpdateGuard({ repoPath: REPO, dataDir: DATA_DIR, run, onLog: log });
    // The unprivileged daemon's sandbox (privdInstall.ts): this step runs as root on every boot.
    const sandbox = await refreshDaemonHardening({ run, onLog: log });
    return { installed: guard || sandbox, rootConfig };
  },
  // The CA keys keyd checks .com's revocation lists against, from this release's own pin (keydCaKeys.ts).
  "keyd-ca-keys": () => writeKeydCaKeys({ keydState: "/var/lib/flagship-keyd", chain: () => caTrustChainFromFolder({ gitRepoPath: REPO }) }),
  "container-links": () => ensureContainerLinksUnmanaged(localCommandRunner, { log }),
  "data-unit": syncDataUnit,
  "debug-access": openDebugAccess,
  "debug-access-close": async () => {
    await buildDebugSystem({ runner: realDebugCommandRunner, log }).close();
    return { open: false };
  },
  "system-repair": () => repairSystemPackages({ cmd, log }),
  "server-code": serverCode,
  // The Rust path's units, for a daemon that no longer runs as root (archV2Boot.ts).
  "rust-stack": () => installRustStack({ repoPath: REPO, config: loadArchV2Config(), run, onLog: log }),
  "wasi-runtime": wasiRuntime,
  // flagship-gpud (gpu/unit.ts), for a daemon that no longer runs as root.
  "gpu-broker": () => installGpudFromRelease(REPO, rootEngine(), log),
  // The engine move itself (engine/migrate.ts): Podman, Docker's data and the copy between them are root's.
  "engine-migrate": () => migrateDockerToPodman({ cmd, exists: existsSync, log }),
  "engine-rollback": () => rollbackToDocker({ cmd, exists: existsSync, log }),
  // The owner's move between the classic stack and arch-v2 (archV2Switch.ts).
  "arch-v2-switch": async () => applySwitchAsRoot(await switchDeps()),
  "arch-v2-settle": async () => settleSwitchAsRoot(await switchDeps()),
  // The initramfs unlock pieces, brought up to this release's (bootChainRefresh.ts).
  // A retail box's wipe (retailClaim/wipe.ts): only on a retail image, only once the reset marker is on disk.
  "retail-wipe": async () =>
    (async () => {
      const run = async (c: string, a: string[]) => (await cmd.capture(c, a, { timeoutMs: 5 * 60_000 })).stdout;
      return retailWipeAsRoot({
        image: await readRetailImage(),
        markerPresent: existsSync(retailPaths().marker),
        run,
        resetKeyd: () => resetKeydAsRoot(run),
        retailDir: RETAIL_STATE_DIR,
        log,
      });
    })(),
  // The claim helper's restart into a claim's first boot (retailClaim/firstBoot.ts): every precondition
  // checked here, as root, from the files the unprivileged claim service left.
  "retail-first-boot": async () => {
    const p = retailPaths();
    const recipeText = await readFile(p.recipe, "utf8").catch(() => null);
    const refusal = firstBootRestartRefusal({
      retailImage: (await readRetailImage()) !== null,
      lifecycle: await retailLifecycle(),
      firstBootDone: existsSync(p.firstBootDone),
      recipeText,
      verify: (t) => claimedRecipeVerifies(t),
    });
    if (refusal) throw new Error(`retail first boot refused: ${refusal}`);
    log("[retail] restarting into the claim's first boot");
    await cmd.run("systemctl", ["reboot"]);
    return { rebooting: true };
  },
  "boot-chain": () => refreshBootChainAsRoot({ releaseRoot: REPO, trustedFiles: [fileURLToPath(import.meta.resolve("@flagship/boot-chain"))], log }),
};

// Real paths: /opt/flagship is a link to the running release, and Node reports a module by its real path.
const invokedDirectly = !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
if (invokedDirectly) {
  const step = STEPS[process.argv[2] ?? ""];
  if (!step || process.getuid?.() !== 0) {
    console.error("usage (as root, from flagship-privd): setup.js <step>");
    process.exit(2);
  }
  // A root step is its own process: it never ran the daemon's boot, so it must learn the engine from the box's record.
  setActiveEngine(rootEngine());
  step().then(
    (r) => {
      console.log(JSON.stringify(r ?? null));
      process.exit(0);
    },
    (e) => {
      console.error(`[setup] ${(e as Error).message}`);
      process.exit(1);
    },
  );
}
