import { routePrivileged } from "./privileged.js";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { keepCorruptAside, readStateFile, removeDurable, withFileLock, writeFileDurable } from "./durableFile.js";
import { promisify } from "node:util";
import type { Command } from "@flagship/protocol";
import { readInstalledReleaseSync, type ReleaseSwapper, ArtifactRefusedError } from "./artifactUpdate.js";
import type { AuthorityHub } from "./authority/hub.js";
import { LedgerError } from "./authority/operationLedger.js";
import { digestOf, runOrderOperation, type OrderOperationContext } from "./authority/orderOperation.js";
import { refusalRecord, type UpdateOutcomeStore } from "./updateOutcome.js";
import { outboundNet } from "./outboundProxy/outboundNet.js";
import { CommandEffectError, type CommandExecution } from "./commandRoute.js";

const execFileP = promisify(execFile);

/**
 * The in-place server update (docs/server-update-mechanism.md) as the effect of a `server.update` or `share.update`
 * command v1 (pq-suites.md §29.5; q01-plan-v2 P29). The box command gate has already verified the command on the
 * effective head (signer, `order:lifecycle` or the share's "Can manage", a fresh receipt) and reserved its operation,
 * so this module checks only what the effect itself owns:
 *
 *   - the command names the release this box runs (`from`), so a stale order can never apply;
 *   - AUTHENTICITY: the target must be a release artifact signed by enough baked-in release keys (the injected
 *     `ReleaseSwapper`, production `buildArtifactSwapper`), and its signed manifest must be the one the order names
 *     (`endorsementDigest`, the manifest's SHA-256), so a credential compromise is not code execution;
 *   - the signed release catalog allows the move.
 *
 * Apply (CODE SWAP ONLY, never touching /var/flagship keys or data): download and verify the release, switch
 * atomically, write the pending-verify marker; the outcome is recorded as done and only then does the box exit so
 * systemd restarts it into the new code. The boot health gate (updateHealthGate.ts) commits or rolls back.
 */

// ──────────────────────────────────────────────────────────────────────
// Injected command runner (tests never touch a real box)
// ──────────────────────────────────────────────────────────────────────

export type UpdateCommandRunner = (
  cmd: string,
  args: string[],
  opts?: { cwd?: string },
) => Promise<{ stdout: string }>;

/** Production runner: execFile with a generous bound (npm ci + tsc -b). */
export const realUpdateCommandRunner: UpdateCommandRunner = async (cmd, args, opts) => {
  // Without root the release swap and the units it touches go through the broker (privileged.ts).
  const routed = await routePrivileged(cmd, args);
  if (routed) return { stdout: routed.stdout };
  const { stdout } = await execFileP(cmd, args, {
    ...(opts?.cwd ? { cwd: opts.cwd } : {}),
    env: outboundNet.childEnv(),
    timeout: 20 * 60_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  return { stdout };
};

/**
 * Lazily-cached reader of the release this box runs: the SAME applied-commit
 * truth step 7 of the consumer enforces `fromCommit` against. The installer
 * records it (`artifact-current.json`) when it switches releases. The screens
 * BFF surfaces it on server-detail so clients can display the current version
 * and mint `fromCommit` from the box's real release instead of guessing.
 *
 * Sync (the BFF's server-detail builder is synchronous) and cached after the
 * first read: the running release only changes across a daemon restart (the
 * consumer exits into systemd after the switch). Returns null when the box was
 * not installed from a signed artifact or the read fails; clients disable the
 * update action on null.
 */
export function buildCurrentCommitProvider(
  stateDir: string = "/var/flagship",
  readRelease: (dir: string) => { commit: string } | null = readInstalledReleaseSync,
): () => string | null {
  let cached: string | null | undefined;
  return () => {
    if (cached !== undefined) return cached;
    try {
      cached = readRelease(stateDir)?.commit ?? null;
    } catch {
      cached = null;
    }
    return cached;
  };
}

// ──────────────────────────────────────────────────────────────────────
// Persisted stores: used nonces + the pending-verify marker
// ──────────────────────────────────────────────────────────────────────

/** Single-use-nonce persistence (survives restarts + rollbacks). */
export interface UsedNonceStore {
  /** Whether the order (`nonce`, `issuedAt`) must be treated as already used. */
  has(nonce: string, issuedAt: number): Promise<boolean>;
  mark(nonce: string): Promise<void>;
}

const MAX_STORED_NONCES = 500;

interface UsedNonces {
  nonces: string[];
  /** Set when the file was lost: every order issued at or before it counts as used. */
  refuseIssuedBefore?: number;
}

function parseUsedNonces(text: string): UsedNonces {
  const v = JSON.parse(text) as { nonces?: unknown; refuseIssuedBefore?: unknown };
  if (!v || typeof v !== "object" || !Array.isArray(v.nonces)) throw new Error("not a used-nonce list");
  return {
    nonces: v.nonces.filter((n): n is string => typeof n === "string"),
    ...(typeof v.refuseIssuedBefore === "number" ? { refuseIssuedBefore: v.refuseIssuedBefore } : {}),
  };
}

/**
 * Default file-backed store: a small JSON `{nonces: string[]}`, newest-last.
 * An unreadable file can't say which orders were used, so it fails closed:
 * it is set aside and every order issued before that moment counts as used
 * (the owner sends a fresh one), never as unused.
 */
export function fileUsedNonceStore(
  path: string,
  now: () => number = () => Date.now(),
  lostNote = "Update orders sent before now are refused; send the update again.",
): UsedNonceStore {
  async function current(): Promise<UsedNonces> {
    const read = await readStateFile(path);
    if (read.kind === "missing") return { nonces: [] };
    try {
      if (read.kind === "unreadable") throw read.error;
      return parseUsedNonces(read.text);
    } catch (e) {
      const closed: UsedNonces = { nonces: [], refuseIssuedBefore: now() };
      await keepCorruptAside(path, e, lostNote);
      await writeFileDurable(path, JSON.stringify(closed));
      return closed;
    }
  }
  return {
    async has(nonce, issuedAt) {
      const s = await current();
      if (s.refuseIssuedBefore !== undefined && issuedAt <= s.refuseIssuedBefore) return true;
      return s.nonces.includes(nonce.toLowerCase());
    },
    async mark(nonce) {
      await current();
      // Read-modify-write in turn: the update consumer and a co-manager's
      // update share this file, and two marks at once kept only one nonce.
      await withFileLock(path, async (write) => {
        let s: UsedNonces;
        try {
          s = parseUsedNonces(await readFile(path, "utf-8"));
        } catch (e) {
          s = (e as NodeJS.ErrnoException)?.code === "ENOENT" ? { nonces: [] } : { nonces: [], refuseIssuedBefore: now() };
        }
        s.nonces.push(nonce.toLowerCase());
        s.nonces = s.nonces.slice(-MAX_STORED_NONCES);
        await write(JSON.stringify(s));
      });
    },
  };
}

/** The staged-update sentinel the boot health gate consumes. */
export interface PendingVerifyMarker {
  previousCommit: string;
  targetCommit: string;
  bootAttempts: number;
  /**
   * `applying` from just before the checkout until the rebuild finishes, so a
   * box interrupted mid-apply knows to roll back. Absent (markers written by
   * older code) means `staged`.
   */
  stage?: "applying" | "staged";
}

export interface PendingVerifyStore {
  read(): Promise<PendingVerifyMarker | null>;
  write(marker: PendingVerifyMarker): Promise<void>;
  clear(): Promise<void>;
}

/** Default file-backed marker (lives under /var/flagship so it survives the
 *  code swap — the update never touches the data dir except its own markers). */
export function filePendingVerifyStore(path: string): PendingVerifyStore {
  return {
    async read() {
      try {
        const p = JSON.parse(await readFile(path, "utf-8")) as Partial<PendingVerifyMarker>;
        if (
          typeof p.previousCommit !== "string" ||
          typeof p.targetCommit !== "string" ||
          typeof p.bootAttempts !== "number"
        ) {
          return null;
        }
        return {
          previousCommit: p.previousCommit,
          targetCommit: p.targetCommit,
          bootAttempts: p.bootAttempts,
          ...(p.stage === "applying" ? { stage: "applying" as const } : {}),
        };
      } catch {
        return null;
      }
    },
    async write(marker) {
      await writeFileDurable(path, JSON.stringify(marker));
    },
    async clear() {
      await removeDurable(path);
    },
  };
}

export type UpdateConsumeOutcome =
  | {
      applied: false;
      reason:
        | "pending-verify"
        | "error"
        | "from-commit-mismatch"
        | "unendorsed"
        | "apply-failed"
        | "catalog-refused"
        | "busy";
    }
  | { applied: true; previousCommit: string; targetCommit: string };

export interface UpdateCommandDeps {
  swapper: ReleaseSwapper;
  pendingStore: PendingVerifyStore;
  /** The commit of the release this box runs now (production: the installer's record). */
  currentCommit: () => string | null | Promise<string | null>;
  /** Exit so systemd restarts into the staged code; run only after the outcome is recorded. */
  requestExit: () => void;
  releaseAllowed?: ApplyEndorsedUpdateOptions["releaseAllowed"];
  /** Records refusals the owner should see (see updateOutcome.ts). */
  outcomeStore?: UpdateOutcomeStore;
  now?: () => number;
  onLog?: (m: string) => void;
}

/**
 * The executor of `server.update` and `share.update` (registered with the box command route). Throws a
 * `CommandEffectError` with the reason when the update is not applied; the gate records it as the operation's
 * failed outcome. `who` names the signer kind for the log.
 */
export async function executeUpdateCommand(deps: UpdateCommandDeps, cmd: Command, who: string): Promise<CommandExecution> {
  const p = cmd.payload as { release: string; from: string; endorsementDigest: string };
  const log = deps.onLog ?? (() => {});
  const refuse = async (reason: Extract<UpdateConsumeOutcome, { applied: false }>["reason"], why: string): Promise<never> => {
    const rec = refusalRecord({ applied: false, reason } as UpdateConsumeOutcome, (deps.now ?? Date.now)());
    if (rec && deps.outcomeStore) await deps.outcomeStore.write(rec).catch(() => {});
    throw new CommandEffectError(reason, why);
  };
  if (updateApplyInProgress()) return refuse("busy", "an update is already being applied");
  try {
    if ((await deps.pendingStore.read()) !== null) return refuse("pending-verify", "an update is staged and waits for its health check");
  } catch {
    /* an unreadable marker is treated as "none pending" */
  }
  let current: string | null;
  try {
    current = (await deps.currentCommit())?.toLowerCase() ?? null;
  } catch {
    current = null;
  }
  if (!current) return refuse("error", "this box was not installed from a signed release");
  if (p.from !== current) return refuse("from-commit-mismatch", `the order was made for ${p.from}, this box runs ${current}`);
  const out = await applyEndorsedUpdate(
    { swapper: deps.swapper, pendingStore: deps.pendingStore, requestExit: () => {}, onLog: log, ...(deps.releaseAllowed ? { releaseAllowed: deps.releaseAllowed } : {}) },
    current,
    p.release,
    `${who}-ordered, maintainer-endorsed`,
    undefined,
    { manifestSha256: p.endorsementDigest },
  );
  if (!out.applied) return refuse(out.reason, `the update was not applied: ${out.reason}`);
  return { outcome: { applied: true, previousCommit: out.previousCommit, targetCommit: out.targetCommit }, afterRecorded: deps.requestExit };
}

export interface ApplyEndorsedUpdateOptions {
  swapper: ReleaseSwapper;
  pendingStore: PendingVerifyStore;
  requestExit: () => void;
  onLog?: (m: string) => void;
  /** Record the apply as a ledger operation, cancelled if the grants it depends on are revoked. */
  operations?: { hub: AuthorityHub; grantDeps: string[] };
  /**
   * The signed release catalog's word on moving to a commit (releaseCatalogGate.ts): stale, below the
   * floor, outside the rollout or unknown refuses before anything changes. Absent: no catalog for this release.
   */
  releaseAllowed?: (targetCommit: string, currentCommit: string) => Promise<{ ok: true } | { ok: false; reason: string }>;
}

/** Who signed the order being applied, when one did (the first-boot move is release-signed only). */
export interface ApplyApproval {
  requester: string;
  by: string;
  signatureHex: string;
}

/**
 * Fetch, prove the target maintainer-endorsed, then swap the code and restart
 * into it under the boot health gate. Shared by the owner's update order and a
 * new box's first-boot update (firstBootUpdate.ts); whatever authorized the
 * move, only an endorsed commit is ever checked out.
 */
export async function applyEndorsedUpdate(
  opts: ApplyEndorsedUpdateOptions,
  currentCommit: string,
  targetCommit: string,
  why: string,
  approval?: ApplyApproval,
  expect?: { manifestSha256?: string },
): Promise<UpdateConsumeOutcome> {
  if (applying) return { applied: false, reason: "busy" };
  applying = true;
  try {
    if (!opts.operations || !approval) return await applyEndorsedUpdateNow(opts, currentCommit, targetCommit, why, undefined, expect);
    let outcome: UpdateConsumeOutcome = { applied: false, reason: "apply-failed" };
    let refused = false;
    const ran = await runOrderOperation(
      opts.operations.hub,
      {
        kind: "server-update",
        requester: approval.requester,
        idempotencyKey: digestOf("server-update", currentCommit, targetCommit, approval.signatureHex),
        canonicalPayload: ["flagship/operation/server-update/v1", currentCommit, targetCommit].join("|"),
        capabilityDigest: targetCommit,
        grantDeps: opts.operations.grantDeps,
        approvedBy: approval.by,
        orderSignatureHex: approval.signatureHex,
        label: `update to ${targetCommit.slice(0, 8)}`,
      },
      async (ctx) => {
        outcome = await applyEndorsedUpdateNow(opts, currentCommit, targetCommit, why, ctx);
        // Thrown so the ledger records the operation as failed; the refusal itself is returned below.
        if (!outcome.applied) {
          refused = true;
          throw new Error(`update not applied: ${outcome.reason}`);
        }
        return { value: outcome, resultDigest: digestOf("server-update", targetCommit) };
      },
    ).catch((e: unknown) => {
      if (refused) return { ran: false as const, reason: "refused" as const };
      throw e;
    });
    if (ran.ran) return ran.value;
    if (ran.reason === "in-progress") return { applied: false, reason: "busy" };
    const last = outcome as UpdateConsumeOutcome;
    if (!last.applied && last.reason !== "apply-failed") return last;
    return { applied: false, reason: ran.reason === "already-applied" ? "busy" : "apply-failed" };
  } finally {
    applying = false;
  }
}

let applying = false;

/** True while this process fetches, checks or applies an update. */
export function updateApplyInProgress(): boolean {
  return applying;
}

async function applyEndorsedUpdateNow(
  opts: ApplyEndorsedUpdateOptions,
  currentCommit: string,
  targetCommit: string,
  why: string,
  ctx?: OrderOperationContext,
  expect?: { manifestSha256?: string },
): Promise<UpdateConsumeOutcome> {
  const log = opts.onLog ?? (() => {});
  // 9. Apply: download + verify + switch releases, stage the pending-verify marker, restart.
  //    CODE SWAP ONLY — /var/flagship (keys/data) is never touched. The installer checks the
  //    k-of-n release signatures, digest, architecture, sequence and Node floor before
  //    anything of the release runs; a refusal changes nothing.
  if (opts.releaseAllowed) {
    const v = await opts.releaseAllowed(targetCommit, currentCommit).catch(() => ({ ok: false as const, reason: "catalog-unreadable" }));
    if (!v.ok) {
      log(`[self-update] the release catalog does not allow ${targetCommit} (${v.reason}); not applying`);
      // A release the catalog never listed, or one under the security floor, is a final verdict the owner
      // sees (as an unendorsed release); the rest (stale catalog, rollout cohort) can pass later.
      return { applied: false, reason: v.reason === "not-in-catalog" || v.reason === "below-floor" ? "unendorsed" : "catalog-refused" };
    }
  }
  log(`[self-update] applying ${why} update ${currentCommit} → ${targetCommit}`);
  // The marker goes down BEFORE the release changes: if the box dies anywhere in the
  // switch, the next start finds `applying` and rolls back (updateGuard.ts before the
  // daemon runs, the boot gate inside it).
  const marker = { previousCommit: currentCommit, targetCommit, bootAttempts: 0 };
  try {
    await opts.pendingStore.write({ ...marker, stage: "applying" });
  } catch (e) {
    log(`[self-update] could not write pending-verify marker: ${(e as Error).message}; not applying`);
    return { applied: false, reason: "apply-failed" };
  }
  const revert = async (why: string) => {
    log(`[self-update] ${why}; switching back to ${currentCommit}`);
    try {
      await opts.swapper.restore(currentCommit);
      await opts.pendingStore.clear();
    } catch (revertErr) {
      // The `applying` marker stays, so the next start rolls back.
      log(`[self-update] revert also failed: ${(revertErr as Error).message}`);
    }
  };
  try {
    // The release swap is the point of no return: authority is checked again here.
    await ctx?.crossPointOfNoReturn();
    await opts.swapper.install(targetCommit, expect);
  } catch (e) {
    if (e instanceof LedgerError) {
      log(`[self-update] cancelled before the swap: ${e.message}`);
      await opts.pendingStore.clear().catch(() => {});
      return { applied: false, reason: "apply-failed" };
    }
    if (e instanceof ArtifactRefusedError) {
      log(`[self-update] REFUSED: ${e.message}`);
      await opts.pendingStore.clear().catch(() => {});
      return { applied: false, reason: "unendorsed" };
    }
    await revert(`install failed: ${(e as Error).message}`);
    return { applied: false, reason: "apply-failed" };
  }
  try {
    await opts.pendingStore.write({ ...marker, stage: "staged" });
  } catch (e) {
    // Restarting with the marker still `applying` would only roll back again.
    await revert(`could not mark the update staged: ${(e as Error).message}`);
    return { applied: false, reason: "apply-failed" };
  }

  log("[self-update] staged; restarting into the new code (health gate will verify)");
  opts.requestExit();
  return { applied: true, previousCommit: currentCommit, targetCommit };
}
