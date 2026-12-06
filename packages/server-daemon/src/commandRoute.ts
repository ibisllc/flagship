/**
 * Every owner order this box takes is a `flagship/command/v1` command (pq-suites.md §29, q01-plan-v2 P29): the box
 * command gate (`commandGate.ts`) verifies it on the holder's effective head (P05R hooks: state, refresh,
 * acceptReceipt) and runs each operation at most once; this module owns the one gate of the process, the executor
 * each subsystem registers for its ops, and the two ways a command arrives:
 *
 *   POST /api/commands  { command, receipt?, attachment? }   an app hands it to the box directly
 *   `.com`'s command lane (`GET /api/server/:host/commands`)   deposited orders (window D) and account-wide ones
 *
 * An executor sees only a verified command and receives its `opId` (in `cmd.payload`), which it passes to the effect
 * where the effect can record it (the update marker does, for start-up reconciliation). An executor may hand back a
 * step to run once the outcome is recorded (`afterRecorded`): a restart or a release switch happens after "done" is on disk.
 * An op without an executor on this box is refused before anything is reserved (`unsupported-version`, naming it).
 */
import { join } from "node:path";
import { BOX_FAMILIES, OPS, type Command, type CommandReconciler } from "@flagship/protocol";
import { BoxCommandGate, FileCommandReplayStore, type BoxCommandGateOptions, type BoxCommandResult } from "./commandGate.js";
import type { HttpRequest, HttpResponse } from "./runtime.js";

export const COMMANDS_PATH = "/api/commands";
/** An attachment rides beside a command whose payload binds its digest (`server.umk-migrate`'s sealed passphrase). */
const MAX_ATTACHMENT_HEX = 64 * 1024;
const MAX_BODY = 256 * 1024;

export interface CommandBeside {
  receipt?: unknown;
  attachment?: string;
}

/** What an executor hands back: the outcome to record, and optionally a step to run once it is recorded. */
export interface CommandExecution {
  outcome: unknown;
  afterRecorded?: () => void;
}

export type BoxOpExecutor = (cmd: Command, beside: CommandBeside) => Promise<CommandExecution>;

/** A refusal an executor raises: recorded as the operation's failed outcome and answered with its code. */
export class CommandEffectError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface BoxCommandRouterOptions {
  dataDir: string;
  /** This box's DNS name; its serverId is the head's `servers` entry with this domain (§28.1). */
  serverFqdn: string;
  /** The holder's hooks (`holder.commandGateHooks()`), or null while the box runs no holder. */
  hooks: () => Pick<BoxCommandGateOptions, "state" | "refresh" | "acceptReceipt"> | null;
  /** The serverId the holder's head names for `serverFqdn`, or null without a head. */
  serverId: () => string | null;
  /** The DNS name the holder's head gives a serverId (a copy's source and target are named by id), or null. */
  domainOf?: (serverId: string) => string | null;
  now?: () => number;
  log?: (m: string) => void;
}

const J = { "content-type": "application/json" };
const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });

/** The HTTP status for a gate answer: a refusal the client may fix by retrying vs. one it cannot. */
export function commandStatus(r: BoxCommandResult | { ok: false; code: string }): number {
  if (r.ok) return r.state === "done" ? 200 : 422;
  switch (r.code) {
    case "nonce-store-failed":
      return 503;
    case "in-progress":
    case "outcome-unknown":
    case "auth-state-unknown":
    case "auth-state-stale":
    case "authority-pending":
      return 409;
    case "permission-denied":
    case "signer-unknown":
    case "bad-signature":
    case "mixed-credential":
    case "signature-missing":
    case "wrong-server":
    case "admin-cooling":
      return 403;
    default:
      return 400;
  }
}

/** Answers that may change on a later poll (a fresh receipt, a newer state, a store that recovers). */
const RETRY_LATER = new Set(["auth-state-unknown", "auth-state-stale", "authority-pending", "equivocation", "in-progress", "nonce-store-failed", "not-yet-valid"]);

export class BoxCommandRouter {
  private readonly store: FileCommandReplayStore;
  private readonly executors = new Map<string, BoxOpExecutor>();
  private readonly reconcilers = new Map<string, CommandReconciler[]>();
  private gate: BoxCommandGate | null = null;
  private gateFor: string | null = null;
  private readonly log: (m: string) => void;

  constructor(private readonly o: BoxCommandRouterOptions) {
    this.store = new FileCommandReplayStore(join(o.dataDir, "command-ops"));
    this.log = o.log ?? ((m) => console.warn(m));
  }

  /** Registers the effect of `op` (one executor per op; a second registration is a wiring bug). */
  register(op: string, exec: BoxOpExecutor): void {
    const spec = OPS[op];
    if (!spec || spec.target === "com") throw new Error(`command route: ${op} is not a box op`);
    if (this.executors.has(op)) throw new Error(`command route: ${op} registered twice`);
    this.executors.set(op, exec);
  }

  /** Adds a reconciler for `family` (§29.4 "Reconciliation"): it answers from the effect's own record, or null. */
  reconciler(family: string, r: CommandReconciler): void {
    const list = this.reconcilers.get(family) ?? [];
    list.push(r);
    this.reconcilers.set(family, list);
  }

  /** The DNS name of the server `sid` in the box's effective head, or null. */
  serverDomainOf(sid: string): string | null {
    return this.o.domainOf?.(sid) ?? null;
  }

  /**
   * The source box of a copy judges the `app.copy` command the target ran, on its own head (Q01 P30b): the same gate,
   * as the target's server; the command must name THIS box as its `source`. The caller checks the target is who it says.
   */
  async verifyCopyAsSource(command: unknown): Promise<{ ok: true; serviceId: string; targetDomain: string; issuedAt: number; nonce: string } | { ok: false; code: string }> {
    const gate = this.ensureGate();
    const me = this.o.serverId();
    if (!gate || !me) return { ok: false, code: "auth-state-unknown" };
    const w = await gate.witness(command);
    if (!w.ok) return { ok: false, code: w.code };
    const p = w.cmd.payload as { ref?: unknown; source?: unknown };
    if (w.cmd.op !== "app.copy" || p.source !== me || typeof p.ref !== "string") return { ok: false, code: "wrong-server" };
    const targetDomain = this.serverDomainOf(w.cmd.serverId);
    if (!targetDomain) return { ok: false, code: "signer-unknown" };
    return { ok: true, serviceId: p.ref, targetDomain, issuedAt: w.cmd.issuedAt, nonce: w.cmd.nonce };
  }

  /** The kind (`phone`, `share`, …) of the credential `signer` in the box's effective head, or undefined. */
  credentialKind(signer: string): string | undefined {
    return this.o.hooks()?.state()?.head.body.credentials.find((c) => c.id === signer)?.kind;
  }

  has(op: string): boolean {
    return this.executors.has(op);
  }

  private ensureGate(): BoxCommandGate | null {
    const hooks = this.o.hooks();
    const sid = this.o.serverId();
    if (!hooks || !sid) return null;
    if (this.gate && this.gateFor === sid) return this.gate;
    this.gate = new BoxCommandGate({
      dataDir: this.o.dataDir,
      serverId: sid,
      ...hooks,
      reconcile: (q) => this.reconcile(q),
      store: this.store,
      ...(this.o.now ? { now: this.o.now } : {}),
    });
    this.gateFor = sid;
    return this.gate;
  }

  private async reconcile(q: { family: string; opId: string; opBinding: string }) {
    for (const r of this.reconcilers.get(q.family) ?? []) {
      const a = await r(q).catch(() => null);
      if (a) return a;
    }
    return null;
  }

  /**
   * The new box of a migration judges the `server.migrate` command the old box was ordered to run (Q01 P29c): the same
   * gate on this box's own head, as the named server, and the command must name THIS box as its `target`.
   */
  async verifyMigrateAsTarget(command: unknown): Promise<{ ok: true; sourceServerId: string } | { ok: false; code: string }> {
    const gate = this.ensureGate();
    const me = this.o.serverId();
    if (!gate || !me) return { ok: false, code: "auth-state-unknown" };
    const w = await gate.witness(command);
    if (!w.ok) return { ok: false, code: w.code };
    if (w.cmd.op !== "server.migrate" || (w.cmd.payload as { target?: unknown }).target !== me) return { ok: false, code: "wrong-server" };
    return { ok: true, sourceServerId: w.cmd.serverId };
  }

  /** Start-up reconciliation of every box family (§29.4). */
  async reconcileAtStart(): Promise<number> {
    const g = this.ensureGate();
    return g ? g.reconcileUnknown(BOX_FAMILIES) : 0;
  }

  /**
   * Verifies and runs one command. The gate refuses in the §29.3 order; an executor's own refusal
   * (`CommandEffectError`) is recorded as the operation's failed outcome and answered with its code.
   */
  async submit(input: unknown, beside: CommandBeside = {}): Promise<BoxCommandResult | { ok: false; code: string; got?: string; detail?: string }> {
    const op = (input as { op?: unknown } | null)?.op;
    if (typeof op === "string" && Object.prototype.hasOwnProperty.call(OPS, op) && !this.executors.has(op)) {
      return { ok: false, code: "unsupported-version", got: `op=${op}` };
    }
    const gate = this.ensureGate();
    if (!gate) return { ok: false, code: "auth-state-unknown" };
    let after: (() => void) | undefined;
    let refusal: CommandEffectError | null = null;
    let r: BoxCommandResult;
    try {
      r = await gate.submit(
        input,
        async (cmd) => {
          const exec = this.executors.get(cmd.op);
          if (!exec) throw new CommandEffectError("unsupported-version", `op=${cmd.op}`);
          try {
            const x = await exec(cmd, beside);
            after = x.afterRecorded;
            return x.outcome ?? null;
          } catch (e) {
            if (e instanceof CommandEffectError) refusal = e;
            throw e;
          }
        },
        beside.receipt !== undefined ? { receipt: beside.receipt } : {},
      );
    } catch (e) {
      const err = refusal ?? (e as Error);
      this.log(`[command] ${String(op)} failed: ${err.message}`);
      return { ok: false, code: refusal ? (refusal as CommandEffectError).code : "op-failed", detail: err.message };
    }
    if (r.ok && !r.alreadyDone && after) {
      try {
        after();
      } catch (e) {
        this.log(`[command] ${String(op)}: the step after the outcome failed: ${(e as Error).message}`);
      }
    }
    return r;
  }

  private readonly settled = new Set<string>();

  /**
   * Reads this box's commands from `.com`'s lane (boxCommandLane.ts) and submits each one it has not settled yet. A
   * command the box cannot judge yet (no fresh receipt, a newer state to fetch, a store that failed) is tried again on
   * the next poll; every other answer settles it for this process (the gate's own store answers repeats anyway).
   */
  async pollLane(o: { controlOrigin: string; accountId: string; fetchImpl?: typeof fetch }): Promise<number> {
    const sid = this.o.serverId();
    if (!sid) return 0;
    const f = o.fetchImpl ?? fetch;
    const r = await f(`${o.controlOrigin.replace(/\/+$/, "")}/api/box-commands/${o.accountId}/${sid}`, { headers: { accept: "application/json" } });
    if (!r.ok) throw new Error(`command lane HTTP ${r.status}`);
    const body = (await r.json()) as { commands?: unknown };
    let ran = 0;
    for (const item of Array.isArray(body.commands) ? body.commands : []) {
      const it = item as { command?: { nonce?: unknown; op?: unknown }; attachment?: unknown } | null;
      const key = typeof it?.command?.nonce === "string" ? it.command.nonce : null;
      if (!it?.command || !key || this.settled.has(key)) continue;
      const res = await this.submit(it.command, typeof it.attachment === "string" ? { attachment: it.attachment } : {});
      if (res.ok && !res.alreadyDone) ran++;
      if (res.ok || !RETRY_LATER.has(res.code)) this.settled.add(key);
    }
    return ran;
  }

  /** `POST /api/commands`: the command authenticates itself, so no session is needed (the gate verifies it). */
  async handle(req: HttpRequest): Promise<HttpResponse | null> {
    if (req.path !== COMMANDS_PATH) return null;
    if (req.method !== "POST") return json(405, { error: "method not allowed" });
    if (req.body.length > MAX_BODY) return json(413, { ok: false, code: "bad-encoding" });
    let body: { command?: unknown; receipt?: unknown; attachment?: unknown };
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return json(400, { ok: false, code: "bad-encoding" });
    }
    if (!body || typeof body !== "object" || body.command === undefined) return json(400, { ok: false, code: "bad-encoding" });
    if (body.attachment !== undefined && (typeof body.attachment !== "string" || body.attachment.length > MAX_ATTACHMENT_HEX)) {
      return json(400, { ok: false, code: "bad-encoding" });
    }
    const r = await this.submit(body.command, {
      ...(body.receipt !== undefined ? { receipt: body.receipt } : {}),
      ...(typeof body.attachment === "string" ? { attachment: body.attachment } : {}),
    });
    return json(commandStatus(r), r);
  }
}

/** The keys this box holds itself, to recognise its own entry in the state; `stkMldsa` null without keyd's. */
export interface OwnServerKeys {
  stkEd: string;
  stkMldsa: string | null;
}

/**
 * This box's serverId in the head: the `servers` entry for its domain, only while that entry names the box's own keys,
 * both halves. Until the box's join (§28.12) put exactly these keys into the account history, or when the entry names
 * another key for the domain, no command runs here.
 */
export function serverIdForDomain(
  head: { body: { servers?: ReadonlyArray<{ serverId: string; domain: string; stkEd: string; stkMldsa: string }> } } | null,
  domain: string,
  own: OwnServerKeys | null,
): string | null {
  const d = domain.toLowerCase();
  const e = head?.body.servers?.find((s) => s.domain === d);
  if (!e || !own?.stkMldsa || e.stkEd !== own.stkEd.toLowerCase() || e.stkMldsa !== own.stkMldsa.toLowerCase()) return null;
  return e.serverId;
}
