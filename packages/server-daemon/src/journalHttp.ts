import { execFile } from "node:child_process";
import type { HttpRequest, HttpResponse } from "./runtime.js";
import type { Command } from "@flagship/protocol";
import { CommandEffectError, commandStatus, type CommandExecution } from "./commandRoute.js";

/**
 * Diagnostics surface: `POST /api/journal` with `{ command, receipt? }`, the owner's `server.journal-read` command
 * (`flagship/command/v1`, op table pq-suites §29.5 "P30 as built": `admin`, a fresh head receipt, 10 minute window).
 * The box command gate verifies the credential, its permission and the receipt and runs it at most once per `opId`;
 * the lines are the reply of that one run, never stored: the gate records only the line count, so a repeat of the same
 * command answers "already read" and the owner signs a new one. (Q01 P30; the admin-root/IRK-signed
 * `journal-read/v2` request and its nonce file are gone.)
 *
 * Privacy: this is served by the daemon over the box's OWN pinned pipe (phone to box direct). `.com` terminates no TLS
 * for it and never sees the logs. Two hard limits keep a valid owner command from over-reaching:
 *   - `unit` is clamped to an allowlist (the flagship units), so a command can never be steered at an arbitrary
 *     unit's logs.
 *   - `lines` is clamped to `maxLines`.
 * `journalctl` is invoked via execFile (argv, no shell), and the unit is allowlisted before exec regardless.
 *
 * Returns null for any other path so it falls through the handler chain.
 */
const H = { "content-type": "application/json" };

/** Reads trailing journal lines for a unit. Injectable so tests never shell out. */
export interface JournalReader {
  read(unit: string, lines: number): Promise<string[]>;
}

/**
 * Default reader: `journalctl -u <unit> -n <lines> --no-pager --output short-iso`.
 * The unit is allowlisted by the handler before this runs; execFile passes an
 * argv (no shell), so there is no injection surface even so.
 */
export class JournalctlReader implements JournalReader {
  read(unit: string, lines: number): Promise<string[]> {
    return new Promise((resolve, reject) => {
      execFile(
        "journalctl",
        ["-u", unit, "-n", String(lines), "--no-pager", "--output", "short-iso"],
        { maxBuffer: 8 * 1024 * 1024 },
        (err, stdout) => {
          if (err) reject(err);
          else resolve(String(stdout).split("\n").filter((l) => l.length > 0));
        },
      );
    });
  }
}

export interface JournalHttpOptions {
  /** Runs the command through the box command gate (`BoxCommandRouter.submit`). */
  submit: (command: unknown, beside: { receipt?: unknown }) => Promise<{ ok: true; alreadyDone: boolean } | { ok: false; code: string; detail?: string }>;
  reader: JournalReader;
  /** Units the owner may read. Default: the flagship units. */
  allowedUnits?: string[];
  /** Max lines per request (clamp). Default 500. */
  maxLines?: number;
}

const DEFAULT_ALLOWED_UNITS = ["flagship-daemon", "flagship-data-services", "flagship-keyd", "flagship-privd", "flagship-broker"];

/** The lines a run of `server.journal-read` read, kept in memory until its HTTP reply takes them (never on disk). */
const taken = new Map<string, string[]>();

/** The effect of a verified `server.journal-read` command. */
export function journalReadExecutor(opts: Pick<JournalHttpOptions, "reader" | "allowedUnits" | "maxLines">): (cmd: Command) => Promise<CommandExecution> {
  const allowed = opts.allowedUnits ?? DEFAULT_ALLOWED_UNITS;
  const maxLines = opts.maxLines ?? 500;
  return async (cmd) => {
    const p = cmd.payload as { unit: string; lines: number; opId: string };
    if (!allowed.includes(p.unit)) throw new CommandEffectError("unit-not-allowed", "unit not allowed");
    const n = Math.max(1, Math.min(maxLines, Math.floor(p.lines)));
    let out: string[];
    try {
      out = await opts.reader.read(p.unit, n);
    } catch {
      throw new CommandEffectError("journal-read-failed", "journal read failed");
    }
    taken.set(p.opId, out);
    // A reply nobody collects does not stay: drop it after a minute.
    setTimeout(() => taken.delete(p.opId), 60_000).unref?.();
    return { outcome: { unit: p.unit, lines: out.length } };
  };
}

export function buildJournalHttp(opts: JournalHttpOptions) {
  return async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    if (req.path !== "/api/journal") return null;
    if (req.method !== "POST") {
      return { status: 405, headers: H, body: JSON.stringify({ error: "method not allowed" }) };
    }
    let body: { command?: unknown; receipt?: unknown };
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return { status: 400, headers: H, body: JSON.stringify({ error: "invalid json" }) };
    }
    if (!body || typeof body !== "object" || body.command === undefined) {
      return { status: 400, headers: H, body: JSON.stringify({ error: "malformed body" }) };
    }
    const opId = ((body.command as { payload?: { opId?: unknown } } | null)?.payload ?? {}).opId;
    const r = await opts.submit(body.command, body.receipt !== undefined ? { receipt: body.receipt } : {});
    if (!r.ok) return { status: commandStatus(r), headers: H, body: JSON.stringify(r) };
    if ("state" in r && r.state !== "done") return { status: commandStatus(r as never), headers: H, body: JSON.stringify(r) };
    const lines = typeof opId === "string" ? taken.get(opId) : undefined;
    if (typeof opId === "string") taken.delete(opId);
    if (!lines) return { status: 409, headers: H, body: JSON.stringify({ ok: false, code: "already-read", error: "This request was already answered. Sign a new one." }) };
    return { status: 200, headers: H, body: JSON.stringify({ ok: true, lines }) };
  };
}
