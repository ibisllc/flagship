import { readFile } from "node:fs/promises";
import type { Command } from "@flagship/protocol";
import type { HttpRequest, HttpResponse } from "./runtime.js";
import { CommandEffectError, type CommandExecution } from "./commandRoute.js";
import { writeFileDurable } from "./durableFile.js";

/**
 * Owner-assignable apex ("front page") — the box's root domain 302s to one
 * of its installed services' tier-1 canonical (`https://<label>.<fqdn>/`),
 * or serves the default Flagship page when unassigned.
 *
 * A REDIRECT, deliberately not serve-in-place: every app keeps exactly one
 * origin (no split cookie jars / service-worker zombies when the owner
 * reassigns), and the URL bar lands on the tier-1 canonical — the pinned
 * trust tier. 302 + no-store, never 301: browsers cache permanent redirects
 * past the owner's change of mind.
 *
 * Set by the owner's `server.front-page` command (`POST /api/commands`, `frontPageExecutor`; Q01 P30): the box
 * command gate verified the credential, its permission, freshness and execute-once. The redirect itself only intercepts
 * GET/HEAD on "/" for the apex host, so the phone's pinned `/api/*` pipe
 * is untouchable by construction.
 */

const H = { "content-type": "application/json" };

/** One small persisted value, atomically replaced (front-page.json pattern). */
export class FrontPageStore {
  private label: string | null = null;
  private readonly statePath: string;

  constructor(statePath = "/var/flagship/front-page.json") {
    this.statePath = statePath;
  }

  /** Best-effort load — absent/corrupt state means "unassigned". */
  async load(): Promise<void> {
    try {
      const raw = JSON.parse(await readFile(this.statePath, "utf8")) as { label?: unknown };
      this.label = typeof raw.label === "string" && raw.label.length > 0 ? raw.label : null;
    } catch {
      this.label = null;
    }
  }

  get(): string | null {
    return this.label;
  }

  async set(label: string | null): Promise<void> {
    this.label = label && label.length > 0 ? label : null;
    await writeFileDurable(this.statePath, JSON.stringify({ label: this.label }), 0o644);
  }
}

const DNS_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export interface FrontPageHttpOptions {
  /** The box fqdn: the apex host to match. */
  serverId: string;
  store: FrontPageStore;
  /** Whether a service with this url-label is currently installed. */
  resolveLabel: (label: string) => boolean;
}

/** The effect of a verified `server.front-page` command: `label` "" clears it. */
export function frontPageExecutor(opts: Pick<FrontPageHttpOptions, "store" | "resolveLabel">): (cmd: Command) => Promise<CommandExecution> {
  return async (cmd) => {
    const label = (cmd.payload as { label: string }).label;
    if (label !== "" && !DNS_LABEL.test(label)) throw new CommandEffectError("bad-label", "invalid label");
    if (label !== "" && !opts.resolveLabel(label)) throw new CommandEffectError("unknown-label", "unknown service label");
    await opts.store.set(label === "" ? null : label);
    return { outcome: { label: opts.store.get() } };
  };
}

export function buildFrontPageHttp(opts: FrontPageHttpOptions) {
  return async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    if (req.path === "/api/front-page") {
      if (req.method === "GET") {
        const label = opts.store.get();
        return {
          status: 200,
          headers: H,
          body: JSON.stringify({
            label,
            active: label !== null && opts.resolveLabel(label),
          }),
        };
      }
      return { status: 405, headers: H, body: JSON.stringify({ error: "method not allowed" }) };
    }

    // Apex redirect — browsing surface only (GET/HEAD on "/"), and only for
    // the apex host: a LAN-IP or fallen-through-label request keeps the
    // default page, and /api/* never reaches this branch.
    if ((req.path === "/" || req.path === "") && (req.method === "GET" || req.method === "HEAD")) {
      const host = (req.headers.host ?? "").split(":")[0]!.toLowerCase();
      if (host !== opts.serverId.toLowerCase()) return null;
      const label = opts.store.get();
      // An assigned-but-uninstalled label falls back to the default page
      // rather than 302ing into a "no such app" error.
      if (label === null || !opts.resolveLabel(label)) return null;
      return {
        status: 302,
        headers: {
          location: `https://${label}.${opts.serverId}/`,
          "cache-control": "no-store",
          "content-type": "text/plain",
        },
        body: `redirecting to https://${label}.${opts.serverId}/`,
      };
    }

    return null;
  };
}
