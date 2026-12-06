/**
 * The screens API for live apps' internet access (docs/ai-privacy-and-staging.md §3a), and the executors of the
 * owner's two commands that change it (Q01 P30b, pq-suites §29.5).
 *
 *   GET  /api/screens/services/:id/access          → { list, listSha256, pending, draft }
 *   POST /api/screens/services/:id/access/dismiss    { host }  (no command: changes nothing the app reaches)
 *   POST /api/screens/services/:id/access/draft/dismiss   (no command: a draft opens nothing)
 *   GET  /api/screens/access-requests              → { requests:[{serviceId, appName, host, ...} | {serviceId, appName, kind:"draft", hosts}] }
 *   GET  /api/screens/services/:id/egress          → { declared, approved }
 *
 * What an app may reach changes only by `app.access-list` (the whole list; the signed payload names every allowed and
 * denied host and the list's digest, the list text rides beside it) or `app.egress` (the declared hosts to open); the
 * box command gate has already verified the credential, its `order:apps` permission, a head receipt and the window.
 */
import { createHash } from "node:crypto";
import {
  accessListFromEgressHosts,
  accessListSha256,
  normalizeAccessList,
  parseAccessList,
  sortEgressHosts,
  type AccessListError,
  type AdminGrantView,
  type Command,
} from "@flagship/protocol";
import { CommandEffectError, type CommandBeside, type CommandExecution } from "../commandRoute.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import {
  coveringRule,
  type AccessDraft,
  type AccessRequest,
  type AppAccessStore,
} from "./accessStore.js";

export interface EgressView {
  declared: string[];
  approved: string[];
}

export interface AccessView {
  list: string;
  listSha256: string;
  pending: AccessRequest[];
  /** A suggested list waiting for the owner's review, or null. */
  draft: AccessDraft | null;
}

export interface AccessSummary {
  rules: number;
  pending: number;
  /** Present (true) while a suggested list waits for review. */
  draft?: true;
}

export interface AccessRequestEntry extends AccessRequest {
  serviceId: string;
  appName: string;
}

/** A draft in the requests list, so the alert can offer Review. */
export interface AccessDraftEntry {
  serviceId: string;
  appName: string;
  kind: "draft";
  hosts: AccessDraft["hosts"];
  createdAt: number;
}

/** The box's sensitive-order authority, still read by the signed orders P30b has not yet moved to commands. */
export interface SensitiveAuthority {
  username: string;
  ownerIrkPub: Uint8Array;
  adminRootPub?: Uint8Array;
  activeGrants?: readonly AdminGrantView[];
}

export interface AppAccessHttpOptions {
  store: AppAccessStore;
  /** An installed service's name and declared `network.egress` hosts; null when not installed. */
  app: (serviceId: string) => { name: string; declared: string[] } | null;
  /** Called after a list is applied, so the gateway closes what it no longer allows. */
  onChange?: (serviceId: string) => void;
}

const J = { "content-type": "application/json" } as const;
const ACCESS_RE = /^\/api\/screens\/services\/([^/]+)\/access$/;
const DISMISS_RE = /^\/api\/screens\/services\/([^/]+)\/access\/dismiss$/;
const DRAFT_DISMISS_RE = /^\/api\/screens\/services\/([^/]+)\/access\/draft\/dismiss$/;
const EGRESS_RE = /^\/api\/screens\/services\/([^/]+)\/egress$/;
export const ACCESS_REQUESTS_PATH = "/api/screens/access-requests";

export function isAppAccessPath(path: string): boolean {
  return (
    path === ACCESS_REQUESTS_PATH ||
    ACCESS_RE.test(path) ||
    DISMISS_RE.test(path) ||
    DRAFT_DISMISS_RE.test(path) ||
    EGRESS_RE.test(path)
  );
}

export function accessView(store: AppAccessStore, serviceId: string): AccessView {
  const list = store.list(serviceId);
  return { list, listSha256: accessListSha256(list), pending: store.pending(serviceId), draft: store.draft(serviceId) };
}

export function accessSummary(store: AppAccessStore, serviceId: string): AccessSummary {
  return {
    rules: store.rules(serviceId).length,
    pending: store.pending(serviceId).length,
    ...(store.draft(serviceId) ? { draft: true as const } : {}),
  };
}

/** The v1 view: the declared entries the list opens as a whole. */
export function egressView(store: AppAccessStore, serviceId: string, declared: readonly string[]): EgressView {
  const rules = store.rules(serviceId);
  return { declared: [...declared], approved: declared.filter((d) => coveringRule(rules, d)?.action === "allow") };
}

/**
 * The name an access request or draft is shown under: the manifest's `name` when it is a real
 * display name, else the slug in words ("chess-club" → "Chess Club"). A `name` that is empty or
 * equal to the slug of `serviceId` (`<account>--<slug>`) counts as no name. Same rule as the
 * apps' `accessRequestAppName` / `AppDisplayName.forAccessRequest`.
 */
export function accessRequestAppName(serviceId: string, name: string | null | undefined): string {
  const at = serviceId.lastIndexOf("--");
  const slug = at >= 0 ? serviceId.slice(at + 2) : serviceId;
  const trimmed = typeof name === "string" ? name.trim() : "";
  if (trimmed && trimmed !== slug) return trimmed;
  const words = slug
    .split(/[-_]/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1));
  return words.length ? words.join(" ") : slug;
}

/** Drafts first (newest first), then single-host requests (newest first). */
export function accessRequests(
  store: AppAccessStore,
  app: AppAccessHttpOptions["app"],
): Array<AccessDraftEntry | AccessRequestEntry> {
  const drafts: AccessDraftEntry[] = [];
  for (const serviceId of store.draftServiceIds()) {
    const a = app(serviceId);
    const d = store.draft(serviceId);
    if (!a || !d) continue;
    drafts.push({ serviceId, appName: accessRequestAppName(serviceId, a.name), kind: "draft", hosts: d.hosts, createdAt: d.createdAt });
  }
  const out: AccessRequestEntry[] = [];
  for (const serviceId of store.pendingServiceIds()) {
    const a = app(serviceId);
    if (!a) continue;
    const appName = accessRequestAppName(serviceId, a.name);
    for (const r of store.pending(serviceId)) out.push({ serviceId, appName, ...r });
  }
  return [...drafts.sort((x, y) => y.createdAt - x.createdAt), ...out.sort((x, y) => y.lastSeen - x.lastSeen)];
}

/**
 * The screens-API handler. Runs behind the paired-session gate and the
 * companion write guard (screensHttp).
 */
export function buildAppAccessHttp(opts: AppAccessHttpOptions) {
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  const err = (status: number, error: string): HttpResponse => json(status, { error });
  const bad = (error: string, errors: AccessListError[] = []): HttpResponse => json(400, { error, errors });

  return async function handle(path: string, method: string, req: HttpRequest): Promise<HttpResponse | null> {
    if (path === ACCESS_REQUESTS_PATH) {
      if (method !== "GET") return err(405, "method not allowed");
      return json(200, { requests: accessRequests(opts.store, opts.app) });
    }
    const m = ACCESS_RE.exec(path) ?? DISMISS_RE.exec(path) ?? DRAFT_DISMISS_RE.exec(path) ?? EGRESS_RE.exec(path);
    if (!m) return null;
    let serviceId: string;
    try {
      serviceId = decodeURIComponent(m[1]!);
    } catch {
      return err(400, "bad service id");
    }
    const app = opts.app(serviceId);
    if (!app) return err(404, "no such service");

    if (ACCESS_RE.test(path)) {
      if (method === "GET") return json(200, accessView(opts.store, serviceId));
      return err(405, "method not allowed");
    }
    if (DRAFT_DISMISS_RE.test(path)) {
      if (method !== "POST") return err(405, "method not allowed");
      await opts.store.dismissDraft(serviceId);
      return json(200, { ok: true, access: accessView(opts.store, serviceId) });
    }
    if (DISMISS_RE.test(path)) {
      if (method !== "POST") return err(405, "method not allowed");
      let body: { host?: unknown };
      try {
        body = JSON.parse(req.body.toString("utf8")) as typeof body;
      } catch {
        return bad("invalid json");
      }
      if (typeof body?.host !== "string" || !(await opts.store.dismiss(serviceId, body.host))) return bad("host required");
      return json(200, { ok: true, access: accessView(opts.store, serviceId) });
    }
    if (method === "GET") return json(200, egressView(opts.store, serviceId, app.declared));
    return err(405, "method not allowed");
  };
}


const sha256Hex = (b: string) => createHash("sha256").update(b, "utf8").digest("hex");

export interface AccessCommandOptions {
  store: AppAccessStore;
  /** An installed service's declared `network.egress` hosts; null when it isn't installed. */
  app: (serviceId: string) => { name: string; declared: string[] } | null;
  /** Called after a list is applied, so the gateway closes what it no longer allows. */
  onChange?: (serviceId: string) => void;
}

function attachedText(beside: CommandBeside): string | null {
  const a = beside.attachment;
  if (a === undefined) return null;
  if (typeof a !== "string" || a.length % 2 !== 0 || !/^[0-9a-f]*$/.test(a)) throw new CommandEffectError("attachment-missing", "the list is missing");
  return Buffer.from(a, "hex").toString("utf8");
}

/** The deny hosts first, then the allow hosts, then the default list: what a command with host lists alone means. */
export function accessListFromHostLists(allow: readonly string[], deny: readonly string[]): string {
  return normalizeAccessList([...deny.map((h) => `deny ${h}`), ...allow.map((h) => `allow ${h}`), "# Uncomment the following line to allow all hosts", "#allow all"].join("\n"));
}

const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * `app.access-list`: `allow` and `deny` are every host the list names; `listDigest` and the attachment carry the whole
 * list (first match wins, so order matters and cannot ride in two sets). Without them the list is the denies, then the
 * allows, then the default list.
 */
export function appAccessListExecutor(o: AccessCommandOptions) {
  return async (cmd: Command, beside: CommandBeside): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; allow: string[]; deny: string[]; listDigest?: string };
    if (!o.app(p.ref)) throw new CommandEffectError("no-such-app", "no such service");
    const text = attachedText(beside);
    let list: string;
    if (text === null) {
      if (p.listDigest !== undefined) throw new CommandEffectError("attachment-missing", "the list is missing");
      list = accessListFromHostLists(p.allow, p.deny);
    } else {
      if (p.listDigest === undefined) throw new CommandEffectError("attachment-unbound", "the list was not signed");
      list = text;
      if (normalizeAccessList(list) !== list) throw new CommandEffectError("list-not-normalized", "send the list normalized (\\n line ends, no trailing spaces or blank lines, one final \\n)");
      if (sha256Hex(list) !== p.listDigest) throw new CommandEffectError("attachment-mismatch", "the list is not the one that was signed");
    }
    const parsed = parseAccessList(list);
    if (parsed.errors.length > 0) throw new CommandEffectError("bad-list", `the access list has ${parsed.errors.length} error${parsed.errors.length === 1 ? "" : "s"}`);
    const names = (action: "allow" | "deny") => [...new Set(parsed.rules.filter((r) => r.action === action).map((r) => r.target))].sort();
    if (!sameSet(names("allow"), p.allow) || !sameSet(names("deny"), p.deny)) throw new CommandEffectError("list-mismatch", "the list does not match the hosts that were signed");
    await o.store.putList(p.ref, list, { issuedAt: cmd.issuedAt });
    o.onChange?.(p.ref);
    return { outcome: { ref: p.ref, listSha256: accessListSha256(list), rules: parsed.rules.length } };
  };
}

/** `app.egress`: open exactly these declared hosts (`allow`); an empty list closes them all. `deny` stays empty. */
export function appEgressExecutor(o: AccessCommandOptions) {
  return async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; allow: string[]; deny: string[] };
    const app = o.app(p.ref);
    if (!app) throw new CommandEffectError("no-such-app", "no such service");
    if (p.deny.length > 0) throw new CommandEffectError("bad-list", "an egress approval only opens hosts");
    const undeclared = p.allow.filter((h) => !app.declared.includes(h));
    if (undeclared.length > 0) throw new CommandEffectError("undeclared-host", `not declared in the app's network.egress: ${undeclared.join(", ")}`);
    const list = accessListFromEgressHosts(sortEgressHosts(p.allow));
    await o.store.putList(p.ref, list, { issuedAt: cmd.issuedAt });
    o.onChange?.(p.ref);
    return { outcome: { ref: p.ref, hosts: p.allow.length } };
  };
}
