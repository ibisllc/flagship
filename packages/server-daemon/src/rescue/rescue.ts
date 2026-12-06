/**
 * Rescue session (docs/data-sovereignty.md): the owner's phone proves itself to its own box and takes a backup off it
 * with no call to `.com` or `.services`, over the local network (runtime.ts `refuseRescueOffLan`).
 *
 *   POST /api/rescue/hello    {clientNonce}                         -> the box's STK-signed hello (+ its hybrid half), without
 *                                                                     the server's name: the phone knows it and puts it back
 *   POST /api/rescue/session  {command, exchange}                   -> {token, expiresAt}
 *   POST /api/rescue/history  {exchange, after, sig}                -> a page of the accepted account history
 *   GET  /api/rescue/server                                         -> status and the apps, with their state
 *   POST /api/rescue/control  {command}                             -> start/stop/restart an app, restart/shut down
 *   ...  /api/rescue/archive/<route>                                -> the backup routes below
 *
 * The session is a `server.rescue` command (pq-suites.md §29.5, Q01 P29c) from a credential that holds `admin`, checked
 * by the box's command gate on its last confirmed head with NO fresh receipt (owner decision, 2026-12-05: rescue exists
 * for when `.com` is gone). Its payload names the hello it answers (`helloDigest`, the SHA-256 of the hello's canonical
 * bytes), the hello names a nonce this box issued a moment ago and this box's own certificate, so a command opens
 * exactly one session and cannot be replayed or relayed to another connection. Nothing here reads a clock or a record
 * from anywhere but this machine. Every open session is an Activity entry and an alert to the admin devices, so the
 * owner sees it at reconnect.
 *
 * The token it returns opens ONLY the routes listed in `ARCHIVE_ROUTES`: make a backup, watch it, download it, delete
 * it; plus the server's status and the offline controls. It is not a paired session, so it reaches no other screens
 * route, and it lives in memory (a restart ends it, and so does an hour).
 *
 * Offline control ("basic offline control", owner 2026-10-25): every action is its own `server.offline-control`
 * command from an admin credential, bound to this session's hello (`helloDigest`), run once by the gate. The token
 * alone starts nothing.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  RESCUE_HELLO_TTL_MS,
  rescueHelloCanonicalBytes,
  rescueHelloDigest,
  rescueHistoryBytes,
  signRescueHello,
  type Bytes,
  type Command,
  type RescueExchange,
} from "@flagship/protocol";
import type { AppRunState } from "../appStatus.js";
import { CommandEffectError, commandStatus, type CommandExecution } from "../commandRoute.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import { ARCHIVE_PATH } from "../serverArchive/service.js";

export const RESCUE_PATH = "/api/rescue";
export const RESCUE_SESSION_TTL_MS = 60 * 60_000;
export const RESCUE_ADMIN_COOLING_MS = 24 * 3600_000;
const HISTORY_PAGE = 64;
/** The offline actions of `server.offline-control` (pq-suites.md §29.5). */
export type OfflineControlAction = "app-start" | "app-stop" | "app-restart" | "server-restart" | "server-shutdown";

/**
 * Everything on the local network (and the relay) reaches the app as one loopback source, so there is no per-caller
 * limit to be had, and a shared cap would let a stranger's flood refuse the owner. So a hello holds nothing: the box
 * nonce is a MAC (under a key made at start) of the time and the phone's nonce, checked when the order comes back.
 * Only an owner-signed order that opened a session is remembered, so it cannot be replayed.
 */
const MAX_SESSIONS = 4;
const NOTE_REFUSALS_EVERY_MS = 10_000;
const NONCE_TIME_BYTES = 6;
const NONCE_FUTURE_SLACK_MS = 5_000;

/** The only backup routes a rescue token opens: method, rescue-relative path. */
const ARCHIVE_ROUTES: ReadonlySet<string> = new Set([
  "GET ",
  "POST start",
  "GET backup-file",
  "GET chunk",
  "GET bundle",
  "DELETE ",
]);

export interface RescueDeps {
  serverFqdn: string;
  /** Sign with the box's STK (the key the owner's phone derives for this server). */
  signAsBox: (msg: Bytes) => Bytes;
  /**
   * The STK's hybrid (Ed25519 + ML-DSA-65) signer, where this box holds an ML-DSA key (keyd). The
   * hello then carries `pqSignature` too, so a phone that holds the box's PQ binding and treats
   * it as strict can check the box post-quantum as well.
   */
  signHybridAsBox?: ((msg: Bytes) => Bytes) | null;
  /** SHA-256 of the leaf certificate this box is presenting, or null if it has none. */
  certSha256: () => string | null;
  /**
   * The box's command gate (`BoxCommandRouter.submit`): verifies a `server.rescue` or `server.offline-control` command
   * on the box's last confirmed head with no fresh receipt, and runs its executor (below) at most once.
   */
  submit: (command: unknown) => Promise<{ ok: true; alreadyDone: boolean; state: "done" | "failed"; reason?: string } | { ok: false; code: string; detail?: string }>;
  /**
   * When this box first saw a credential in its accepted head (`CredentialFirstSeen`). A signer first seen less than
   * `RESCUE_COOLING_MS` ago, or not seen at all, may not open a session: the account history carries no time a
   * credential became an admin, so a newly enrolled admin waits out its cooling on the box's own clock.
   */
  firstSeenAt?: ((credentialId: string) => number | null) | null;
  /** The accepted account history from entry `after` on (a page), for a phone whose copy lags the box head. */
  history?: ((after: number, limit: number) => { headVersion: number; after: number; entries: unknown[]; more: boolean } | null) | null;
  /** Whether `sig` is a signature by a credential of the box's head (any kind, unexpired) over `payload`. */
  verifyRequester?: ((payload: Bytes, sig: unknown) => boolean) | null;
  /** The backup routes (serverArchive.handle). */
  archive: {
    handle: (path: string, method: string, req: HttpRequest, ctx: { companion: boolean }) => Promise<HttpResponse | null>;
  } | null;
  /** What the owner may see once in: the apps this box runs. */
  apps: () => Array<{ serviceId: string; name: string }>;
  /** Each app's run state (appStatus.ts); absent: every app reads `unknown`. */
  appStates?: ((ids: readonly string[]) => Promise<Map<string, AppRunState>>) | null;
  /** A snapshot of the server for the status card (version, uptime, disk, certificate); never anything `.com` says. */
  status?: (() => Promise<Record<string, unknown>>) | null;
  /** The offline controls; absent: `/control` answers 503. */
  control?: OfflineControls | null;
  note?: (kind: string, detail: string, ok?: boolean) => void;
  /** A rescue session just opened: who, and the acting phone's own nonce. The daemon alerts the admin devices. */
  onExport?: (e: { stage: "rescue-opened"; by: string; ref: string }) => void;
  now?: () => number;
  random?: (n: number) => Buffer;
  log?: (m: string) => void;
}

export interface OfflineControls {
  /** Start, stop or restart one installed app. */
  app: (action: "app-start" | "app-stop" | "app-restart", serviceId: string) => Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Restart or power off the machine (called after the reply has gone out). */
  power: (mode: "restart" | "off") => Promise<void>;
}

/** The Activity line for each offline action, in the owner's words. */
const CONTROL_NOTES: Record<OfflineControlAction, { kind: string; detail: (target: string) => string }> = {
  "app-start": { kind: "server.offline.app-started", detail: (t) => `${t} was started from the owner's phone on the local network.` },
  "app-stop": { kind: "server.offline.app-stopped", detail: (t) => `${t} was stopped from the owner's phone on the local network.` },
  "app-restart": { kind: "server.offline.app-restarted", detail: (t) => `${t} was restarted from the owner's phone on the local network.` },
  "server-restart": { kind: "server.offline.restart", detail: () => "The server was restarted from the owner's phone on the local network." },
  "server-shutdown": { kind: "server.offline.shutdown", detail: () => "The server was shut down from the owner's phone on the local network." },
};


const J = { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" } as const;
const json = (status: number, body: unknown): HttpResponse => ({ status, headers: { ...J }, body: JSON.stringify(body) });
const err = (status: number, error: string, code?: string): HttpResponse => json(status, { error, ...(code ? { code } : {}) });
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

export function isRescuePath(path: string): boolean {
  const p = path.split("?")[0]!;
  return p === RESCUE_PATH || p.startsWith(`${RESCUE_PATH}/`);
}

export function buildRescue(deps: RescueDeps) {
  const now = deps.now ?? (() => Date.now());
  const random = deps.random ?? ((n: number) => randomBytes(n));
  const log = deps.log ?? (() => {});
  const note = (kind: string, detail: string, ok = true) => {
    try {
      deps.note?.(kind, detail, ok);
    } catch {
      /* the activity log never fails a request */
    }
  };

  const nonceKey = random(32);
  const nonceMac = (clientNonce: string, issuedAt: number, time: Buffer): Buffer =>
    createHmac("sha256", nonceKey)
      .update(`flagship/rescue-box-nonce/v1|${deps.serverFqdn}|${clientNonce}|${issuedAt}|`)
      .update(time)
      .digest()
      .subarray(0, 16 - NONCE_TIME_BYTES);
  const issueNonce = (clientNonce: string, issuedAt: number): string => {
    const time = Buffer.alloc(NONCE_TIME_BYTES);
    time.writeUIntBE(issuedAt, 0, NONCE_TIME_BYTES);
    return Buffer.concat([time, nonceMac(clientNonce, issuedAt, time)]).toString("hex");
  };
  /** When this box issued `boxNonce` for `clientNonce`, or null if it never did. */
  const issuedAtOf = (boxNonce: string, clientNonce: string): number | null => {
    const raw = Buffer.from(boxNonce, "hex");
    if (raw.length !== 16) return null;
    const time = raw.subarray(0, NONCE_TIME_BYTES);
    const at = time.readUIntBE(0, NONCE_TIME_BYTES);
    return timingSafeEqual(raw.subarray(NONCE_TIME_BYTES), nonceMac(clientNonce, at, time)) ? at : null;
  };
  /** Box nonces whose order opened a session, until they would be too old anyway. */
  const spentNonces = new Map<string, number>();
  /** sha256(token) -> expiry, the credential that opened it, and the hello it answered (what offline commands name). */
  const sessions = new Map<string, { exp: number; signer: string; sessionNonce: string; helloDigest: string }>();
  /** Hellos whose command is at the gate right now, by digest: the executor reads the exchange it answers from here. */
  const pending = new Map<string, { exchange: RescueExchange }>();
  /** What the executor opened, by hello digest, for the handler that submitted the command to collect. */
  const opened = new Map<string, { token: string; expiresAt: number }>();
  let lastRefusalNote = -Infinity;

  const sweep = () => {
    const t = now();
    for (const [k, at] of spentNonces) if (t - at > RESCUE_HELLO_TTL_MS) spentNonces.delete(k);
    for (const [k, v] of sessions) if (v.exp <= t) sessions.delete(k);
  };

  function hello(req: HttpRequest): HttpResponse {
    let b: { clientNonce?: unknown };
    try {
      b = JSON.parse(req.body.toString("utf8")) as typeof b;
    } catch {
      return err(400, "invalid json");
    }
    if (typeof b.clientNonce !== "string" || !/^[0-9a-f]{32}$/.test(b.clientNonce)) return err(400, "clientNonce must be 16 bytes of lowercase hex");
    const cert = deps.certSha256();
    if (!cert) return err(503, "this server has no certificate yet", "no-certificate");
    const issuedAt = now();
    const h: RescueExchange = { serverDomain: deps.serverFqdn, clientNonce: b.clientNonce, boxNonce: issueNonce(b.clientNonce, issuedAt), certSha256: cert, issuedAt };
    let pqSignature: { suite: string; signature: string } | undefined;
    if (deps.signHybridAsBox) {
      try {
        pqSignature = { suite: "hybrid-ed25519-mldsa65/v1", signature: Buffer.from(deps.signHybridAsBox(rescueHelloCanonicalBytes(h))).toString("hex") };
      } catch (e) {
        log(`[rescue] the hello's hybrid half couldn't be signed: ${(e as Error).message}`);
      }
    }
    // The name stays out of the body: a stranger on the LAN must not learn whose server this is.
    const { serverDomain: _name, ...body } = h;
    return json(200, { hello: body, signatureHex: Buffer.from(signRescueHello(h, deps.signAsBox)).toString("hex"), ...(pqSignature ? { pqSignature } : {}) });
  }

  function refuse(why: string, status = 403, code = "rescue-refused", reason?: string): HttpResponse {
    if (now() - lastRefusalNote >= NOTE_REFUSALS_EVERY_MS) {
      lastRefusalNote = now();
      note("server.rescue.refused", `A rescue session was refused: ${why}.`, false);
    }
    return json(status, { error: `the rescue session was refused: ${why}`, code, ...(reason ? { reason } : {}) });
  }

  /** The HTTP answer for a command the gate refused: its own status for the code, and the code itself. */
  function gateRefusal(what: "session" | "control", r: { code: string; detail?: string }): HttpResponse {
    const status = commandStatus({ ok: false, code: r.code });
    if (what === "session") return refuse(`the command was refused (${r.code})`, status, "rescue-refused", r.code);
    return refuseControl(`the command was refused (${r.code})`, status, r.code);
  }

  /** `POST /api/rescue/session`: the owner's `server.rescue` command and the hello exchange it answers. */
  async function session(req: HttpRequest): Promise<HttpResponse> {
    let b: { command?: unknown; exchange?: unknown };
    try {
      b = JSON.parse(req.body.toString("utf8")) as typeof b;
    } catch {
      return err(400, "invalid json");
    }
    const cmd = b.command as { op?: unknown; payload?: { helloDigest?: unknown } } | undefined;
    const x = b.exchange as { clientNonce?: unknown; boxNonce?: unknown; issuedAt?: unknown } | undefined;
    if (!cmd || typeof cmd !== "object" || cmd.op !== "server.rescue" || !x || typeof x.clientNonce !== "string" || typeof x.boxNonce !== "string" || typeof x.issuedAt !== "number") {
      return refuse("malformed order", 400);
    }
    const issuedAt = /^[0-9a-f]{32}$/.test(x.clientNonce) && /^[0-9a-f]{32}$/.test(x.boxNonce) ? issuedAtOf(x.boxNonce, x.clientNonce) : null;
    if (issuedAt === null) return refuse("not a nonce this server issued for this hello");
    if (issuedAt > now() + NONCE_FUTURE_SLACK_MS || now() - issuedAt > RESCUE_HELLO_TTL_MS) return refuse("the hello is too old");
    if (spentNonces.has(x.boxNonce)) return refuse("already used nonce");
    const cert = deps.certSha256();
    if (!cert) return refuse("another certificate");
    if (!Number.isSafeInteger(x.issuedAt) || Math.abs(now() - x.issuedAt) > RESCUE_HELLO_TTL_MS) return refuse("stale");
    const exchange: RescueExchange = { serverDomain: deps.serverFqdn, clientNonce: x.clientNonce, boxNonce: x.boxNonce, certSha256: cert, issuedAt: x.issuedAt };
    const digest = rescueHelloDigest(exchange);
    if (cmd.payload?.helloDigest !== digest) return refuse("the command names another hello, connection or certificate");
    if (pending.has(digest)) return refuse("that hello is already being answered", 409, "rescue-refused");
    pending.set(digest, { exchange });
    let res;
    try {
      res = await deps.submit(b.command);
    } finally {
      pending.delete(digest);
    }
    if (!res.ok) return gateRefusal("session", res);
    const got = opened.get(digest);
    opened.delete(digest);
    if (res.state !== "done" || !got) return refuse(res.alreadyDone ? "that command already ran" : (res.reason ?? "the session was not opened"), 409);
    return json(200, got);
  }

  /** The executor of `server.rescue`: opens the one session the verified command asks for. */
  async function executeRescue(cmd: Command): Promise<CommandExecution> {
    const digest = String(cmd.payload.helloDigest);
    const p = pending.get(digest);
    if (!p) throw new CommandEffectError("rescue-refused", "no hello of this server is waiting for that command");
    const { exchange } = p;
    if (deps.firstSeenAt) {
      const first = deps.firstSeenAt(cmd.signer);
      if (first === null || now() - first < RESCUE_ADMIN_COOLING_MS) {
        throw new CommandEffectError("admin-cooling", "this admin device was added to the account too recently to open a rescue session on this server");
      }
    }
    if (spentNonces.has(exchange.boxNonce)) throw new CommandEffectError("rescue-refused", "already used nonce");
    if (sessions.size >= MAX_SESSIONS) {
      const oldest = [...sessions.entries()].sort((a, c) => a[1].exp - c[1].exp)[0];
      if (oldest) sessions.delete(oldest[0]);
    }
    spentNonces.set(exchange.boxNonce, issuedAtOf(exchange.boxNonce, exchange.clientNonce) ?? now());
    const token = random(32).toString("hex");
    const expiresAt = now() + RESCUE_SESSION_TTL_MS;
    sessions.set(sha(token), { exp: expiresAt, signer: cmd.signer, sessionNonce: exchange.boxNonce, helloDigest: digest });
    opened.set(digest, { token, expiresAt });
    const who = `admin device ${cmd.signer.slice(0, 8)}`;
    note("server.rescue.opened", `A rescue session was opened with ${who}: it can make and download a backup of this server.`);
    try {
      deps.onExport?.({ stage: "rescue-opened", by: who, ref: exchange.clientNonce });
    } catch {
      /* an alert never fails a rescue */
    }
    log("[rescue] session opened");
    return { outcome: { opened: true, expiresAt } };
  }

  /** `POST /api/rescue/control`: one `server.offline-control` command on an open session. */
  async function control(req: HttpRequest, row: { signer: string; sessionNonce: string; helloDigest: string }): Promise<HttpResponse> {
    if (!deps.control) return err(503, "this server can't be controlled offline", "offline-control-unavailable");
    let b: { command?: unknown };
    try {
      b = JSON.parse(req.body.toString("utf8")) as typeof b;
    } catch {
      return err(400, "invalid json");
    }
    const cmd = b.command as { op?: unknown; payload?: { helloDigest?: unknown; action?: unknown } } | undefined;
    if (!cmd || typeof cmd !== "object" || cmd.op !== "server.offline-control") return refuseControl("malformed order", 400);
    if (cmd.payload?.helloDigest !== row.helloDigest) return refuseControl("signed for another session");
    const res = await deps.submit(b.command);
    if (!res.ok) {
      // An executor's own refusal (`CommandEffectError`) keeps the codes the phone already reads.
      if (res.code === "no-such-app") return err(404, "that app isn't on this server", "no-such-app");
      if (res.code === "app-control-failed") return err(409, res.detail ?? "the app couldn't be controlled", "app-control-failed");
      if (res.code === "offline-order-refused") return refuseControl(res.detail ?? "that order is for another server", 409);
      return gateRefusal("control", res);
    }
    if (res.alreadyDone) return refuseControl("already used");
    if (res.state !== "done") {
      const why = res.reason ?? "the order did not run";
      return /no-such-app/.test(why) ? err(404, "that app isn't on this server", "no-such-app") : err(409, why, "app-control-failed");
    }
    const action = cmd.payload.action as OfflineControlAction;
    return action === "server-restart" || action === "server-shutdown" ? json(202, { ok: true, action }) : json(200, { ok: true, action });
  }

  /** The executor of `server.offline-control`. */
  async function executeControl(cmd: Command): Promise<CommandExecution> {
    const controls = deps.control;
    if (!controls) throw new CommandEffectError("offline-control-unavailable", "this server can't be controlled offline");
    const action = cmd.payload.action as OfflineControlAction;
    const target = String(cmd.payload.target);
    const n = CONTROL_NOTES[action];
    if (action === "server-restart" || action === "server-shutdown") {
      if (target !== deps.serverFqdn) throw new CommandEffectError("offline-order-refused", "that order is for another server");
      note(n.kind, n.detail(target));
      const mode = action === "server-restart" ? "restart" : "off";
      // The reply goes out first; the machine goes down a moment later, once "done" is on disk.
      return {
        outcome: { action },
        afterRecorded: () => void setTimeout(() => void controls.power(mode).catch((e) => log(`[rescue] ${mode} failed: ${(e as Error).message}`)), 500).unref?.(),
      };
    }
    const app = deps.apps().find((a) => a.serviceId === target);
    if (!app) throw new CommandEffectError("no-such-app", "that app isn't on this server");
    const r = await controls.app(action, target);
    if (!r.ok) throw new CommandEffectError("app-control-failed", `${app.name} couldn't be ${action === "app-stop" ? "stopped" : action === "app-start" ? "started" : "restarted"}: ${r.reason}`);
    note(n.kind, n.detail(app.name));
    return { outcome: { action, serviceId: target } };
  }

  function refuseControl(why: string, status = 403, reason?: string): HttpResponse {
    if (now() - lastRefusalNote >= NOTE_REFUSALS_EVERY_MS) {
      lastRefusalNote = now();
      note("server.offline.refused", `An offline order was refused: ${why}.`, false);
    }
    return json(status, { error: `the order was refused: ${why}`, code: "offline-order-refused", ...(reason ? { reason } : {}) });
  }

  /**
   * `POST /api/rescue/history {exchange, after, sig}`: a page of the box's accepted account history, for a phone whose
   * copy lags the box head (it would meet `signer-stale-state` otherwise). It is asked BEFORE a session exists, so it
   * answers only a credential of the account: `sig` is that credential's signature over
   * `flagship/rescue-history/v1|<helloDigest>|<after>`, bound to a hello this box issued a moment ago (not spent: the
   * same hello still opens the session). A stranger on the network gets nothing about the account.
   */
  function history(req: HttpRequest): HttpResponse {
    if (!deps.history || !deps.verifyRequester) return err(503, "this server holds no account history", "history-unavailable");
    let b: { exchange?: { clientNonce?: unknown; boxNonce?: unknown; issuedAt?: unknown }; after?: unknown; sig?: unknown };
    try {
      b = JSON.parse(req.body.toString("utf8")) as typeof b;
    } catch {
      return err(400, "invalid json");
    }
    const x = b.exchange;
    if (!x || typeof x.clientNonce !== "string" || typeof x.boxNonce !== "string" || typeof x.issuedAt !== "number") return refuse("malformed request", 400);
    if (typeof b.after !== "number" || !Number.isSafeInteger(b.after) || b.after < 0) return refuse("after must be a whole number", 400);
    const issuedAt = /^[0-9a-f]{32}$/.test(x.clientNonce) && /^[0-9a-f]{32}$/.test(x.boxNonce) ? issuedAtOf(x.boxNonce, x.clientNonce) : null;
    if (issuedAt === null) return refuse("not a nonce this server issued for this hello");
    if (issuedAt > now() + NONCE_FUTURE_SLACK_MS || now() - issuedAt > RESCUE_HELLO_TTL_MS) return refuse("the hello is too old");
    const cert = deps.certSha256();
    if (!cert) return refuse("another certificate");
    if (!Number.isSafeInteger(x.issuedAt) || Math.abs(now() - x.issuedAt) > RESCUE_HELLO_TTL_MS) return refuse("stale");
    const digest = rescueHelloDigest({ serverDomain: deps.serverFqdn, clientNonce: x.clientNonce, boxNonce: x.boxNonce, certSha256: cert, issuedAt: x.issuedAt });
    let ok = false;
    try {
      ok = deps.verifyRequester(rescueHistoryBytes(digest, b.after), b.sig);
    } catch {
      ok = false;
    }
    if (!ok) return refuse("the request is not signed by a device of this account", 403, "rescue-refused", "signer-unknown");
    const page = deps.history(b.after, HISTORY_PAGE);
    return page ? json(200, page) : err(503, "this server holds no account history", "history-unavailable");
  }

  function tokenOf(req: HttpRequest): string | null {
    const h = req.headers["x-flagship-rescue"] ?? req.headers["X-Flagship-Rescue"];
    return typeof h === "string" && /^[0-9a-f]{64}$/.test(h) ? h : null;
  }

  function authed(req: HttpRequest): { signer: string; sessionNonce: string; helloDigest: string; exp: number } | null {
    const t = tokenOf(req);
    if (!t) return null;
    const row = sessions.get(sha(t));
    // The map is keyed by a hash of the token, so the lookup leaks nothing a guess could use.
    return row !== undefined && row.exp > now() ? row : null;
  }

  async function server(row: { exp: number; sessionNonce: string }): Promise<HttpResponse> {
    const apps = deps.apps();
    let states: Map<string, AppRunState> | null = null;
    try {
      states = deps.appStates ? await deps.appStates(apps.map((a) => a.serviceId)) : null;
    } catch {
      states = null;
    }
    let status: Record<string, unknown> = {};
    try {
      status = deps.status ? await deps.status() : {};
    } catch {
      status = {};
    }
    return json(200, {
      serverDomain: deps.serverFqdn,
      apps: apps.map((a) => ({ ...a, state: states?.get(a.serviceId) ?? "unknown" })),
      status,
      controls: deps.control ? ["app-start", "app-stop", "app-restart", "server-restart", "server-shutdown"] : [],
      sessionNonce: row.sessionNonce,
      sessionEndsAt: row.exp,
    });
  }

  return {
    /** Mount this OUTSIDE the paired-session gate. null: not a rescue path. */
    async handle(req: HttpRequest): Promise<HttpResponse | null> {
      if (!isRescuePath(req.path)) return null;
      sweep();
      const path = req.path.split("?")[0]!;
      const method = req.method.toUpperCase();
      const rest = path.slice(RESCUE_PATH.length).replace(/^\//, "");
      if (method === "POST" && rest === "hello") return hello(req);
      if (method === "POST" && rest === "session") return session(req);
      if (method === "POST" && rest === "history") return history(req);
      const row = authed(req);
      if (!row) return err(401, "open a rescue session first", "rescue-session-required");
      if (method === "GET" && rest === "server") return server(row);
      if (method === "POST" && rest === "control") return control(req, row);
      if (rest === "archive" || rest.startsWith("archive/")) {
        const sub = rest === "archive" ? "" : rest.slice("archive/".length);
        if (!ARCHIVE_ROUTES.has(`${method} ${sub}`)) return err(404, "that is not a rescue route", "not-a-rescue-route");
        if (!deps.archive) return err(503, "backups aren't available on this server");
        const target = sub === "" ? ARCHIVE_PATH : `${ARCHIVE_PATH}/${sub}`;
        const query = req.path.includes("?") ? req.path.slice(req.path.indexOf("?")) : "";
        const r = await deps.archive.handle(target, method, { ...req, path: target + query }, { companion: false });
        return r ?? err(404, "not found");
      }
      return err(404, "not found");
    },
    /** Register these with the command router: `server.rescue` and `server.offline-control`. */
    executeRescue,
    executeControl,
    /** For tests and the heartbeat: how many sessions are open. */
    openSessions: (): number => {
      sweep();
      return sessions.size;
    },
  };
}

export type Rescue = ReturnType<typeof buildRescue>;
