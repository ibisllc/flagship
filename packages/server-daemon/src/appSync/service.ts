/**
 * Live app sync on one server (docs/app-sync-and-failover.md): the owner's order, the role machine (manager.ts), the
 * Postgres work (postgresOps.ts), the replication tunnel (tunnel.ts) and the files mirror (filesMirror.ts), behind:
 *
 *   POST /api/screens/app-sync/order          owner session: the signed flagship/app-sync/v1 order
 *   GET  /api/screens/app-sync/status[/<id>]   owner session: each synced app's role, primary, term, lag, last error
 *   POST /api/app-sync/peer/<state|pair|files|tar>   another server of the account, with a hello signed by its key
 *   GET  /api/app-sync/stream (WebSocket)      a standby's replication connection
 *
 * A peer call is admitted only when the hello names this server, comes from a server of the same account whose key
 * `.com`'s directory holds, is fresh, works under the same order this server holds, and that order names both. Only a
 * primary answers pair, files, tar and stream.
 */
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { join } from "node:path";
import {
  ed,
  parseAppSyncOrder,
  parseServiceId,
  verifyAppSyncOrder,
  type AppSyncOrder,
  type Bytes,
} from "@flagship/protocol";
import { authorizeSensitiveOrder } from "../adminAuthorityLocal.js";
import { sameAccount } from "../appCopy/wire.js";
import { exec, execToFile } from "../appCopy/ops.js";
import { writeFileDurable } from "../durableFile.js";
import type { SensitiveAuthority } from "../egress/approvals.js";
import type { HttpRequest, HttpResponse, UpgradeRequest } from "../runtime.js";
import type { AppDataCredentials } from "../dataLayer/provisioner.js";
import { createSyncManager, type AppSyncState, type PeerView, type SyncOps } from "./manager.js";
import { createPgSyncOps, parsePairInfo, type LocalStore, type PairInfo, type StandbyGrant } from "./postgresOps.js";
import { afterRound, archiveArgs, manifestArgs, parseManifest, parseManifestJson, parsePathsBody, pathsBody, planRound, removeArgs, unpackArgs, type FilesManifest } from "./filesMirror.js";
import { acceptStreamUpgrade, openStreamListener } from "./tunnel.js";
import { APP_SYNC_PEER_PREFIX, APP_SYNC_STREAM_PATH, HELLO_MAX_SKEW_MS, helloBytes, parseHello, replicationRoleFor, replicationSlotFor, type HelloChannel, type SyncHello } from "./wire.js";

export const APP_SYNC_SCREENS_PREFIX = "/api/screens/app-sync";
export const TICK_MS = 20_000;
export const FILES_EVERY_MS = 60_000;

export interface AppSyncServiceOptions extends SensitiveAuthority {
  self: string;
  dataDir: string;
  /** The relay name an app is served under (`<slug>.<user>.<apex>`) and whether this server holds it. */
  holdsRoute(serviceId: string): boolean;
  signAsBox(msg: Uint8Array): Uint8Array | Promise<Uint8Array>;
  resolveCallerKey(serverId: string): Promise<Bytes | null>;
  fetch(url: string, init: { method: string; headers: Record<string, string>; body?: string | Uint8Array }): Promise<Response>;
  /** The app's own instance; null when it has none (then it can't sync). */
  instance(serviceId: string): Promise<{ key: string; adminPassword: string; diskBytes: number; host: string; port: number } | null>;
  /** Make sure the app's own instance exists here (a standby's, before its first clone). */
  ensureInstance(serviceId: string): Promise<void>;
  credentials(serviceId: string): AppDataCredentials | null;
  installed(serviceId: string): boolean;
  stopApp(serviceId: string): Promise<void>;
  startApp(serviceId: string): Promise<void>;
  /** The apps network and its gateway address (where a standby's listener binds); null while the gateway is down. */
  network: string;
  gateway(): string | null;
  /** A fixed port per app for the standby's listener, so the instance's primary_conninfo stays valid. */
  portFor(key: string): Promise<number>;
  /** The account's plan tier: free, hobby (Pro), maker (Pro Max), business (an org's server); null when unknown. */
  tier(): "free" | "hobby" | "maker" | "business" | null;
  note(kind: string, detail: string, opts: { ok?: boolean }): void;
  cmd: import("../serviceRunner.js").CommandRunner;
  log?: (m: string) => void;
  now?: () => number;
}

interface Persisted {
  states: Record<string, AppSyncState>;
  /** Primary: one grant per standby (role, slot, password). */
  grants: Record<string, Record<string, StandbyGrant>>;
  /** Standby: what the primary handed it at pairing. */
  pairs: Record<string, PairInfo>;
}

const J = { "content-type": "application/json" } as const;
const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
const keyOf = (s: string) => createHash("sha256").update(s).digest("hex");
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function buildAppSyncService(opts: AppSyncServiceOptions) {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? ((m: string) => console.log(m));
  const dir = join(opts.dataDir, "data", "app-sync");
  const statePath = join(dir, "state.json");
  const appliedPath = (serviceId: string) => join(dir, `files-${keyOf(serviceId).slice(0, 24)}.json`);
  const pg = createPgSyncOps({ cmd: opts.cmd, network: opts.network });
  let persisted: Persisted = { states: {}, grants: {}, pairs: {} };
  const listeners = new Map<string, { port: number; close(): Promise<void> }>();
  const lastFiles = new Map<string, number>();
  let timer: ReturnType<typeof setInterval> | null = null;
  let ticking = false;

  const save = async () => {
    persisted.states = Object.fromEntries(manager.states);
    await writeFileDurable(statePath, `${JSON.stringify(persisted)}\n`, 0o600);
  };

  async function hello(to: string, s: AppSyncState, channel: HelloChannel, digest?: string): Promise<{ hello: SyncHello; signature: string }> {
    const h: SyncHello = { from: opts.self, to, serviceId: s.serviceId, channel, orderIssuedAt: s.order.issuedAt, term: s.term, ...(digest ? { digest } : {}), issuedAt: now() };
    return { hello: h, signature: toHex(await opts.signAsBox(helloBytes(h))) };
  }

  async function peerCall(to: string, s: AppSyncState, channel: Exclude<HelloChannel, "stream">, extra: Record<string, unknown> = {}, digest?: string): Promise<Response> {
    const body = JSON.stringify({ ...(await hello(to, s, channel, digest)), ...extra });
    return opts.fetch(`https://${to}${APP_SYNC_PEER_PREFIX}/${channel}`, { method: "POST", headers: J, body });
  }

  /** The stores of the app on this server, by their names and passwords here. */
  function localStores(serviceId: string): Record<string, LocalStore> | null {
    const pgs = opts.credentials(serviceId)?.postgres;
    if (!pgs) return null;
    const out: Record<string, LocalStore> = {};
    for (const [name, st] of Object.entries(pgs)) {
      if (st.profile !== "dedicated") return null;
      const pw = decodeURIComponent(new URL(st.url).password);
      out[name] = { db: st.database, role: st.role, password: pw };
    }
    return out;
  }

  const filesVolume = (serviceId: string) => opts.credentials(serviceId)?.files?.volume ?? null;

  async function grantsFor(s: AppSyncState): Promise<StandbyGrant[]> {
    const g = (persisted.grants[s.serviceId] ??= {});
    for (const server of s.order.servers) {
      if (server === opts.self || g[server]) continue;
      g[server] = { role: replicationRoleFor(server, keyOf), slot: replicationSlotFor(server, keyOf), password: randomBytes(24).toString("base64url") };
    }
    for (const server of Object.keys(g)) if (!s.order.servers.includes(server)) delete g[server];
    await save();
    return Object.values(g);
  }

  async function ensureListener(serviceId: string, primary: string, s: AppSyncState): Promise<{ host: string; port: number }> {
    const inst = await opts.instance(serviceId);
    if (!inst) throw new Error("this server has no database instance for the app");
    const host = opts.gateway();
    if (!host) throw new Error("the apps network gateway isn't running yet");
    const port = await opts.portFor(`sync:${inst.key}`);
    const cur = listeners.get(serviceId);
    if (cur && cur.port === port) return { host, port };
    await cur?.close();
    const l = await openStreamListener({
      url: `wss://${primary}${APP_SYNC_STREAM_PATH}`,
      host,
      port,
      hello: () => hello(primary, s, "stream"),
      log,
    });
    listeners.set(serviceId, l);
    return { host, port: l.port };
  }

  const ops: SyncOps = {
    holdsRoute: (id) => opts.holdsRoute(id),
    async peerState(server, serviceId, s) {
      try {
        const r = await peerCall(server, s, "state");
        if (!r.ok) return null;
        const v = (await r.json()) as Partial<PeerView>;
        if (typeof v.term !== "number" || typeof v.role !== "string") return null;
        return { server, role: v.role as PeerView["role"], term: v.term };
      } catch {
        return null;
      }
    },
    async preparePrimary(serviceId) {
      const s = manager.states.get(serviceId)!;
      const inst = await opts.instance(serviceId);
      if (!inst) throw new Error("This app keeps its data in the server's shared database: give it its own database first.");
      await pg.preparePrimary(inst.key, inst.adminPassword, await grantsFor(s), Math.max(64, Math.floor(inst.diskBytes / 4 / 1024 / 1024)));
    },
    async cloneFrom(primary, serviceId, s) {
      await opts.ensureInstance(serviceId);
      const r = await peerCall(primary, s, "pair");
      if (!r.ok) throw new Error(`the primary refused pairing (${r.status}): ${(await r.text()).slice(0, 200)}`);
      const pair = parsePairInfo(await r.json());
      if (!pair) throw new Error("the primary's pairing could not be read");
      persisted.pairs[serviceId] = pair;
      await save();
      const inst = await opts.instance(serviceId);
      if (!inst) throw new Error("this server has no database instance for the app");
      const at = await ensureListener(serviceId, primary, s);
      await pg.cloneFrom(inst.key, pair, at.host, at.port);
      await rm(appliedPath(serviceId), { force: true });
    },
    async keepStreaming(primary, serviceId, s) {
      // The app never runs on a standby: its database is read-only here.
      await opts.stopApp(serviceId).catch(() => {});
      await ensureListener(serviceId, primary, s);
      if (now() - (lastFiles.get(serviceId) ?? 0) >= FILES_EVERY_MS) {
        lastFiles.set(serviceId, now());
        await mirrorFiles(primary, s).catch((e: Error) => log(`[app-sync] ${serviceId} files: ${e.message}`));
      }
    },
    async promote(serviceId) {
      const pair = persisted.pairs[serviceId];
      const inst = await opts.instance(serviceId);
      const stores = localStores(serviceId);
      if (!pair || !inst || !stores) throw new Error("this copy can't take over: it was never paired with a primary");
      await pg.promote(inst.key, pair, { stores, adminPassword: inst.adminPassword });
      await listeners.get(serviceId)?.close();
      listeners.delete(serviceId);
      delete persisted.pairs[serviceId];
      await save();
    },
    async demote(serviceId, term) {
      const inst = await opts.instance(serviceId);
      if (inst) await pg.demote(inst.key, term);
    },
    startApp: (id) => opts.startApp(id),
    stopApp: (id) => opts.stopApp(id),
    async planAllows(serviceId) {
      const t = opts.tier();
      if (t === null) return null;
      if (t === "free") return false;
      if (t === "hobby") {
        const others = [...manager.states.values()].filter((x) => x.serviceId !== serviceId && x.order.enabled && x.role !== "off");
        return others.length === 0;
      }
      return true;
    },
    save: async () => save(),
    event(serviceId, kind, detail) {
      opts.note(`app.sync.${kind}`, `${serviceId}: ${detail}`, { ok: kind !== "demoted" });
    },
    log,
  };

  const manager = createSyncManager({ self: opts.self, ops, now });

  async function mirrorFiles(primary: string, s: AppSyncState): Promise<void> {
    const volume = filesVolume(s.serviceId);
    if (!volume) return;
    const r = await peerCall(primary, s, "files");
    if (!r.ok) throw new Error(`manifest refused (${r.status})`);
    const remote = parseManifestJson(await r.json());
    if (!remote) throw new Error("the primary's files manifest could not be read");
    let applied: FilesManifest = {};
    try {
      applied = parseManifestJson(JSON.parse(await readFile(appliedPath(s.serviceId), "utf8"))) ?? {};
    } catch {
      applied = {};
    }
    const plan = planRound(applied, remote);
    if (plan.fetch.length > 0) {
      const body = pathsBody(plan.fetch);
      const digest = createHash("sha256").update(body).digest("hex");
      const t = await peerCall(primary, s, "tar", { paths: body.toString("base64") }, digest);
      if (!t.ok) throw new Error(`archive refused (${t.status})`);
      const tmp = join(dir, `in-${keyOf(s.serviceId).slice(0, 12)}.tar`);
      if (!t.body) throw new Error("the archive came back empty");
      await pipeline(Readable.fromWeb(t.body as never), createWriteStream(tmp, { mode: 0o600 }));
      try {
        await exec("docker", unpackArgs(volume), { stdinFrom: tmp });
      } finally {
        await rm(tmp, { force: true });
      }
    }
    if (plan.remove.length > 0) {
      const tmp = join(dir, `rm-${keyOf(s.serviceId).slice(0, 12)}.lst`);
      await writeFile(tmp, pathsBody(plan.remove), { mode: 0o600 });
      try {
        await exec("docker", removeArgs(volume), { stdinFrom: tmp });
      } finally {
        await rm(tmp, { force: true });
      }
    }
    await writeFileDurable(appliedPath(s.serviceId), JSON.stringify(afterRound(applied, remote, plan.fetch, plan.remove)), 0o600);
  }

  /** Admit a peer's hello: same account, directory-held key, fresh, same order, both named. */
  async function admit(raw: unknown, channel: HelloChannel, signatureHex: unknown): Promise<{ ok: true; h: SyncHello; s: AppSyncState } | { ok: false; status: number; reason: string }> {
    const h = parseHello(raw);
    if (!h || h.channel !== channel || typeof signatureHex !== "string" || !/^[0-9a-f]{128}$/i.test(signatureHex)) return { ok: false, status: 400, reason: "bad hello" };
    if (h.to !== opts.self) return { ok: false, status: 403, reason: "the hello names another server" };
    if (!sameAccount(h.from, opts.self)) return { ok: false, status: 403, reason: "not one of this account's servers" };
    if (Math.abs(now() - h.issuedAt) > HELLO_MAX_SKEW_MS) return { ok: false, status: 403, reason: "stale hello" };
    const s = manager.states.get(h.serviceId);
    if (!s || !s.order.enabled) return { ok: false, status: 404, reason: "this server doesn't sync that app" };
    if (s.order.issuedAt !== h.orderIssuedAt) return { ok: false, status: 409, reason: "the two servers hold different sync orders: send the order to both again" };
    if (!s.order.servers.includes(h.from) || !s.order.servers.includes(opts.self)) return { ok: false, status: 403, reason: "the order doesn't name both servers" };
    const key = await opts.resolveCallerKey(h.from);
    if (!key) return { ok: false, status: 403, reason: "unknown caller" };
    let ok = false;
    try {
      ok = ed.verify(Buffer.from(signatureHex, "hex"), helloBytes(h), key);
    } catch {
      ok = false;
    }
    if (!ok) return { ok: false, status: 403, reason: "invalid signature" };
    if (channel !== "state" && s.role !== "primary") return { ok: false, status: 409, reason: "this server isn't the app's primary" };
    return { ok: true, h, s };
  }

  async function peerHandle(req: HttpRequest): Promise<HttpResponse | null> {
    if (!req.path.startsWith(`${APP_SYNC_PEER_PREFIX}/`)) return null;
    if (req.method !== "POST") return json(405, { error: "method not allowed" });
    const channel = req.path.slice(APP_SYNC_PEER_PREFIX.length + 1) as HelloChannel;
    if (!["state", "pair", "files", "tar"].includes(channel)) return json(404, { error: "not found" });
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return json(400, { error: "bad body" });
    }
    const a = await admit(body.hello, channel, body.signature);
    if (!a.ok) return json(a.status, { error: a.reason });
    const { s, h } = a;
    if (channel === "state") return json(200, manager.view(s.serviceId));
    if (channel === "pair") {
      const inst = await opts.instance(s.serviceId);
      const grant = persisted.grants[s.serviceId]?.[h.from];
      const stores = localStores(s.serviceId);
      if (!inst || !grant || !stores) return json(409, { error: "the primary isn't ready to pair yet: try again shortly" });
      const out: PairInfo = { ...grant, adminPassword: inst.adminPassword, stores: Object.fromEntries(Object.entries(stores).map(([n, st]) => [n, { db: st.db, role: st.role }])) };
      return json(200, out);
    }
    const volume = filesVolume(s.serviceId);
    if (!volume) return json(404, { error: "the app has no files folder" });
    if (channel === "files") {
      const out = await exec("docker", manifestArgs(volume), {});
      return json(200, parseManifest(out));
    }
    // tar: the paths the standby asked for, bound to its hello by their digest.
    const raw = typeof body.paths === "string" ? Buffer.from(body.paths, "base64") : null;
    const paths = raw ? parsePathsBody(raw) : null;
    if (!raw || !paths || createHash("sha256").update(raw).digest("hex") !== h.digest) return json(400, { error: "the paths don't match the hello" });
    await mkdir(dir, { recursive: true });
    const lst = join(dir, `out-${randomBytes(6).toString("hex")}.lst`);
    const tar = `${lst}.tar`;
    await writeFile(lst, raw, { mode: 0o600 });
    try {
      await execToFile("docker", archiveArgs(volume), tar, undefined, lst);
    } catch (e) {
      await rm(tar, { force: true });
      throw e;
    } finally {
      await rm(lst, { force: true });
    }
    const length = (await stat(tar)).size;
    return {
      status: 200,
      headers: { "content-type": "application/x-tar" },
      body: "",
      stream: {
        length,
        open: () => {
          const r = createReadStream(tar);
          r.on("close", () => void rm(tar, { force: true }));
          return r;
        },
      },
    };
  }

  function upgrade(req: UpgradeRequest): boolean {
    return acceptStreamUpgrade(req, {
      verify: async (h, sig) => {
        const a = await admit(h, "stream", sig);
        if (!a.ok) return { ok: false, status: a.status, reason: a.reason };
        const inst = await opts.instance(a.s.serviceId);
        if (!inst) return { ok: false, status: 409, reason: "no database instance" };
        return { ok: true, host: inst.host, port: inst.port };
      },
      log,
    });
  }

  /** Owner session (screensHttp). */
  async function screensHandle(path: string, method: string, req: HttpRequest, ctx: { companion: boolean }): Promise<HttpResponse | null> {
    if (path !== APP_SYNC_SCREENS_PREFIX && !path.startsWith(`${APP_SYNC_SCREENS_PREFIX}/`)) return null;
    const rest = path.slice(APP_SYNC_SCREENS_PREFIX.length);
    if (rest === "/order") {
      if (method !== "POST") return json(405, { error: "method not allowed" });
      if (ctx.companion) return json(403, { error: "companion sessions can't change sync: open your owner app", code: "companion-write-not-allowed" });
      let body: { order?: unknown; signature?: unknown };
      try {
        body = JSON.parse(req.body.toString("utf8"));
      } catch {
        return json(400, { error: "bad body" });
      }
      const order = parseAppSyncOrder(body.order);
      if (!order || typeof body.signature !== "string" || !/^[0-9a-f]{128}$/i.test(body.signature)) return json(400, { error: "bad order" });
      if (!order.servers.includes(opts.self)) return json(403, { error: "the order doesn't name this server" });
      if (Math.abs(now() - order.issuedAt) > 10 * 60_000) return json(403, { error: "the order is stale: sign it again" });
      const sig = Buffer.from(body.signature, "hex");
      const authority = { username: opts.username, ownerIrkPub: opts.ownerIrkPub, ...(opts.adminRootPub ? { adminRootPub: opts.adminRootPub } : {}), ...(opts.activeGrants ? { activeGrants: opts.activeGrants } : {}) };
      if (!authorizeSensitiveOrder({ ...authority, order, signature: sig, verify: verifyAppSyncOrder })) return json(403, { error: "invalid signature" });
      if (!parseServiceId(order.serviceId) || !opts.installed(order.serviceId)) return json(409, { error: "the app isn't installed on this server: put it on every server first" });
      if (order.enabled && !localStores(order.serviceId) && opts.credentials(order.serviceId)?.postgres) {
        return json(409, { error: "This app keeps its data in the server's shared database: give it its own database first.", code: "sync-needs-own-database" });
      }
      if (order.enabled && (await ops.planAllows(order.serviceId)) === false) {
        return json(402, { error: "Live sync is part of Pro (one app) and Pro Max (every app).", code: "sync-plan" });
      }
      const cur = manager.states.get(order.serviceId);
      if (cur && cur.order.issuedAt >= order.issuedAt) return json(409, { error: "a newer order is already in place" });
      const s = await manager.adopt(order);
      void tick();
      return json(200, view(s));
    }
    if (method !== "GET") return json(405, { error: "method not allowed" });
    if (rest === "/status" || rest === "") return json(200, { apps: [...manager.states.values()].map(view) });
    const m = /^\/status\/([^/]+)$/.exec(rest);
    if (m) {
      const s = manager.states.get(decodeURIComponent(m[1]!));
      return s ? json(200, view(s)) : json(404, { error: "not synced" });
    }
    return json(404, { error: "not found" });
  }

  function view(s: AppSyncState) {
    return {
      serviceId: s.serviceId,
      enabled: s.order.enabled,
      servers: s.order.servers,
      orderIssuedAt: s.order.issuedAt,
      role: s.role,
      term: s.term,
      primary: s.role === "primary" ? opts.self : (s.primary ?? null),
      cloned: s.cloned,
      lastError: s.lastError ?? null,
      changedAt: s.changedAt,
    };
  }

  async function tick(): Promise<void> {
    if (ticking) return;
    ticking = true;
    try {
      await manager.tick();
    } finally {
      ticking = false;
    }
  }

  return {
    async start(): Promise<void> {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      try {
        const p = JSON.parse(await readFile(statePath, "utf8")) as Persisted;
        persisted = { states: p.states ?? {}, grants: p.grants ?? {}, pairs: p.pairs ?? {} };
        for (const st of Object.values(persisted.states)) {
          const order = parseAppSyncOrder(st.order);
          if (order) manager.states.set(order.serviceId, { ...st, order });
        }
      } catch {
        /* first run */
      }
      timer = setInterval(() => void tick(), TICK_MS);
      timer.unref?.();
      void tick();
    },
    async stop(): Promise<void> {
      if (timer) clearInterval(timer);
      for (const l of listeners.values()) await l.close();
      listeners.clear();
    },
    peerHandle,
    screensHandle,
    upgrade,
    /** Gossip asks before standing for an app (manager.ts `inElection`). */
    inElection: (serviceId: string) => manager.inElection(serviceId),
    /** Whether the platform must keep an app stopped (a standby). */
    holdStopped: (serviceId: string) => {
      const s = manager.states.get(serviceId);
      return !!s && s.order.enabled && (s.role === "standby" || s.role === "cloning" || s.role === "demoting");
    },
    isScreensPath: (path: string) => path === APP_SYNC_SCREENS_PREFIX || path.startsWith(`${APP_SYNC_SCREENS_PREFIX}/`),
    manager,
  };
}

export type AppSyncService = ReturnType<typeof buildAppSyncService>;
export type { AppSyncOrder };
