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
 * `.com`'s directory holds and that has the app, and is fresh. Only a master answers pair, files, tar and stream. The
 * state answer carries the owner's newest order, so every server ends up holding it.
 */
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { join } from "node:path";
import {
  ed,
  APP_SYNC_CROWN_PATH,
  appSyncCrownRequestBytes,
  appSyncOrderCanonicalBytes,
  parseAppSyncCrown,
  type AppSyncCrown,
  parseAppSyncOrder,
  parseServiceId,
  verifyAppSyncOrder,
  type AppSyncOrder,
  type Bytes,
} from "@flagship/protocol";
import { SYNC_DIRECT_ACCESS } from "./directAccessRule.js";
import { authorizeSensitiveOrder } from "../adminAuthorityLocal.js";
import { hybridOrderSignature } from "../pqAuthority.js";
import { sameAccount } from "../appCopy/wire.js";
import { exec, execToFile } from "../appCopy/ops.js";
import { writeFileDurable } from "../durableFile.js";
import type { SensitiveAuthority } from "../egress/approvals.js";
import type { HttpRequest, HttpResponse, UpgradeRequest } from "../runtime.js";
import type { AppDataCredentials } from "../dataLayer/provisioner.js";
import { createSyncManager, type AppSyncState, type Crown, type CrownAnswer, type PeerView, type SyncOps, type SyncSwitch } from "./manager.js";
import { dedicatedKey } from "../dataLayer/dedicated.js";
import { createPgSyncOps, parsePairInfo, type LocalStore, type PairInfo, type StandbyGrant } from "./postgresOps.js";
import { afterRound, archiveArgs, manifestArgs, parseManifest, parseManifestJson, parsePathsBody, pathsBody, planRound, removeArgs, unpackArgs, type FilesManifest } from "./filesMirror.js";
import { acceptStreamUpgrade, openStreamListener } from "./tunnel.js";
import { APP_SYNC_PEER_PREFIX, APP_SYNC_STREAM_PATH, HELLO_MAX_SKEW_MS, syncHelloBytes, parseHello, replicationRoleFor, replicationSlotFor, type HelloChannel, type SyncHello } from "./wire.js";

export const APP_SYNC_SCREENS_PREFIX = "/api/screens/app-sync";
export const TICK_MS = 20_000;
export const FILES_EVERY_MS = 60_000;
/** A server that left the app keeps its replication slot this long (then its slot stops holding WAL). */
export const GRANT_KEEP_MS = 7 * 24 * 3_600_000;
/** How long `.com`'s refusal of a crown for a direct-access app holds the switch back before asking again. */
export const DIRECT_REFUSAL_KEEP_MS = 10 * 60_000;

export { SYNC_DIRECT_ACCESS };

/** The box's held-back sentences for the plan, matched by the apps to their own translations (never tier names:
 *  what each plan includes comes from the rights policy). */
export const SYNC_PLAN_REFUSED = "Live sync for another app isn't part of this account's plan.";
export const SYNC_PLAN_UNKNOWN = "This server can't check this account's plan right now. Live sync for this app starts once it can.";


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
  /** The account's other live servers that have the app installed (`.com`'s server list and a direct ask). */
  members(serviceId: string): string[];
  /** The app's own definition turns sync on (`data.sync: true`). */
  appSwitch(serviceId: string): boolean;
  /** Installed apps here (for the definition's switch). */
  installedApps(): string[];
  /** The account's plan tier: free, hobby (Pro), maker (Pro Max), business (an org's server); null when unknown.
   *  Used only when `syncApps` is absent. */
  tier(): "free" | "hobby" | "maker" | "business" | null;
  /** The signed `sync.apps` right (rightsCheck.ts): how many apps may sync; null while the rights are unknown (no
   *  fresh document). Judges turning sync on for an app that isn't syncing yet. */
  syncApps?(): number | "unlimited" | null;
  /** The same right for an app ALREADY syncing: the held document's until its signed `runningUntil` (offline, owner
   *  2026-12-04), "ended" once that has passed with no fresh document, null when none is held. */
  syncAppsRunning?(): number | "unlimited" | null | "ended";
  refreshPlan?(): Promise<unknown>;
  /**
   * The crown at `.com` (docs/app-sync-and-failover.md §10): its host (the hello's `to`), the POST, and the CA check
   * of a crown (`.com`'s or a peer's). Absent: this server never gets the crown, so it never writes a synced app.
   */
  crown?: {
    host: string;
    /** keyd's hybrid signature (Ed25519 + ML-DSA-65) over a crown request; null on a box without the ML-DSA key. */
    signHybrid: ((msg: Uint8Array) => Uint8Array | Promise<Uint8Array>) | null;
    post(path: string, body: string): Promise<Response>;
    verify(c: AppSyncCrown): boolean;
  };
  /** The account's apps with a live direct name (fshp.app; directNames.ts), null when not known. */
  directApps?: () => ReadonlySet<string> | null;
  note(kind: string, detail: string, opts: { ok?: boolean }): void;
  cmd: import("../serviceRunner.js").CommandRunner;
  log?: (m: string) => void;
  now?: () => number;
}

interface Persisted {
  states: Record<string, AppSyncState>;
  /** Master: one grant per copy (role, slot, password), with when that server was last a member. */
  grants: Record<string, Record<string, StandbyGrant & { seenAt?: number }>>;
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
  const lastSwitch = new Map<string, SyncSwitch>();
  /** `.com` refused the crown for these apps because they have a direct name (when). */
  const directRefused = new Map<string, number>();

  /** A crown from `.com` or a peer, checked: this account, this app, the CA's signature. */
  function crownOf(raw: unknown, serviceId: string): Crown | null {
    const c = parseAppSyncCrown(raw);
    if (!c || !opts.crown || c.username !== opts.username || c.serviceId !== serviceId) return null;
    return opts.crown.verify(c) ? { term: c.term, holder: c.holder, raw: c } : null;
  }

  function directBlocked(serviceId: string): boolean {
    if (opts.directApps?.()?.has(serviceId)) return true;
    const at = directRefused.get(serviceId);
    return at !== undefined && now() - at < DIRECT_REFUSAL_KEEP_MS;
  }

  /** The owner's order as the box's own orders are checked: admin root when pinned, else the owner IRK. */
  /** The owner's order as the box's own orders are checked; under strict the hybrid signature is required (pqAuthority.ts). */
  function verifyOwnerOrder(order: AppSyncOrder, signatureHex: string, pq?: unknown): boolean {
    if (!/^[0-9a-f]{128}$/i.test(signatureHex)) return false;
    const authority = { username: opts.username, ownerIrkPub: opts.ownerIrkPub, ...(opts.adminRootPub ? { adminRootPub: opts.adminRootPub } : {}), ...(opts.activeGrants ? { activeGrants: opts.activeGrants } : {}) };
    const hybrid = hybridOrderSignature(appSyncOrderCanonicalBytes(order), pq);
    return authorizeSensitiveOrder({ ...authority, order, signature: Buffer.from(signatureHex, "hex"), verify: verifyAppSyncOrder, ...(hybrid ? { hybrid } : {}) });
  }

  /**
   * Whether the plan leaves room for this app to sync: the signed `sync.apps` right counts the other apps already
   * syncing. An app already syncing keeps going on the held rights until their `runningUntil` (offline, owner
   * 2026-12-04); turning it on for another app needs a fresh document. `unknown`: no signed answer either way (then the
   * v1 tier decides while it is still read, until the rights cutover); a running sync is never stopped by `unknown`.
   */
  function planAllows(serviceId: string): boolean | "unknown" {
    const others = [...manager.states.values()].filter((x) => x.serviceId !== serviceId && x.role !== "off").length;
    const running = (manager.states.get(serviceId)?.role ?? "off") !== "off";
    if (opts.syncApps) {
      const fresh = opts.syncApps();
      const limit = fresh !== null ? fresh : running ? (opts.syncAppsRunning?.() ?? null) : null;
      if (limit === "ended") return "unknown";
      if (limit !== null) return limit === "unlimited" || others < limit;
    }
    // v1 fallback (removed at the rights cutover): the tier from the v1 plan attestation.
    const t = opts.tier();
    if (t === null) return running ? true : "unknown";
    if (t === "free") return false;
    if (t === "hobby") return others === 0;
    return true;
  }

  const save = async () => {
    persisted.states = Object.fromEntries(manager.states);
    await writeFileDurable(statePath, `${JSON.stringify(persisted)}\n`, 0o600);
  };

  async function hello(to: string, s: AppSyncState, channel: HelloChannel, digest?: string): Promise<{ hello: SyncHello; signature: string }> {
    const h: SyncHello = { from: opts.self, to, serviceId: s.serviceId, channel, orderIssuedAt: s.order?.issuedAt ?? 0, term: s.term, ...(digest ? { digest } : {}), issuedAt: now() };
    return { hello: h, signature: toHex(await opts.signAsBox(syncHelloBytes(h))) };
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

  /** A member's grant is kept a week after it was last a member, so a copy that was briefly away resumes its slot. */
  async function grantsFor(serviceId: string, members: string[]): Promise<StandbyGrant[]> {
    const g = (persisted.grants[serviceId] ??= {});
    for (const server of members) {
      g[server] ??= { role: replicationRoleFor(server, keyOf), slot: replicationSlotFor(server, keyOf), password: randomBytes(24).toString("base64url") };
      g[server]!.seenAt = now();
    }
    for (const [server, grant] of Object.entries(g)) if (now() - (grant.seenAt ?? 0) > GRANT_KEEP_MS) delete g[server];
    await save();
    return Object.values(g).map(({ role, slot, password }) => ({ role, slot, password }));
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
    async claimCrown(serviceId, term): Promise<CrownAnswer | null> {
      if (!opts.crown) return null;
      const s = manager.states.get(serviceId);
      if (!s) return null;
      try {
        if (!opts.crown.signHybrid) {
          log(`[app-sync] ${serviceId}: this server has no quantum-safe key, so .com can't crown it`);
          return null;
        }
        const h: SyncHello = { from: opts.self, to: opts.crown.host, serviceId, channel: "crown", orderIssuedAt: s.order?.issuedAt ?? 0, term, issuedAt: now() };
        const sig = await opts.crown.signHybrid(appSyncCrownRequestBytes(h));
        const body = JSON.stringify({ hello: h, pqSignature: { suite: "hybrid-ed25519-mldsa65/v1", signature: toHex(sig) } });
        const r = await opts.crown.post(APP_SYNC_CROWN_PATH, body);
        if (r.status === 409) {
          const b = (await r.json().catch(() => ({}))) as { code?: unknown };
          if (b.code === "sync-direct-access") directRefused.set(serviceId, now());
          return null;
        }
        if (!r.ok) return null;
        const a = (await r.json()) as { granted?: unknown; crown?: unknown };
        const crown = a.crown == null ? null : crownOf(a.crown, serviceId);
        if (a.crown != null && !crown) {
          log(`[app-sync] ${serviceId}: .com's crown didn't verify; ignored`);
          return null;
        }
        return { granted: a.granted === true && !!crown && crown.holder === opts.self, crown };
      } catch (e) {
        log(`[app-sync] ${serviceId}: couldn't ask .com for the crown: ${(e as Error).message}`);
        return null;
      }
    },
    async peerState(server, serviceId, s) {
      try {
        const r = await peerCall(server, s, "state", s.order ? { order: s.order, orderSignature: s.orderSignature, ...(s.orderPq ? { orderPq: s.orderPq } : {}) } : {});
        if (!r.ok) return null;
        const v = (await r.json()) as Partial<Omit<PeerView, "crown">> & { order?: unknown; orderSignature?: unknown; orderPq?: unknown; crown?: unknown };
        if (typeof v.term !== "number" || typeof v.role !== "string") return null;
        // The owner's newest order travels between servers: take it when it verifies and is newer.
        const o = parseAppSyncOrder(v.order);
        if (o && o.serviceId === serviceId && typeof v.orderSignature === "string" && (!s.order || o.issuedAt > s.order.issuedAt) && verifyOwnerOrder(o, v.orderSignature, v.orderPq)) {
          await manager.adopt(o, v.orderSignature.toLowerCase(), v.orderPq);
        }
        // A peer relays the newest crown it holds; it counts only when the CA's signature checks out here.
        const crown = v.crown == null ? null : crownOf(v.crown, serviceId);
        return { server, role: v.role as PeerView["role"], term: v.term, ...(crown ? { crown } : {}) };
      } catch {
        return null;
      }
    },
    async preparePrimary(serviceId, members) {
      const inst = await opts.instance(serviceId);
      if (!inst) throw new Error("This app keeps its data in the server's shared database: give it its own database first.");
      await pg.preparePrimary(inst.key, inst.adminPassword, await grantsFor(serviceId, members), Math.max(64, Math.floor(inst.diskBytes / 4 / 1024 / 1024)));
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
      if (!inst) throw new Error("this server's database instance is unavailable for demotion");
      await pg.demote(inst.key, term);
    },
    startApp: (id) => opts.startApp(id),
    stopApp: (id) => opts.stopApp(id),
    members: (id) => opts.members(id).filter((m) => m !== opts.self),
    async switchFor(s) {
      const source: SyncSwitch["source"] = s.order ? "owner" : opts.appSwitch(s.serviceId) ? "app" : "none";
      const asked = s.order ? s.order.enabled : source === "app";
      if (!asked) return { on: false, source };
      if (directBlocked(s.serviceId)) return { on: false, source, blocked: SYNC_DIRECT_ACCESS };
      if (!localStores(s.serviceId) && opts.credentials(s.serviceId)?.postgres) {
        return { on: false, source, blocked: "This app keeps its data in the server's shared database: give it its own database first." };
      }
      if (planAllows(s.serviceId) !== true && opts.refreshPlan) await opts.refreshPlan().catch(() => {});
      const allowed = planAllows(s.serviceId);
      if (allowed === false) return { on: false, source, blocked: SYNC_PLAN_REFUSED };
      if (allowed === "unknown") return { on: false, source, blocked: SYNC_PLAN_UNKNOWN };
      return { on: true, source };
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
    if (!s) return { ok: false, status: 404, reason: "not synced" };
    if (!opts.members(h.serviceId).includes(h.from)) return { ok: false, status: 403, reason: "that server doesn't have the app (as far as this server knows)" };
    const key = await opts.resolveCallerKey(h.from);
    if (!key) return { ok: false, status: 403, reason: "unknown caller" };
    let ok = false;
    try {
      ok = ed.verify(Buffer.from(signatureHex, "hex"), syncHelloBytes(h), key);
    } catch {
      ok = false;
    }
    if (!ok) return { ok: false, status: 403, reason: "invalid signature" };
    // Only the crowned master serves its data (pairing, files, the replication stream).
    if (channel !== "state" && !manager.writeLead(s.serviceId)) return { ok: false, status: 409, reason: "this server isn't the app's master" };
    return { ok: true, h, s };
  }

  async function peerHandle(req: HttpRequest): Promise<HttpResponse | null> {
    if (!req.path.startsWith(`${APP_SYNC_PEER_PREFIX}/`)) return null;
    if (req.method !== "POST") return json(405, { error: "method not allowed" });
    const channel = req.path.slice(APP_SYNC_PEER_PREFIX.length + 1) as HelloChannel;
    let offered: { order: AppSyncOrder; signature: string; pq?: unknown } | null = null;
    if (!["state", "pair", "files", "tar"].includes(channel)) return json(404, { error: "not found" });
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return json(400, { error: "bad body" });
    }
    // A state probe carries the caller's order: a server that hadn't heard of sync for the app learns it here.
    if (channel === "state") {
      const o = parseAppSyncOrder(body.order);
      const h0 = parseHello(body.hello);
      if (o && h0 && o.serviceId === h0.serviceId && opts.installed(o.serviceId) && typeof body.orderSignature === "string") {
        const cur = manager.states.get(o.serviceId);
        if ((!cur?.order || o.issuedAt > cur.order.issuedAt) && verifyOwnerOrder(o, body.orderSignature, body.orderPq)) {
          // Only after the caller itself is admitted below; remember the offer until then.
          offered = { order: o, signature: body.orderSignature.toLowerCase(), pq: body.orderPq };
        }
      }
      if (offered && !manager.states.get(offered.order.serviceId)) manager.ensure(offered.order.serviceId);
    }
    const a = await admit(body.hello, channel, body.signature);
    if (!a.ok) {
      if (offered && !manager.states.get(offered.order.serviceId)?.order) manager.forget(offered.order.serviceId);
      return json(a.status, { error: a.reason });
    }
    const { s, h } = a;
    if (offered) {
      await manager.adopt(offered.order, offered.signature, offered.pq);
      lastSwitch.set(s.serviceId, await ops.switchFor(s));
    }
    if (channel === "state") {
      const { crown: _held, ...v } = manager.view(s.serviceId) ?? { crown: undefined };
      return json(200, { ...v, ...(s.crown?.raw ? { crown: s.crown.raw } : {}), ...(s.order ? { order: s.order, orderSignature: s.orderSignature, ...(s.orderPq ? { orderPq: s.orderPq } : {}) } : {}) });
    }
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
      let body: { order?: unknown; signature?: unknown; pqSignature?: unknown };
      try {
        body = JSON.parse(req.body.toString("utf8"));
      } catch {
        return json(400, { error: "bad body" });
      }
      const order = parseAppSyncOrder(body.order);
      if (!order || typeof body.signature !== "string" || !/^[0-9a-f]{128}$/i.test(body.signature)) return json(400, { error: "bad order" });
      if (Math.abs(now() - order.issuedAt) > 10 * 60_000) return json(403, { error: "the order is stale: sign it again" });
      if (!verifyOwnerOrder(order, body.signature, body.pqSignature)) {
        return json(403, { error: "This server needs the quantum-safe signature on this order: approve it from the Flagship app on an admin phone.", code: "order-signature" });
      }
      if (!parseServiceId(order.serviceId) || !opts.installed(order.serviceId)) return json(409, { error: "the app isn't installed on this server" });
      // Direct access has no failover: an app with a direct name forgoes sync for now (owner, 2026-12-04).
      if (order.enabled && directBlocked(order.serviceId)) return json(409, { error: SYNC_DIRECT_ACCESS, code: "sync-direct-access" });
      const { state, changed } = await manager.adopt(order, body.signature.toLowerCase(), body.pqSignature);
      if (!changed) return json(409, { error: "a newer order is already in place" });
      lastSwitch.set(state.serviceId, await ops.switchFor(state));
      void tick();
      // A switch the plan or the shared database holds back is still the owner's word: kept, and the status says why.
      return json(200, view(state));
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
    const sw = lastSwitch.get(s.serviceId);
    return {
      serviceId: s.serviceId,
      on: sw?.on ?? false,
      source: sw?.source ?? (s.order ? "owner" : "none"),
      blocked: sw?.blocked ?? null,
      orderIssuedAt: s.order?.issuedAt ?? null,
      members: opts.members(s.serviceId).filter((m) => m !== opts.self),
      role: s.role,
      term: s.term,
      primary: s.role === "primary" ? opts.self : (s.primary ?? null),
      cloned: s.cloned,
      lastError: s.lastError ?? null,
      /** This server writes the app now (master with `.com`'s crown). */
      writeLead: manager.writeLead(s.serviceId),
      crownTerm: s.crown?.term ?? null,
      crownHolder: s.crown?.holder ?? null,
      changedAt: s.changedAt,
    };
  }


  /** The write fence: a copy, a demotion, or a master without the crown keeps the app stopped. */
  function held(serviceId: string): boolean {
    const s = manager.states.get(serviceId);
    if (!s) return false;
    if (s.role === "standby" || s.role === "cloning" || s.role === "demoting") return true;
    if (s.role === "off") return lastSwitch.get(serviceId)?.on === true;
    return !manager.writeLead(serviceId);
  }

  async function tick(): Promise<void> {
    if (ticking) return;
    ticking = true;
    try {
      // Every installed app whose definition turns sync on is tracked; an uninstalled app is forgotten.
      const installed = new Set(opts.installedApps());
      for (const id of installed) if (opts.appSwitch(id)) manager.ensure(id);
      for (const id of [...manager.states.keys()]) if (!installed.has(id)) manager.forget(id);
      for (const st of manager.states.values()) lastSwitch.set(st.serviceId, await ops.switchFor(st));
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
          const order = st.order ? parseAppSyncOrder(st.order) : null;
          if (typeof st.serviceId === "string") manager.states.set(st.serviceId, { ...st, order: order ?? undefined });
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
    holdStopped: (serviceId: string) => held(serviceId),
    /** The same, by the app's own database instance key (the whole-server dump's view). */
    holdStoppedInstance: (key: string) => {
      for (const s of manager.states.values()) {
        if (!held(s.serviceId)) continue;
        const id = parseServiceId(s.serviceId);
        if (id && dedicatedKey(id.creator, id.slug) === key) return true;
      }
      return false;
    },
    isScreensPath: (path: string) => path === APP_SYNC_SCREENS_PREFIX || path.startsWith(`${APP_SYNC_SCREENS_PREFIX}/`),
    manager,
  };
}

export type AppSyncService = ReturnType<typeof buildAppSyncService>;
export type { AppSyncOrder };
