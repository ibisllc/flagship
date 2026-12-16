/**
 * One access list per app across the account's servers (docs/service-access-
 * gating.md, "One list per app").
 *
 * The app's lead server (the gossip leader for its slug: the live server
 * highest in the owner's server order that runs it) holds the list. A change
 * accepted on any server (an admin order, a join, a withdraw) is verified there
 * as usual, kept in the app's journal, and handed to the leader, which applies
 * it and copies it out to the app's other servers in server order. Every box
 * verifies every entry itself, so the leader only distributes and is never
 * trusted; applying is idempotent with latest-order-wins per target.
 *
 * Box to box only, over each box's own TLS (`https://<server>/api/access-sync/…`),
 * authenticated with a key derived from the account's cloud gossip key: `.com`
 * never sees an app's member ids or ranks.
 *
 * Catching up: a box that knows other servers run an app (from its journal)
 * starts that app "catching up" at boot (and after an app copy): only the
 * owning account's devices get in until it has pulled the list from the leader
 * or the next live server in the order, so nobody another server removed slips
 * in. With no other live server for the liveness window, the box is alone and
 * serves its own list.
 *
 * Every few minutes each box also compares its journal with the leader's and
 * both sides take what they lack (a box that missed a push heals), and a push
 * that failed is retried.
 *
 * Scope seam: `scope(serviceRef)` is "account" for every app on main. On
 * feat/marketplace a Pro account can give an app a separate list on each server
 * (accessScope.ts): its scope is then "server" and its changes stay on the box.
 * Every envelope carries the sender's epoch for the app (the scope order it
 * follows and how) and that order, so a server that missed a switch learns it
 * from whichever server it talks to next; list entries cross only between
 * servers in the same epoch. Going back to one list (an `account` order, or Pro
 * ending) makes every server but the lead one drop its list and take the
 * leader's.
 */
import { outboundNet } from "./outboundProxy/outboundNet.js";
import { createHash, createHmac } from "node:crypto";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { HttpRequest, HttpResponse } from "./runtime.js";
import type { ServiceAccessStore, EntryResult } from "./serviceAccess.js";
import type { RetiredAccessOrders } from "./accessRetired.js";
import { isOrderEntry, entryHash, entryKey, parseEntry, type AccessEntry, type AccessOrderEntry, type AccessJournal } from "./accessJournal.js";
import { parseAppListScopeOrder, type AppListScopeOrder } from "@flagship/protocol";

export const ACCESS_SYNC_TAG = "flagship/access-sync/v1";
const KEY_INFO = "flagship/access-sync/key/v1";
const MAX_SKEW_MS = 5 * 60_000;
const MAX_ENTRIES_PER_PUSH = 2000;
const MAX_PUSH_ENTRY_BYTES = 1_500_000;

export type AccessScope = "account" | "server";

/** `shares` is account-wide like `scopes`: how many shares a server holds (shares/coManagerCap.ts). */
export type AccessSyncOp = "push" | "pull" | "scopes" | "shares";

/** Where the app's other servers are, from gossip. */
export interface AccessPeers {
  /** The app's lead server right now (this box's own FQDN when it leads), or null when unknown. */
  leaderFor(serviceRef: string): string | null;
  /** The other live servers running the app, in server order. */
  runners(serviceRef: string): string[];
  /** Every other live server of the account (feat/marketplace: the separate-lists summary). */
  servers?(): string[];
}

/** Separate lists per server (feat/marketplace, accessScope.ts). */
export interface ScopeSource {
  scope(serviceRef: string): AccessScope;
  epoch(serviceRef: string): string;
  shareable(serviceRef: string): { order: AppListScopeOrder; signature: string } | null;
  adopt(order: AppListScopeOrder, signatureHex: string, opts: { direct: boolean }): Promise<unknown>;
  separateApps(): string[];
  /** The app is switching lists: nothing crosses until it is done. */
  busy?(serviceRef: string): boolean;
  /** Uninstall: a reinstall starts with one list. */
  forget?(serviceRef: string): Promise<void>;
}

/** What happened to an app's epoch (AccessScopes.onTransition). */
export interface ScopeChange {
  fromEpoch: string;
  toEpoch: string;
  to: AccessScope;
  /** Back to one list: every server but the lead one takes the leader's list. */
  resets: boolean;
}

/** The box-to-box MAC (HMAC-SHA256 under a key derived from the account's cloud gossip key). */
export interface AccessSyncKey {
  /** The MAC of `canonical` (which starts with ACCESS_SYNC_TAG), lowercase hex. */
  mac(canonical: Uint8Array): string;
}

/** The raw-key form, for a box without flagship-keyd and for tests. */
export function deriveAccessSyncKey(cgk: Uint8Array): AccessSyncKey {
  const key = hkdf(sha256, cgk, new Uint8Array(0), new TextEncoder().encode(KEY_INFO), 32);
  return { mac: (canonical) => createHmac("sha256", key).update(canonical).digest("hex") };
}

/** Through the custodian, so under keyd the gossip key never enters this process. */
export function accessSyncKeyFromOps(ops: { accessSyncMac(canonical: Uint8Array): string }): AccessSyncKey {
  return { mac: (canonical) => ops.accessSyncMac(canonical) };
}

export function accessSyncMac(
  key: AccessSyncKey,
  f: { op: AccessSyncOp; from: string; to: string; serviceRef: string; issuedAt: number; body: string },
): string {
  const bodyHash = createHash("sha256").update(f.body).digest("hex");
  const canonical = [ACCESS_SYNC_TAG, f.op, f.from.toLowerCase(), f.to.toLowerCase(), f.serviceRef, String(f.issuedAt), bodyHash].join("|");
  return key.mac(new TextEncoder().encode(canonical));
}

export interface AccessSyncOptions {
  selfFqdn: string;
  journal: AccessJournal;
  store: Pick<ServiceAccessStore, "setCatchingUp" | "isCatchingUp"> & Partial<Pick<ServiceAccessStore, "resetList" | "recordedAccessOrders" | "acknowledgeRecordedOrder">>;
  /** Verify the original command and keyd receipt against account history before publishing a recovered local effect. */
  verifyRecordedOrder?: (serviceRef: string, entry: AccessOrderEntry) => boolean;
  /** Verify and apply one handed-over entry (rank entries included). */
  apply: (serviceRef: string, entry: AccessEntry) => Promise<EntryResult>;
  /** Late-bound: null until gossip is up (then nothing is handed over). */
  peers: () => AccessPeers | null;
  /** The box-to-box key; null disables handing over (a box with no cloud gossip key). */
  key: AccessSyncKey | null;
  installed: (serviceRef: string) => boolean;
  /** Apps installed here (catch-up and the periodic compare walk them). */
  apps: () => string[];
  scope?: (serviceRef: string) => AccessScope;
  /** Separate lists per server (feat/marketplace); takes over from `scope`. */
  scopes?: ScopeSource;
  /** Another server's epoch says the plan changed: re-read it soon. */
  planRefresh?: () => void;
  /** How many shares this server holds (`/api/access-sync/shares`); absent: the route answers 404. */
  shareCount?: () => number;
  fetchImpl?: typeof fetch;
  baseUrl?: (fqdn: string) => string;
  now?: () => number;
  /** How long a box with no other live server for an app waits before serving its own list. */
  aloneAfterMs?: number;
  log?: (m: string) => void;
  /** Where an uninstalled app's unreplicated admin commands wait for a sibling (accessRetired.ts). */
  retired?: RetiredAccessOrders;
}

export interface AccessSync {
  /** A change this box accepted: keep it and hand it to the leader (or, leading, to the others). */
  record(serviceRef: string, entry: AccessEntry): void;
  recordDurable(serviceRef: string, entry: AccessEntry): Promise<void>;
  recoverRecordedOrders(): Promise<{offered: number; held: number}>;
  /** `/api/access-sync/push` and `/api/access-sync/pull`. */
  handle(req: HttpRequest): Promise<HttpResponse | null>;
  /** Hold an app until its list is pulled from the leader (or the next live server). */
  catchUp(serviceRef: string): Promise<boolean>;
  /** One catch-up round for every app still waiting (what the 10 s timer runs). */
  catchUpAll(): Promise<void>;
  /** Compare with the leader once for every app (both sides take what they lack). */
  reconcileOnce(): Promise<void>;
  /** Retry failed pushes once. */
  flushOnce(): Promise<void>;
  /** Hand-overs still waiting for a peer, and since when (the security sliver's offline-replica lines). */
  pending(): Array<{ peer: string; serviceRef: string; entries: number; since: number }>;
  /** Whether `peer` runs the app and answers (an authenticated pull with this box's digest). */
  probe(peer: string, serviceRef: string): Promise<boolean>;
  /** What a freshness checkpoint needs to know about this app's list (N07). */
  freshnessState(serviceRef: string): { shared: boolean; catchingUp: boolean; hasPeers: boolean; lastSyncAt: number | null };
  /** Drop an uninstalled app's journal and pending hand-overs. */
  forget(serviceRef: string): Promise<void>;
  /**
   * Wait for every hand-over this box has under way (and any it starts
   * meanwhile) to finish; resolves true when there was one.
   */
  idle(): Promise<boolean>;
  /** An app's epoch changed (accessScope.ts): drop or keep the list, and tell the others. */
  onScopeChange(serviceRef: string, change: ScopeChange): Promise<void>;
  /** The apps with a separate list on each server across the account, and each one's lead server. */
  separateAcross(): Promise<{ serviceRef: string; leader: string }[]>;
  /** How many shares `peer` holds, or null when it didn't answer. */
  sharesOn(peer: string): Promise<number | null>;
  start(): void;
  stop(): void;
}

export function buildAccessSync(opts: AccessSyncOptions): AccessSync {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? (() => {});
  const fetchImpl = opts.fetchImpl ?? outboundNet.peerFetch;
  const baseUrl = opts.baseUrl ?? ((f: string) => `https://${f}`);
  const scope = (ref: string): AccessScope => opts.scopes?.scope(ref) ?? opts.scope?.(ref) ?? "account";
  const epochOf = (ref: string): string => opts.scopes?.epoch(ref) ?? "0:account";
  const self = opts.selfFqdn.toLowerCase();
  const startedAt = now();
  const aloneAfterMs = opts.aloneAfterMs ?? 120_000;
  /** peer → serviceRef → entries still to hand over */
  const outbox = new Map<string, Map<string, Map<string, AccessEntry>>>();
  /** `peer\nref` → when its oldest waiting entry was queued */
  const queuedSince = new Map<string, number>();
  const timers: ReturnType<typeof setInterval>[] = [];
  const inFlight = new Set<Promise<void>>();

  /** Run a hand-over in the background; it must never reject. */
  function background(p: Promise<void>): void {
    inFlight.add(p);
    void p.finally(() => inFlight.delete(p));
  }

  const busy = (ref: string) => opts.scopes?.busy?.(ref) ?? false;
  const shared = (ref: string) => opts.key !== null && scope(ref) === "account" && !busy(ref);
  /** When this box last compared its list with another server and agreed (N07). */
  const lastSyncAt = new Map<string, number>();

  function queue(peer: string, ref: string, entries: AccessEntry[]): void {
    const byRef = outbox.get(peer) ?? new Map<string, Map<string, AccessEntry>>();
    outbox.set(peer, byRef);
    const m = byRef.get(ref) ?? new Map<string, AccessEntry>();
    byRef.set(ref, m);
    for (const e of entries) m.set(entryKey(e), e);
    if (!queuedSince.has(`${peer}\n${ref}`)) queuedSince.set(`${peer}\n${ref}`, now());
  }

  async function post(op: AccessSyncOp, to: string, ref: string, payload: Record<string, unknown>, epoch?: string): Promise<Response | null> {
    if (!opts.key) return null;
    const issuedAt = now();
    const scoped = op === "scopes" || op === "shares" || epoch !== undefined;
    const body = JSON.stringify(scoped ? { ...payload, ...(epoch !== undefined ? { epoch } : {}) } : withScope(ref, payload));
    const mac = accessSyncMac(opts.key, { op, from: self, to, serviceRef: ref, issuedAt, body });
    try {
      const r = await fetchImpl(`${baseUrl(to)}/api/access-sync/${op}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ from: self, to, serviceRef: ref, issuedAt, mac, body }),
      });
      return r;
    } catch {
      return null;
    }
  }

  async function push(to: string, ref: string, entries: AccessEntry[]): Promise<boolean> {
    let batch: AccessEntry[] = [];
    let size = 0;
    const send = async () => (await post("push", to, ref, { entries: batch }))?.ok === true;
    for (const entry of entries) {
      const bytes = Buffer.byteLength(JSON.stringify(entry)) + 1;
      if (bytes > MAX_PUSH_ENTRY_BYTES) return false;
      if (batch.length === MAX_ENTRIES_PER_PUSH || size + bytes > MAX_PUSH_ENTRY_BYTES) {
        if (!(await send())) return false;
        batch = [];
        size = 0;
      }
      batch.push(entry);
      size += bytes;
    }
    if (batch.length > 0 && !(await send())) return false;
    // A box whose changes all start here never receives the leader's fan-out (it skips the sender), so
    // a server that took our hand-over is remembered here: after a restart this box waits for the list.
    await opts.journal.notePeers(ref, [to]);
    return true;
  }

  /** Hand entries to every other live runner, in server order (the leader's job). */
  async function fanOut(ref: string, entries: AccessEntry[], except: string | null): Promise<void> {
    const runners = opts.peers()?.runners(ref) ?? [];
    await opts.journal.notePeers(ref, runners);
    for (const peer of runners) {
      if (peer === except || peer === self) continue;
      if (!(await push(peer, ref, entries))) queue(peer, ref, entries);
    }
  }

  async function forward(ref: string, entries: AccessEntry[]): Promise<void> {
    if (!shared(ref) || entries.length === 0) return;
    const leader = opts.peers()?.leaderFor(ref)?.toLowerCase() ?? null;
    if (!leader || leader === self) {
      await fanOut(ref, entries, null);
      return;
    }
    if (!(await push(leader, ref, entries))) queue(leader, ref, entries);
  }

  const failed = (ref: string) => (e: unknown) => log(`[access-sync] ${ref}: hand-over failed: ${String((e as Error)?.message ?? e)}`);

  /** A server that names no epoch never had a scope order. */
  const epochIn = (payload: Record<string, unknown>): string => (typeof payload.epoch === "string" ? payload.epoch : "0:account");

  /** Every push and pull says which epoch the sender is in and hands over the order it follows. */
  function withScope(ref: string, payload: Record<string, unknown>): Record<string, unknown> {
    const share = opts.scopes?.shareable(ref) ?? null;
    return { ...payload, epoch: epochOf(ref), ...(share ? { scope: share } : {}) };
  }

  /** Take a peer's scope order when it is newer (verified by the admin key, like every order). */
  async function takeScope(ref: string, payload: Record<string, unknown>): Promise<void> {
    if (!opts.scopes) return;
    const sc = payload.scope as { order?: unknown; signature?: unknown } | undefined;
    const order = sc ? parseAppListScopeOrder(sc.order) : null;
    if (order && order.serviceRef === ref && typeof sc!.signature === "string") {
      await opts.scopes.adopt(order, sc!.signature, { direct: false }).catch(() => {});
    }
    // Same order, read differently (one server saw Pro end, the other hasn't yet): re-read the plan.
    const theirs = typeof payload.epoch === "string" ? payload.epoch : null;
    const ours = epochOf(ref);
    if (theirs && theirs !== ours && theirs.split(":")[0] === ours.split(":")[0]) opts.planRefresh?.();
  }

  async function recordDurable(ref: string, entry: AccessEntry): Promise<void> {
    entry = structuredClone(entry);
    const kept = await opts.journal.add(ref, entry);
    const recordedOrder = isOrderEntry(entry) && entry.receipt;
    if (recordedOrder && !opts.journal.containsOrSupersedes(ref, entry)) throw new Error("access-journal-uncommitted");
    if (kept) background(forward(ref, [entry]).catch(failed(ref)));
    if (opts.installed(ref) && isOrderEntry(entry) && entry.receipt) {
      await opts.store.acknowledgeRecordedOrder?.(ref, entry);
    }
  }

  let recoveringOrders: Promise<{offered: number; held: number}> | null = null;
  let recoveryCursor = 0;
  function recoverRecordedOrders(): Promise<{offered: number; held: number}> {
    if (recoveringOrders) return recoveringOrders;
    const run = async () => {
      const entries = opts.store.recordedAccessOrders?.() ?? [];
      if (!opts.verifyRecordedOrder || !opts.store.acknowledgeRecordedOrder) return {offered: 0, held: entries.length};
      if (!entries.length) {recoveryCursor = 0; return {offered: 0, held: 0};}
      const start = recoveryCursor % entries.length, count = Math.min(32, entries.length);
      recoveryCursor = (start + count) % entries.length;
      let offered = 0, held = 0;
      for (let i = 0; i < count; i++) {
        const {serviceRef, entry} = entries[(start + i) % entries.length]!;
        try {
          if (!opts.verifyRecordedOrder(serviceRef, entry)) {held++; continue;}
          if (!opts.installed(serviceRef)) {
            // Uninstalled before the command reached the journal: it waits for a sibling like the others.
            if (!opts.retired) {held++; continue;}
            await opts.retired.add(serviceRef, {epoch: epochOf(serviceRef), peers: [], entries: [entry]});
            await opts.store.acknowledgeRecordedOrder(serviceRef, entry);
          } else await recordDurable(serviceRef, entry);
          offered++;
        } catch {held++;}
      }
      return {offered, held};
    };
    recoveringOrders = run().finally(() => {recoveringOrders = null;});
    return recoveringOrders;
  }

  function record(ref: string, entry: AccessEntry): void {
    background(recordDurable(ref, entry).catch(failed(ref)));
  }

  /** Apply what a peer handed over; returns the entries new to this box. */
  async function take(ref: string, raw: unknown[]): Promise<AccessEntry[]> {
    const fresh: AccessEntry[] = [];
    // A co-manager's share record first, so the joins through their invites
    // in the same batch find it.
    const parsed = raw.map(parseEntry).filter((e): e is AccessEntry => e !== null);
    parsed.sort((a, b) => Number(b.kind === "share") - Number(a.kind === "share"));
    for (const e of parsed) {
      let r: EntryResult;
      try {
        r = await opts.apply(ref, e);
      } catch {
        r = "refused";
      }
      if (r === "refused" || r === "skipped") continue;
      // `stale` still means a valid entry another box may lack (an older order).
      if (await opts.journal.add(ref, e)) fresh.push(e);
    }
    return fresh;
  }

  function readEnvelope(req: HttpRequest, op: AccessSyncOp): { from: string; ref: string; payload: Record<string, unknown> } | HttpResponse {
    if (!opts.key) return bad(404, "not found");
    let env: { from?: unknown; to?: unknown; serviceRef?: unknown; issuedAt?: unknown; mac?: unknown; body?: unknown };
    try {
      env = JSON.parse(req.body.toString("utf8"));
    } catch {
      return bad(400, "invalid json");
    }
    if (
      typeof env.from !== "string" ||
      typeof env.to !== "string" ||
      typeof env.serviceRef !== "string" ||
      typeof env.issuedAt !== "number" ||
      typeof env.mac !== "string" ||
      typeof env.body !== "string"
    ) {
      return bad(400, "malformed");
    }
    if (env.to.toLowerCase() !== self) return bad(403, "not this server");
    if (Math.abs(now() - env.issuedAt) > MAX_SKEW_MS) return bad(403, "stale");
    const want = accessSyncMac(opts.key, {
      op,
      from: env.from,
      to: env.to,
      serviceRef: env.serviceRef,
      issuedAt: env.issuedAt,
      body: env.body,
    });
    if (!timingSafeEqualHex(want, env.mac)) return bad(403, "bad mac");
    if (op !== "scopes" && op !== "shares" && !opts.installed(env.serviceRef)) return bad(404, "the app isn't on this server");
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(env.body) as Record<string, unknown>;
    } catch {
      return bad(400, "invalid body");
    }
    return { from: env.from.toLowerCase(), ref: env.serviceRef, payload };
  }

  async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    if (req.method !== "POST") return null;
    if (req.path === "/api/access-sync/push") {
      const env = readEnvelope(req, "push");
      if ("status" in env) return env;
      await takeScope(env.ref, env.payload);
      if (!shared(env.ref) || epochIn(env.payload) !== epochOf(env.ref)) {
        return json(409, { error: "this app keeps its own list on this server", ...withScope(env.ref, {}) });
      }
      const raw = Array.isArray(env.payload.entries) ? env.payload.entries : [];
      if (raw.length > MAX_ENTRIES_PER_PUSH) return bad(413, "too many entries");
      const fresh = await take(env.ref, raw);
      await opts.journal.notePeers(env.ref, [env.from]);
      const leader = opts.peers()?.leaderFor(env.ref)?.toLowerCase() ?? null;
      if (fresh.length > 0 && leader === self) background(fanOut(env.ref, fresh, env.from).catch(failed(env.ref)));
      return json(200, { ok: true, taken: fresh.length, digest: opts.journal.digest(env.ref) });
    }
    if (req.path === "/api/access-sync/pull") {
      const env = readEnvelope(req, "pull");
      if ("status" in env) return env;
      await takeScope(env.ref, env.payload);
      await opts.journal.notePeers(env.ref, [env.from]);
      // A pull always answers (it is also how a server learns who runs the app),
      // but list entries only go to a server in the same epoch.
      if (!shared(env.ref) || epochIn(env.payload) !== epochOf(env.ref)) {
        return json(200, withScope(env.ref, { same: false, separate: true }));
      }
      const digest = opts.journal.digest(env.ref);
      if (env.payload.digest === digest) return json(200, withScope(env.ref, { same: true, digest }));
      return json(200, withScope(env.ref, { same: false, digest, entries: opts.journal.entries(env.ref) }));
    }
    if (req.path === "/api/access-sync/scopes") {
      const env = readEnvelope(req, "scopes");
      if ("status" in env) return env;
      return json(200, { apps: ownSeparate() });
    }
    if (req.path === "/api/access-sync/shares") {
      if (!opts.shareCount) return bad(404, "not found");
      const env = readEnvelope(req, "shares");
      if ("status" in env) return env;
      return json(200, { active: opts.shareCount() });
    }
    return null;
  }

  /** Pull from `peer`, take what it has, push back what it lacks. */
  async function syncWith(peer: string, ref: string): Promise<boolean> {
    const r = await post("pull", peer, ref, { digest: opts.journal.digest(ref) });
    if (!r || !r.ok) return false;
    let body: { same?: unknown; entries?: unknown; separate?: unknown; epoch?: unknown };
    try {
      body = (await r.json()) as typeof body;
    } catch {
      return false;
    }
    await takeScope(ref, body as Record<string, unknown>);
    // A separate list on each server: the scope order is all there is to exchange.
    if (!shared(ref)) return true;
    if (body.separate === true || epochIn(body as Record<string, unknown>) !== epochOf(ref)) return false;
    lastSyncAt.set(ref, now());
    await opts.journal.notePeers(ref, [peer]);
    if (body.same === true) return true;
    const theirs = Array.isArray(body.entries) ? body.entries : [];
    await take(ref, theirs);
    const theirHashes = new Map<string, string>();
    for (const v of theirs) {
      const e = parseEntry(v);
      if (e) theirHashes.set(entryKey(e), entryHash(e));
    }
    const missing = opts.journal.entries(ref).filter((e) => theirHashes.get(entryKey(e)) !== entryHash(e));
    if (missing.length > 0) await push(peer, ref, missing);
    return true;
  }

  /** The server to catch up from: the leader, else the next live runner in the order. */
  function sources(ref: string): string[] {
    const p = opts.peers();
    if (!p) return [];
    const leader = p.leaderFor(ref)?.toLowerCase() ?? null;
    const runners = p.runners(ref).map((x) => x.toLowerCase()).filter((x) => x !== self);
    return leader && leader !== self ? [leader, ...runners.filter((x) => x !== leader)] : runners;
  }

  async function catchUp(ref: string): Promise<boolean> {
    if (busy(ref)) return false;
    if (!shared(ref)) {
      opts.store.setCatchingUp(ref, false);
      return true;
    }
    for (const peer of sources(ref)) {
      if (await syncWith(peer, ref)) {
        if (busy(ref)) return false;
        if (!shared(ref)) {
          opts.store.setCatchingUp(ref, false);
          return true;
        }
        opts.store.setCatchingUp(ref, false);
        log(`[access-sync] ${ref}: caught up from ${peer}`);
        return true;
      }
    }
    return false;
  }

  async function tickCatchUp(): Promise<void> {
    for (const ref of opts.apps()) {
      if (!opts.store.isCatchingUp(ref)) continue;
      if (await catchUp(ref)) continue;
      if (sources(ref).length === 0 && now() - startedAt >= aloneAfterMs) {
        opts.store.setCatchingUp(ref, false);
        log(`[access-sync] ${ref}: no other server is up; serving this server's list`);
      }
    }
  }

  async function reconcileOnce(): Promise<void> {
    for (const ref of opts.apps()) {
      if (opts.store.isCatchingUp(ref)) continue;
      const p = opts.peers();
      if (!p) return;
      await opts.journal.notePeers(ref, p.runners(ref));
      const [first] = sources(ref);
      if (first) await syncWith(first, ref);
    }
  }

  async function flushOnce(): Promise<void> {
    for (const [peer, byRef] of [...outbox]) {
      for (const [ref, m] of [...byRef]) {
        if (!shared(ref)) {
          byRef.delete(ref);
          continue;
        }
        const entries = [...m.values()];
        // A queued push to a leader that has since lost the role goes to the new one.
        const leader = opts.peers()?.leaderFor(ref)?.toLowerCase() ?? null;
        const to = leader && leader !== self && !(opts.peers()?.runners(ref) ?? []).includes(peer) ? leader : peer;
        if (await push(to, ref, entries)) {
          byRef.delete(ref);
          queuedSince.delete(`${peer}\n${ref}`);
        }
      }
      if (byRef.size === 0) outbox.delete(peer);
    }
    await publishRetired();
  }

  /** Offer each uninstalled app's kept commands until one of its servers takes them. */
  async function publishRetired(): Promise<void> {
    if (!opts.retired) return;
    for (const [ref, app] of await opts.retired.list()) {
      const targets = new Set(
        [...app.peers, ...(opts.peers()?.runners(ref) ?? []), ...(opts.peers()?.servers?.() ?? [])].map((p) => p.toLowerCase()),
      );
      targets.delete(self);
      for (const to of targets) {
        const batch = app.entries.slice(0, MAX_ENTRIES_PER_PUSH);
        if (!(await post("push", to, ref, { entries: batch }, app.epoch))?.ok) continue;
        await opts.retired.taken(ref, batch);
        break;
      }
    }
  }

  function pending(): Array<{ peer: string; serviceRef: string; entries: number; since: number }> {
    const out: Array<{ peer: string; serviceRef: string; entries: number; since: number }> = [];
    for (const [peer, byRef] of outbox) {
      for (const [ref, m] of byRef) if (m.size > 0) out.push({ peer, serviceRef: ref, entries: m.size, since: queuedSince.get(`${peer}\n${ref}`) ?? now() });
    }
    return out;
  }

  function ownSeparate(): { serviceRef: string; leader: string }[] {
    const installed = new Set(opts.apps());
    return (opts.scopes?.separateApps() ?? [])
      .filter((ref) => installed.has(ref))
      .map((ref) => ({ serviceRef: ref, leader: opts.peers()?.leaderFor(ref)?.toLowerCase() ?? self }));
  }

  /** Hand the app's scope order to every other server running it (they adopt it if newer). */
  async function announce(ref: string): Promise<void> {
    const runners = opts.peers()?.runners(ref) ?? [];
    for (const peer of runners) {
      if (peer.toLowerCase() === self) continue;
      await syncWith(peer.toLowerCase(), ref).catch(() => false);
    }
  }

  async function onScopeChange(ref: string, change: ScopeChange): Promise<void> {
    // Hand-overs queued in the old epoch would be refused anyway.
    for (const byRef of outbox.values()) byRef.delete(ref);
    if (change.to === "server") {
      opts.store.setCatchingUp(ref, false);
      log(`[access-sync] ${ref}: separate list on each server; this server keeps its own`);
    } else if (change.resets) {
      const leader = opts.peers()?.leaderFor(ref)?.toLowerCase() ?? null;
      if (leader && leader !== self) {
        // Back to one list: take the lead server's. Until it is pulled only the
        // account's own devices get in (as after a restart).
        await opts.store.resetList?.(ref);
        await opts.journal.reset(ref);
        opts.store.setCatchingUp(ref, true);
        log(`[access-sync] ${ref}: back to one list; taking ${leader}'s`);
        // Once the switch is done (the app is held until this returns).
        later(() => catchUp(ref));
      } else {
        log(`[access-sync] ${ref}: back to one list; this server leads and keeps its list`);
      }
    }
    later(() => announce(ref));
  }

  function later(f: () => Promise<unknown>): void {
    const tick = new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 0);
      if (typeof t.unref === "function") t.unref();
    });
    background(tick.then(f).then(() => {}, () => {}));
  }

  return {
    record,
    recordDurable,
    recoverRecordedOrders,
    handle,
    pending,
    catchUp: async (ref) => {
      if (shared(ref) && sources(ref).length > 0) opts.store.setCatchingUp(ref, true);
      return catchUp(ref);
    },
    reconcileOnce,
    flushOnce,
    catchUpAll: tickCatchUp,
    freshnessState(ref) {
      return {
        shared: shared(ref),
        catchingUp: opts.store.isCatchingUp(ref),
        hasPeers: sources(ref).length > 0,
        lastSyncAt: lastSyncAt.get(ref) ?? null,
      };
    },
    async probe(peer, ref) {
      const r = await post("pull", peer.toLowerCase(), ref, { digest: opts.journal.digest(ref) });
      return !!r && r.ok;
    },
    async idle() {
      if (inFlight.size === 0) return false;
      while (inFlight.size > 0) await Promise.all([...inFlight]);
      return true;
    },
    async forget(ref) {
      // Keep first: nothing is dropped until what a sibling may lack is on disk.
      const peers = [...new Set([...opts.journal.peers(ref), ...(opts.peers()?.runners(ref) ?? [])])];
      const kept = opts.journal.entries(ref).filter((e): e is AccessOrderEntry => isOrderEntry(e) && !!e.receipt);
      if (opts.retired && shared(ref) && kept.length && peers.length) {
        await opts.retired.add(ref, { epoch: epochOf(ref), peers, entries: kept });
        background(publishRetired().catch(failed(ref)));
      }
      lastSyncAt.delete(ref);
      opts.store.setCatchingUp(ref, false);
      for (const byRef of outbox.values()) byRef.delete(ref);
      for (const k of [...queuedSince.keys()]) if (k.endsWith(`\n${ref}`)) queuedSince.delete(k);
      await opts.journal.forget(ref);
      await opts.scopes?.forget?.(ref);
    },
    onScopeChange,
    async separateAcross() {
      const byRef = new Map<string, string>();
      for (const a of ownSeparate()) byRef.set(a.serviceRef, a.leader);
      const others = opts.peers()?.servers?.() ?? [];
      await Promise.all(
        others.map(async (peer) => {
          const r = await post("scopes", peer.toLowerCase(), "*", {});
          if (!r || !r.ok) return;
          const body = (await r.json().catch(() => null)) as { apps?: unknown } | null;
          for (const a of Array.isArray(body?.apps) ? body!.apps : []) {
            const x = a as { serviceRef?: unknown; leader?: unknown };
            if (typeof x.serviceRef === "string" && typeof x.leader === "string" && !byRef.has(x.serviceRef)) {
              byRef.set(x.serviceRef, x.leader.toLowerCase());
            }
          }
        }),
      );
      return [...byRef].map(([serviceRef, leader]) => ({ serviceRef, leader })).sort((a, b) => a.serviceRef.localeCompare(b.serviceRef));
    },
    async sharesOn(peer) {
      const r = await post("shares", peer.toLowerCase(), "*", {});
      if (!r || !r.ok) return null;
      const body = (await r.json().catch(() => null)) as { active?: unknown } | null;
      const n = body?.active;
      return typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : null;
    },
    start() {
      // Apps other servers ran (as of the last run) wait for the list first;
      // with the journal lost, which those were is unknown, so every one does.
      const lost = opts.journal.wasLost();
      for (const ref of opts.apps()) {
        if (shared(ref) && (lost || opts.journal.peers(ref).length > 0)) opts.store.setCatchingUp(ref, true);
      }
      const every = (ms: number, f: () => Promise<void>) => {
        const t = setInterval(() => void f().catch(() => {}), ms);
        if (typeof t.unref === "function") t.unref();
        timers.push(t);
      };
      background(recoverRecordedOrders().then(() => {}).catch(() => log("[access-sync] recorded order recovery failed")));
      every(10_000, async () => {await recoverRecordedOrders(); await tickCatchUp();});
      every(30_000, flushOnce);
      every(120_000, reconcileOnce);
    },
    stop() {
      for (const t of timers.splice(0)) clearInterval(t);
    },
  };
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function json(status: number, body: unknown): HttpResponse {
  return { status, headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
}

function bad(status: number, error: string): HttpResponse {
  return json(status, { error });
}
