/**
 * Cluster backup, the source's side (docs/plans-and-backup-offer.md §10.3): while the backup policy is `cluster`
 * and the plan covers this server, send the newest saved backup to the sibling that placement picks, over the
 * transport layer (the sibling's LAN or direct endpoints when it offered them, then the relay).
 *
 * State (`<dir>/source.json`): the holder, what it last confirmed, failures per holder, holders still to release,
 * the last plan tier this box verified.
 */
import { readFile, rename, writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import {
  CLUSTER_CHUNK_BYTES,
  clusterBodySha256,
  clusterFrameCanonicalBytes,
  clusterHolders,
  clusterMembers,
  type ClusterFrameOp,
  type LanEndpoint,
  type PlanTier,
} from "@flagship/protocol";
import type { SavedBundle } from "../serverArchive/service.js";
import { directProvider, lanProvider, openPeerRoute, relayProvider, type PeerRoute } from "../transport/peerTransport.js";
import type { LanFetch } from "../appCopy/lanFetch.js";
import { CLUSTER_FRAME_HEADER, CLUSTER_FRAME_PATH, encodeFrameHeader } from "./holder.js";

const DAY = 86_400_000;
/** At most this often over a LAN or direct path, and over the relay. */
export const CLUSTER_EVERY_DIRECT_MS = DAY;
export const CLUSTER_EVERY_RELAY_MS = 7 * DAY;
/** No good copy for this long is a warning (over the relay a week longer). */
export const CLUSTER_STALE_MS = 8 * DAY;
/** A holder that failed this many sends in a row is passed over for the next one. */
export const CLUSTER_MAX_FAILURES = 3;

export type ClusterState =
  | "off"
  | "needs-pro"
  | "outside-plan"
  | "needs-another-server"
  | "waiting-for-backup"
  | "sending"
  | "ok"
  | "failing";

interface SourceState {
  holder: string | null;
  /** What the holder confirmed it keeps. */
  sent: { holder: string; archiveId: string; at: number; path: string } | null;
  lastAttemptAt: number;
  lastOkAt: number;
  lastError: string | null;
  failures: Record<string, number>;
  toRelease: string[];
  /** The tier this box last verified (kept while the plan can't be checked). */
  lastTier: PlanTier | null;
  /** Endpoints the holder offered (LAN, direct). */
  endpoints: Record<string, { lan?: LanEndpoint[]; direct?: LanEndpoint[] }>;
  staleNoted: boolean;
  /** When this box first had a holder (the clock for "not reached yet"). */
  enabledAt: number;
}

const fresh = (): SourceState => ({
  holder: null,
  sent: null,
  lastAttemptAt: 0,
  lastOkAt: 0,
  lastError: null,
  failures: {},
  toRelease: [],
  lastTier: null,
  endpoints: {},
  staleNoted: false,
  enabledAt: 0,
});

export interface ClusterSourceOptions {
  statePath: string;
  self: string;
  /** Is the backup policy `cluster` right now? */
  enabled: () => boolean;
  /** The plan as the box can prove it: the tier, or "unknown" with no in-date attestation. */
  plan: () => PlanTier | "unknown";
  /** The signed `cluster-backup.servers` right (the first N servers in server order); null while unknown, then the
   *  tier above decides as before. */
  clusterServers?: () => number | "unlimited" | null;
  /** The same right for sending that is ALREADY running (to the holder it already has): the held document's until its
   *  signed `runningUntil` (offline, owner 2026-12-04). A new holder needs `clusterServers`. */
  clusterServersRunning?: () => number | "unlimited" | null;
  /** An org's box: its rights are the org's (`clusterServers`), never the operating account's personal plan. */
  orgBox?: boolean;
  refreshPlan?: () => Promise<unknown>;
  /** This box and the account's other live servers, in server order; null while `.com` hasn't answered yet. */
  servers: () => string[] | null;
  newestBundle: () => Promise<SavedBundle | null>;
  signAsBox: (m: Uint8Array) => Uint8Array;
  /** The relay path: `https://<holder>…` through the box's ordinary fetch. */
  relayFetch: (url: string, init: RequestInit) => Promise<Response>;
  /** Dials a LAN or direct endpoint; null keeps every send on the relay. */
  endpointFetch: LanFetch | null;
  ownAddresses?: () => string[];
  note?: (kind: string, detail: string, ok?: boolean) => void;
  now?: () => number;
  log?: (m: string) => void;
}

export function buildClusterSource(opts: ClusterSourceOptions) {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? (() => {});
  const self = opts.self.toLowerCase();
  let st: SourceState | null = null;
  let running = false;
  let sending: string | null = null;
  let state: ClusterState = "off";

  async function load(): Promise<SourceState> {
    if (st) return st;
    try {
      st = { ...fresh(), ...(JSON.parse(await readFile(opts.statePath, "utf8")) as Partial<SourceState>) };
    } catch {
      st = fresh();
    }
    return st;
  }

  async function save(): Promise<void> {
    if (!st) return;
    await mkdir(dirname(opts.statePath), { recursive: true });
    const tmp = `${opts.statePath}.tmp`;
    await writeFile(tmp, JSON.stringify(st), { mode: 0o600 });
    await rename(tmp, opts.statePath);
  }

  function route(holder: string): PeerRoute {
    const e = st?.endpoints[holder] ?? {};
    const own = opts.ownAddresses?.() ?? [];
    return openPeerRoute({
      trust: "own",
      providers: [lanProvider(e.lan, own), directProvider(e.direct, own), relayProvider],
      endpointFetch: opts.endpointFetch,
      relayFetch: (url, init) => opts.relayFetch(url, init as RequestInit),
      tryUnproven: true,
    });
  }

  async function frame(r: PeerRoute, holder: string, op: ClusterFrameOp, archiveId: string, offset: number, body: Buffer): Promise<{ status: number; json: Record<string, unknown>; path: string }> {
    const issuedAt = now();
    const canonical = clusterFrameCanonicalBytes({ op, from: self, to: holder, archiveId, offset, bodySha256: clusterBodySha256(body), issuedAt });
    const signature = Buffer.from(opts.signAsBox(canonical)).toString("hex");
    const { res, path } = await r.fetch(`https://${holder}${CLUSTER_FRAME_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/octet-stream", [CLUSTER_FRAME_HEADER]: encodeFrameHeader({ op, from: self, to: holder, archiveId, offset, issuedAt, signature }) },
      body,
      signal: AbortSignal.timeout(5 * 60_000),
    } as never);
    let json: Record<string, unknown> = {};
    try {
      json = (await res.json()) as Record<string, unknown>;
    } catch {
      /* no body */
    }
    return { status: res.status, json, path: path.kind };
  }

  function rememberEndpoints(holder: string, j: Record<string, unknown>): void {
    const e: { lan?: LanEndpoint[]; direct?: LanEndpoint[] } = {};
    if (Array.isArray(j.lan)) e.lan = j.lan as LanEndpoint[];
    if (Array.isArray(j.direct)) e.direct = j.direct as LanEndpoint[];
    if (st) st.endpoints[holder] = e;
  }

  /** Send `b` to `holder` from wherever the holder already is. Throws a sentence on failure. */
  async function send(holder: string, b: SavedBundle): Promise<string> {
    const r = route(holder);
    const offer = Buffer.from(JSON.stringify({ archiveId: b.archiveId, createdAt: b.createdAt, bytes: b.bytes, sha256: b.sha256 }));
    const o = await frame(r, holder, "offer", b.archiveId, 0, offer);
    if (o.status === 507) throw new Error(`${holder} hasn't the room for this server's copy`);
    if (o.status !== 200) throw new Error(`${holder} refused the copy (${String(o.json.code ?? o.status)})`);
    rememberEndpoints(holder, o.json);
    if (o.json.state === "have") return o.path;
    let offset = typeof o.json.offset === "number" ? o.json.offset : 0;
    let path = o.path;
    while (offset < b.bytes) {
      const chunk = await b.read(offset, Math.min(CLUSTER_CHUNK_BYTES, b.bytes - offset));
      const p = await frame(r, holder, "put", b.archiveId, offset, chunk);
      path = p.path;
      if (p.status === 409 && typeof p.json.offset === "number") {
        offset = p.json.offset;
        continue;
      }
      if (p.status !== 200 || typeof p.json.offset !== "number") throw new Error(`${holder} stopped taking the copy (${String(p.json.code ?? p.status)})`);
      offset = p.json.offset;
    }
    const c = await frame(r, holder, "commit", b.archiveId, 0, Buffer.alloc(0));
    if (c.status !== 200) throw new Error(`${holder} couldn't check the copy (${String(c.json.code ?? c.status)})`);
    return path;
  }

  async function releaseOld(): Promise<void> {
    if (!st) return;
    const left: string[] = [];
    for (const h of st.toRelease) {
      try {
        const r = await frame(route(h), h, "release", "", 0, Buffer.alloc(0));
        if (r.status !== 200 && r.status !== 403) left.push(h);
      } catch {
        left.push(h);
      }
    }
    st.toRelease = left.slice(0, 16);
  }

  async function tick(): Promise<ClusterState> {
    if (running) return state;
    running = true;
    try {
      const s = await load();
      if (!opts.enabled()) {
        if (s.holder) {
          s.toRelease = [...new Set([...s.toRelease, s.holder])];
          s.holder = null;
          s.sent = null;
          s.enabledAt = 0;
          s.staleNoted = false;
        }
        await releaseOld();
        await save();
        return (state = "off");
      }
      // The org's box reads only the org's signed rights; a personal box falls back to the v1 tier while its signed
      // rights are unknown (v1 fallback, removed at the rights cutover).
      const planNow = (): PlanTier | "unknown" => (opts.orgBox ? "unknown" : opts.plan());
      let fresh = opts.clusterServers?.() ?? null;
      let p = planNow();
      if (fresh !== "unlimited" && (fresh === null || fresh === 0) && p !== "hobby" && p !== "maker" && opts.refreshPlan) {
        await opts.refreshPlan().catch(() => {});
        p = planNow();
        fresh = opts.clusterServers?.() ?? null;
      }
      if (p !== "unknown") s.lastTier = p;
      const tier = opts.orgBox ? null : p === "unknown" ? s.lastTier : p;
      /** Who may take part now: the fresh right; for the holder already in use, the running one; else the v1 tier. */
      const membersNow = (forHolder: string | null): string[] | "none" | null => {
        const f = opts.clusterServers?.() ?? null;
        const running = forHolder !== null && forHolder === s.holder;
        const signed = f ?? (running ? (opts.clusterServersRunning?.() ?? null) : null);
        if (signed === 0 || (signed === null && tier !== "hobby" && tier !== "maker")) return "none";
        const servers = opts.servers();
        if (!servers) return null;
        return signed === null ? clusterMembers(servers, tier as string) : signed === "unlimited" ? [...servers] : servers.slice(0, signed);
      };
      const first = membersNow(s.holder);
      if (first === "none") {
        await save();
        return (state = "needs-pro");
      }
      if (!first) return state;
      const members = first;
      if (!members.includes(self)) {
        await save();
        return (state = "outside-plan");
      }
      const holders = clusterHolders(self, members);
      const chosen = holders.find((h) => (s.failures[h] ?? 0) < CLUSTER_MAX_FAILURES) ?? holders[0] ?? null;
      if (!chosen) {
        await save();
        return (state = "needs-another-server");
      }
      if (s.holder !== chosen) {
        // A new holder is a new cluster peer: it needs a fresh signed answer, not only the running one.
        const asNew = membersNow(chosen);
        if (asNew === "none" || !asNew || !asNew.includes(chosen) || !asNew.includes(self)) {
          await save();
          return state;
        }
        if (s.holder) {
          s.toRelease = [...new Set([...s.toRelease, s.holder])].filter((h) => h !== chosen);
          opts.note?.("server.cluster.moved", `This server's copy now goes to ${chosen}.`);
        }
        s.holder = chosen;
        s.sent = null;
        if (s.enabledAt === 0) s.enabledAt = now();
      }
      await releaseOld();
      const b = await opts.newestBundle();
      if (!b) {
        await save();
        return (state = "waiting-for-backup");
      }
      const t = now();
      const relayOnly = !s.endpoints[chosen]?.lan?.length && !s.endpoints[chosen]?.direct?.length;
      const every = relayOnly ? CLUSTER_EVERY_RELAY_MS : CLUSTER_EVERY_DIRECT_MS;
      const current = s.sent && s.sent.holder === chosen && s.sent.archiveId === b.archiveId;
      const due = !s.sent || s.sent.holder !== chosen || t - s.sent.at >= every;
      if (current || !due) {
        state = s.lastError && t - s.lastAttemptAt < DAY ? "failing" : "ok";
      } else {
        // Recheck the signed rights right before sending (the document may have run out while the bundle was read).
        const still = membersNow(chosen);
        if (still === "none" || !still || !still.includes(self) || !still.includes(chosen)) {
          await save();
          return (state = still === "none" ? "needs-pro" : state);
        }
        state = "sending";
        sending = b.archiveId;
        s.lastAttemptAt = t;
        try {
          const path = await send(chosen, b);
          s.sent = { holder: chosen, archiveId: b.archiveId, at: now(), path };
          s.lastOkAt = now();
          s.lastError = null;
          s.failures[chosen] = 0;
          if (s.staleNoted) opts.note?.("server.cluster.fresh", `This server's copy on ${chosen} is up to date again.`);
          s.staleNoted = false;
          state = "ok";
        } catch (e) {
          s.lastError = (e as Error).message;
          s.failures[chosen] = (s.failures[chosen] ?? 0) + 1;
          log(`[cluster-backup] sending to ${chosen} failed: ${s.lastError}`);
          state = "failing";
        } finally {
          sending = null;
        }
      }
      const staleAfter = CLUSTER_STALE_MS + (relayOnly ? 7 * DAY : 0);
      const since = s.lastOkAt || s.enabledAt;
      if (since > 0 && now() - since > staleAfter && !s.staleNoted) {
        s.staleNoted = true;
        opts.note?.(
          "server.cluster.stale",
          s.lastOkAt > 0
            ? `This server's copy on your other servers is more than ${Math.round(staleAfter / DAY)} days old.${s.lastError ? ` The last try said: ${s.lastError}.` : ""}`
            : `This server's copy hasn't reached your other servers yet.${s.lastError ? ` The last try said: ${s.lastError}.` : ""}`,
          false,
        );
      }
      await save();
      return state;
    } finally {
      running = false;
    }
  }

  return {
    tick,
    /** The archive being sent, which retention must not remove. */
    pinnedArchiveIds(): Set<string> {
      const out = new Set<string>();
      if (sending) out.add(sending);
      return out;
    },
    async status() {
      const s = await load();
      return {
        state,
        tier: s.lastTier,
        holder: s.holder,
        sentArchiveId: s.sent?.archiveId ?? null,
        sentAt: s.sent?.at ?? null,
        path: s.sent?.path ?? null,
        lastOkAt: s.lastOkAt || null,
        lastError: s.lastError,
      };
    },
    start(everyMs = 15 * 60_000): () => void {
      const t = setInterval(() => void tick().catch((e: Error) => log(`[cluster-backup] tick failed: ${e.message}`)), everyMs);
      if (typeof t.unref === "function") t.unref();
      return () => clearInterval(t);
    },
  };
}

export type ClusterSource = ReturnType<typeof buildClusterSource>;
