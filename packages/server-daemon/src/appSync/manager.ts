/**
 * The live-sync state machine of one server (docs/app-sync-and-failover.md §2). Each tick, per synced app:
 *
 *   - holds the app's main name (the relay slot)      → primary: promote if it was a standby, start the app;
 *   - doesn't, and a peer answers as primary           → standby: stay paired and streaming (re-clone when told);
 *   - was primary, and a peer is primary at a higher term → demote: stop the app, set the data aside, re-clone.
 *
 * A standby keeps the app out of the gossip election while its primary answers (`inElection`), so a standby earlier in
 * the server order never takes the name from a healthy primary; once the primary stops answering for `takeoverAfterMs`
 * it joins the election, wins the slot and promotes. Every effect goes through `SyncOps`, so this file only decides.
 */
import type { AppSyncOrder } from "@flagship/protocol";

export type SyncRole = "off" | "primary" | "standby" | "cloning" | "demoting";

export interface AppSyncState {
  serviceId: string;
  order: AppSyncOrder;
  role: SyncRole;
  /** The highest term this server has seen for the app. */
  term: number;
  /** Set once a base backup completed and the standby instance runs from it. */
  cloned: boolean;
  /** Last time the current primary answered this standby (ms). */
  primarySeenAt?: number;
  primary?: string;
  lastError?: string;
  changedAt: number;
}

export interface PeerView {
  server: string;
  role: SyncRole;
  term: number;
}

export interface SyncOps {
  /** Does this server hold the app's main name at the relay? */
  holdsRoute(serviceId: string): boolean;
  /** Ask a peer how it sees the app (`/api/app-sync/peer/state`); null when it doesn't answer. */
  peerState(server: string, serviceId: string, s: AppSyncState): Promise<PeerView | null>;
  /** Primary: make this server's instance ready to serve standbys (role, slot, hba). */
  preparePrimary(serviceId: string): Promise<void>;
  /** Standby: base-backup from the primary and start the instance as a standby. */
  cloneFrom(primary: string, serviceId: string, s: AppSyncState): Promise<void>;
  /** Standby: keep the tunnel listener up and the instance running. */
  keepStreaming(primary: string, serviceId: string, s: AppSyncState): Promise<void>;
  /** Promote this server's standby instance and switch the app to the primary's database login. */
  promote(serviceId: string): Promise<void>;
  /** Stop the app and move this server's data aside (kept for recovery). */
  demote(serviceId: string, term: number): Promise<void>;
  startApp(serviceId: string): Promise<void>;
  stopApp(serviceId: string): Promise<void>;
  /** May this account sync this app now (plan)? Primary only; null = unknown (never stops a running sync). */
  planAllows(serviceId: string): Promise<boolean | null>;
  save(s: AppSyncState): Promise<void>;
  event?(serviceId: string, kind: "promoted" | "demoted" | "cloned" | "stopped", detail: string): void;
  log?(m: string): void;
}

export interface ManagerOptions {
  self: string;
  ops: SyncOps;
  /** How long a standby waits after its primary stops answering before it joins the election. */
  takeoverAfterMs?: number;
  now?: () => number;
}

export const DEFAULT_TAKEOVER_AFTER_MS = 60_000;

export function createSyncManager(opts: ManagerOptions) {
  const now = opts.now ?? (() => Date.now());
  const takeoverAfter = opts.takeoverAfterMs ?? DEFAULT_TAKEOVER_AFTER_MS;
  const states = new Map<string, AppSyncState>();
  const ops = opts.ops;

  const set = async (s: AppSyncState, patch: Partial<AppSyncState>): Promise<void> => {
    Object.assign(s, patch, { changedAt: now() });
    await ops.save(s);
  };

  /**
   * The peer that answers as primary at the highest term, among the order's other servers, and the highest term any
   * peer reported. Leaves `s` untouched: the caller compares before it adopts the term.
   */
  async function findPrimary(s: AppSyncState): Promise<{ primary: PeerView | null; maxTerm: number }> {
    let primary: PeerView | null = null;
    let maxTerm = s.term;
    for (const server of s.order.servers) {
      if (server === opts.self) continue;
      const v = await ops.peerState(server, s.serviceId, s).catch(() => null);
      if (!v) continue;
      maxTerm = Math.max(maxTerm, v.term);
      if (v.role === "primary" && (!primary || v.term > primary.term)) primary = v;
    }
    return { primary, maxTerm };
  }

  async function tickOne(s: AppSyncState): Promise<void> {
    const named = s.order.enabled && s.order.servers.includes(opts.self);
    if (!named) {
      if (s.role !== "off") {
        await set(s, { role: "off" });
        ops.event?.(s.serviceId, "stopped", "sync turned off; this copy keeps its data");
      }
      return;
    }

    if (ops.holdsRoute(s.serviceId)) {
      const { primary: peer, maxTerm } = await findPrimary(s);
      // A peer promoted at a higher term while this server still held the name (a stale slot): it wins.
      if (s.role === "primary" && peer && peer.term > s.term) return demote(s, peer.term);
      if (s.role !== "primary") {
        // Never promote under a term a peer already used.
        s.term = maxTerm;
        if ((await ops.planAllows(s.serviceId)) === false && s.role === "off") {
          await set(s, { lastError: "this account's plan doesn't include live sync for this app" });
          return;
        }
        if (s.role === "standby" && s.cloned) {
          await ops.promote(s.serviceId);
          const term = s.term + 1;
          await set(s, { role: "primary", term, cloned: true, primary: opts.self, lastError: undefined });
          ops.event?.(s.serviceId, "promoted", `this server took over the app (term ${term})`);
        } else {
          await set(s, { role: "primary", primary: opts.self, lastError: undefined });
        }
        await ops.preparePrimary(s.serviceId);
        await ops.startApp(s.serviceId);
        return;
      }
      await ops.preparePrimary(s.serviceId);
      return;
    }

    // Not holding the name.
    const { primary, maxTerm } = await findPrimary(s);
    if (s.role === "primary") {
      // Lost the slot. Demote only once a peer is primary at a higher term; until then keep serving what we hold.
      if (primary && primary.term > s.term) return demote(s, primary.term);
      return;
    }
    if (!primary) return; // nobody answers as primary: keep what we have and let the election decide
    await set(s, { primary: primary.server, primarySeenAt: now(), term: maxTerm });
    if (!s.cloned) {
      await set(s, { role: "cloning" });
      try {
        await ops.stopApp(s.serviceId);
        await ops.cloneFrom(primary.server, s.serviceId, s);
        await set(s, { role: "standby", cloned: true, lastError: undefined });
        ops.event?.(s.serviceId, "cloned", `live copy of ${primary.server}`);
      } catch (e) {
        await set(s, { role: "standby", cloned: false, lastError: (e as Error).message });
      }
      return;
    }
    if (s.role !== "standby") await set(s, { role: "standby" });
    await ops.keepStreaming(primary.server, s.serviceId, s).catch((e: Error) => set(s, { lastError: e.message }));
  }

  async function demote(s: AppSyncState, higherTerm: number): Promise<void> {
    await set(s, { role: "demoting", term: higherTerm });
    await ops.stopApp(s.serviceId);
    await ops.demote(s.serviceId, higherTerm);
    await set(s, { role: "standby", cloned: false, primary: undefined });
    ops.event?.(s.serviceId, "demoted", `another server took over at term ${higherTerm}; this copy was set aside and is re-cloning`);
  }

  return {
    states,
    /** Adopt or update an app's order (already verified by the caller). */
    async adopt(order: AppSyncOrder, prior?: AppSyncState): Promise<AppSyncState> {
      const cur = states.get(order.serviceId) ?? prior;
      if (cur && cur.order.issuedAt >= order.issuedAt) return cur;
      const s: AppSyncState = cur
        ? { ...cur, order }
        : { serviceId: order.serviceId, order, role: "off", term: 0, cloned: false, changedAt: now() };
      states.set(order.serviceId, s);
      await ops.save(s);
      return s;
    },
    async tick(): Promise<void> {
      for (const s of states.values()) {
        try {
          await tickOne(s);
        } catch (e) {
          await set(s, { lastError: (e as Error).message });
          ops.log?.(`[app-sync] ${s.serviceId}: ${(e as Error).message}`);
        }
      }
    },
    /**
     * Whether this server should stand in the gossip election for an app: not while it is a standby whose primary
     * answered recently (a healthy primary keeps the name), yes otherwise.
     */
    inElection(serviceId: string): boolean {
      const s = states.get(serviceId);
      if (!s || s.role === "off" || s.role === "primary") return true;
      if (!s.cloned) return false;
      return s.primarySeenAt === undefined || now() - s.primarySeenAt > takeoverAfter;
    },
    /** How this server answers a peer's state probe. */
    view(serviceId: string): PeerView | null {
      const s = states.get(serviceId);
      return s ? { server: opts.self, role: s.role, term: s.term } : null;
    },
  };
}

export type SyncManager = ReturnType<typeof createSyncManager>;
