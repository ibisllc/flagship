/**
 * Live sync's rules on one server (docs/app-sync-and-failover.md §2). Leadership is not decided here: the app's
 * leader is whichever server holds its main name, as for every app. When the sync switch is on:
 *
 *   1. The leader is the master. Every other live server with the app installed keeps a copy and doesn't run the app.
 *   2. A copy stands for leadership only when the master hasn't answered for `takeoverAfterMs` and the copy is
 *      complete; leadership then picks among those as it always does.
 *   3. A server that becomes leader promotes its copy at a term one higher than any it has seen, and starts the app.
 *   4. A master that sees a higher term stops the app, sets its data aside and copies from the new master.
 *   5. Switch off: every server keeps the data it has and runs the app on its own, as without sync.
 *
 * Every effect goes through `SyncOps`, so this file only decides.
 */
import type { AppSyncOrder } from "@flagship/protocol";

export type SyncRole = "off" | "primary" | "standby" | "cloning" | "demoting";

export interface AppSyncState {
  serviceId: string;
  /** The owner's newest signed switch, when there is one (it wins over the app's definition). */
  order?: AppSyncOrder;
  orderSignature?: string;
  /** The order's hybrid (quantum-safe) signature, kept so it travels with the order: a strict server requires it. */
  orderPq?: unknown;
  role: SyncRole;
  /** The highest term this server has seen for the app. */
  term: number;
  /** Set once a base backup completed and the copy runs from it. */
  cloned: boolean;
  /** Last time the master answered this copy (ms). */
  primarySeenAt?: number;
  primary?: string;
  /** Why the switch is off or what last went wrong. */
  lastError?: string;
  changedAt: number;
}

export interface PeerView {
  server: string;
  role: SyncRole;
  term: number;
}

export interface SyncSwitch {
  on: boolean;
  /** "owner": the owner's order; "app": the app's definition; "none": neither says on. */
  source: "owner" | "app" | "none";
  /** Why it is off although asked for (the plan, no own database). */
  blocked?: string;
}

export interface SyncOps {
  /** Does this server hold the app's main name (is it the leader)? */
  holdsRoute(serviceId: string): boolean;
  /** The account's other live servers that have the app installed. */
  members(serviceId: string): string[];
  /** The switch for the app now: the owner's order, else the app's definition, then the plan. */
  switchFor(s: AppSyncState): Promise<SyncSwitch>;
  /** Ask a peer how it sees the app; null when it doesn't answer. */
  peerState(server: string, serviceId: string, s: AppSyncState): Promise<PeerView | null>;
  /** Master: make this server's instance ready to feed its copies. */
  preparePrimary(serviceId: string, members: string[]): Promise<void>;
  /** Copy: base-backup from the master and start the instance as a copy. */
  cloneFrom(primary: string, serviceId: string, s: AppSyncState): Promise<void>;
  /** Copy: keep the stream and the files mirror going; the app stays stopped. */
  keepStreaming(primary: string, serviceId: string, s: AppSyncState): Promise<void>;
  /** New leader, or a copy whose switch went off: promote this server's copy under its own names. */
  promote(serviceId: string): Promise<void>;
  /** Stop and set this server's data aside (kept a week). */
  demote(serviceId: string, term: number): Promise<void>;
  startApp(serviceId: string): Promise<void>;
  stopApp(serviceId: string): Promise<void>;
  save(s: AppSyncState): Promise<void>;
  event?(serviceId: string, kind: "promoted" | "demoted" | "cloned" | "stopped", detail: string): void;
  log?(m: string): void;
}

export interface ManagerOptions {
  self: string;
  ops: SyncOps;
  /** How long a copy waits after its master stops answering before it stands for leadership. */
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

  /** The member answering as master at the highest term, and the highest term any member reported. */
  async function findPrimary(s: AppSyncState, members: string[]): Promise<{ primary: PeerView | null; maxTerm: number }> {
    let primary: PeerView | null = null;
    let maxTerm = s.term;
    for (const server of members) {
      const v = await ops.peerState(server, s.serviceId, s).catch(() => null);
      if (!v) continue;
      maxTerm = Math.max(maxTerm, v.term);
      if (v.role === "primary" && (!primary || v.term > primary.term)) primary = v;
    }
    return { primary, maxTerm };
  }

  async function tickOne(s: AppSyncState): Promise<void> {
    if (s.role === "demoting") return demote(s, s.term);
    const sw = await ops.switchFor(s);
    if (!sw.on) {
      if (s.role !== "off") {
        const wasCopy = s.role !== "primary";
        await set(s, { role: "off", lastError: sw.blocked });
        // Rule 5: a copy keeps its data and runs the app on its own.
        if (wasCopy && s.cloned) await ops.promote(s.serviceId).catch((e: Error) => set(s, { lastError: e.message }));
        if (wasCopy) await ops.startApp(s.serviceId).catch(() => {});
        ops.event?.(s.serviceId, "stopped", "sync turned off; this server keeps its data and runs the app on its own");
      } else if (s.lastError !== sw.blocked) {
        await set(s, { lastError: sw.blocked });
      }
      return;
    }
    const members = ops.members(s.serviceId).filter((m) => m !== opts.self);

    if (ops.holdsRoute(s.serviceId)) {
      const { primary: peer, maxTerm } = await findPrimary(s, members);
      // Rule 4: a master at a higher term elsewhere wins, even while this server still holds the name.
      if (s.role === "primary" && peer && peer.term > s.term) return demote(s, peer.term);
      if (s.role !== "primary") {
        if (peer && !s.cloned) return;
        // Rule 3: never promote under a term a member already used.
        s.term = maxTerm;
        if (s.cloned && (s.role === "standby" || s.role === "cloning")) {
          await ops.promote(s.serviceId);
          const term = s.term + 1;
          await set(s, { role: "primary", term, primary: opts.self, lastError: undefined });
          ops.event?.(s.serviceId, "promoted", `this server took over the app with its data (term ${term})`);
        } else {
          // The leader when the switch goes on: its own data is the master copy.
          await set(s, { role: "primary", term: Math.max(1, s.term), primary: opts.self, lastError: undefined });
        }
        await ops.startApp(s.serviceId);
      }
      await ops.preparePrimary(s.serviceId, members);
      return;
    }

    // Not the leader.
    const { primary, maxTerm } = await findPrimary(s, members);
    if (s.role === "primary") {
      if (primary && primary.term >= s.term) return demote(s, primary.term);
      return; // the name moved but nobody is master at a higher term yet: keep serving what this server holds
    }
    if (!primary) return; // no master answers: wait for leadership to settle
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
    ops.event?.(s.serviceId, "demoted", `another server took over at term ${higherTerm}; this server's data was set aside and it is copying again`);
  }

  const blank = (serviceId: string): AppSyncState => ({ serviceId, role: "off", term: 0, cloned: false, changedAt: now() });

  return {
    states,
    /** Track an app (its switch may be on through its definition). */
    ensure(serviceId: string): AppSyncState {
      let s = states.get(serviceId);
      if (!s) {
        s = blank(serviceId);
        states.set(serviceId, s);
      }
      return s;
    },
    /** Take the owner's order (already verified) when it is newer than the one held. */
    async adopt(order: AppSyncOrder, signature: string, pq?: unknown): Promise<{ state: AppSyncState; changed: boolean }> {
      const s = states.get(order.serviceId) ?? blank(order.serviceId);
      states.set(order.serviceId, s);
      if (s.order && s.order.issuedAt >= order.issuedAt) return { state: s, changed: false };
      s.order = order;
      s.orderSignature = signature;
      s.orderPq = pq ?? undefined;
      await set(s, {});
      return { state: s, changed: true };
    },
    forget(serviceId: string): void {
      states.delete(serviceId);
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
    /** Rule 2: whether this server may stand for the app's leadership. */
    inElection(serviceId: string): boolean {
      const s = states.get(serviceId);
      if (!s || s.role === "off" || s.role === "primary") return true;
      if (!s.cloned) return false;
      return s.primarySeenAt === undefined || now() - s.primarySeenAt > takeoverAfter;
    },
    view(serviceId: string): PeerView | null {
      const s = states.get(serviceId);
      return s ? { server: opts.self, role: s.role, term: s.term } : null;
    },
  };
}

export type SyncManager = ReturnType<typeof createSyncManager>;
