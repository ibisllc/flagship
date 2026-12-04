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
 * The crown (§10): only the server `.com` crowned for the app at its term writes. A leader asks for the crown before
 * it promotes or starts the app; without it the app stays stopped and its data is kept. A crowned server keeps the
 * crown until it learns of a crown at a higher term (from `.com` or a peer carrying the signed crown), then steps
 * down: rule 4. Crowns are lazy: one that `.com` can't be asked about stays.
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
  /** The newest crown this server has seen for the app (verified; `raw` is the signed crown, relayed to peers). */
  crown?: Crown;
  changedAt: number;
}

export interface Crown {
  term: number;
  holder: string;
  raw?: unknown;
}

/** `.com`'s answer to a crown request: whether this server got it, and the crown `.com` holds now. */
export interface CrownAnswer {
  granted: boolean;
  crown: Crown | null;
  /** `direct-preferred`: the app has a direct name and a direct-capable sibling takes the crown first. */
  reason?: string;
}

export interface PeerView {
  server: string;
  role: SyncRole;
  term: number;
  /** The newest crown the peer has seen (already verified by the caller). */
  crown?: Crown;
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
  /**
   * Ask `.com` for the crown at `term` (0: only ask what it holds). Null when `.com` can't be reached or its answer
   * doesn't verify: then nothing changes (leases are lazy).
   */
  claimCrown(serviceId: string, term: number): Promise<CrownAnswer | null>;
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
/**
 * How long a copy stays out of the app's election after `.com` answered `direct-preferred` (a direct-capable sibling
 * should lead, so the app's direct name keeps working): longer than `.com`'s own window (DIRECT_PREFER_WINDOW_MS,
 * 120 s), so when the sibling never takes over, this copy's next claim is granted.
 */
export const DIRECT_DEFER_MS = 150_000;
/** How often a primary renews (or checks) its crown at `.com`; `.com` treats a crown unrenewed for 90 s as stale. */
export const CROWN_CHECK_MS = 30_000;
/** `lastError` of a master that has no crown yet (the status shows it). */
export const NOT_CROWNED = "Waiting for flagshipserver.com to confirm this server as the one that writes this app's data.";

export function createSyncManager(opts: ManagerOptions) {
  const now = opts.now ?? (() => Date.now());
  const takeoverAfter = opts.takeoverAfterMs ?? DEFAULT_TAKEOVER_AFTER_MS;
  const states = new Map<string, AppSyncState>();
  const ops = opts.ops;
  const crownCheckedAt = new Map<string, number>();
  /** Apps whose crown this process has asked `.com` about at least once (reached or not): until then, no writes. */
  const asked = new Set<string>();
  /** Apps this copy stands down for until then: `.com` prefers a direct-capable sibling for the crown. */
  const deferredUntil = new Map<string, number>();
  const deferred = (id: string) => (deferredUntil.get(id) ?? 0) > now();

  const set = async (s: AppSyncState, patch: Partial<AppSyncState>): Promise<void> => {
    Object.assign(s, patch, { changedAt: now() });
    await ops.save(s);
  };

  /** Keep a crown when it is newer than the one held (a strictly higher term). */
  async function learn(s: AppSyncState, c: Crown | null | undefined): Promise<void> {
    if (!c || !Number.isSafeInteger(c.term) || c.term < 1) return;
    if (s.crown && c.term <= s.crown.term) return;
    await set(s, { crown: { term: c.term, holder: c.holder, ...(c.raw !== undefined ? { raw: c.raw } : {}) } });
  }

  /** This server writes the app: master at the crown's term, and the crown names it. */
  const crowned = (s: AppSyncState): boolean =>
    s.role === "primary" && !!s.crown && s.crown.holder === opts.self && s.crown.term === s.term;

  /** A crown names another server at this server's term or later, or any server at a higher term. */
  const lostCrown = (s: AppSyncState): boolean =>
    !!s.crown && (s.crown.term > s.term || (s.crown.holder !== opts.self && s.crown.term >= s.term));

  /** The member answering as master at the highest term, and the highest term any member reported. */
  async function findPrimary(s: AppSyncState, members: string[]): Promise<{ primary: PeerView | null; maxTerm: number }> {
    let primary: PeerView | null = null;
    let maxTerm = s.term;
    for (const server of members) {
      const v = await ops.peerState(server, s.serviceId, s).catch(() => null);
      if (!v) continue;
      await learn(s, v.crown);
      maxTerm = Math.max(maxTerm, v.term);
      if (v.role === "primary" && (!primary || v.term > primary.term)) primary = v;
    }
    return { primary, maxTerm };
  }

  async function askCrown(s: AppSyncState, term: number): Promise<CrownAnswer | null> {
    const r = await ops.claimCrown(s.serviceId, term).catch(() => null);
    asked.add(s.serviceId);
    if (r) {
      crownCheckedAt.set(s.serviceId, now());
      await learn(s, r.crown);
    }
    return r;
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
    const holds = ops.holdsRoute(s.serviceId);
    const { primary: peer, maxTerm } = await findPrimary(s, members);

    if (s.role === "primary") {
      // Renew while leading; otherwise only ask (renewing would keep the crown from the server that now leads).
      // The first look after a start always asks: a server that was away learns of a newer crown before it writes.
      const firstLook = !asked.has(s.serviceId);
      if (firstLook || !crowned(s) || now() - (crownCheckedAt.get(s.serviceId) ?? 0) >= CROWN_CHECK_MS) await askCrown(s, holds ? s.term : 0);
      // Rule 4: a higher crown, or a master at a higher term, wins, even while this server still holds the name.
      if (lostCrown(s)) return demote(s, s.crown!.term);
      if (peer && peer.term > s.term) return demote(s, peer.term);
      if (!crowned(s)) {
        // Master without the crown (state from before the crown, or `.com` not reached yet): the app stays stopped
        // and the data stays; it starts once `.com` crowns this server.
        await ops.stopApp(s.serviceId).catch(() => {});
        if (s.lastError !== NOT_CROWNED) await set(s, { lastError: NOT_CROWNED });
        return;
      }
      // Held at start (or until crowned): the crown stands (lazy, also when `.com` wasn't reached), so it runs now.
      if (s.lastError === NOT_CROWNED || firstLook) {
        if (s.lastError === NOT_CROWNED) await set(s, { lastError: undefined });
        await ops.startApp(s.serviceId);
      }
      if (holds) await ops.preparePrimary(s.serviceId, members);
      return;
    }

    if (holds && !(peer && !s.cloned) && !deferred(s.serviceId)) {
      // A copy (or the leader when the switch goes on) asks for the crown before it writes anything.
      const crownedElsewhere = !!s.crown && s.crown.holder !== opts.self;
      const isCopy = s.cloned && (s.role === "standby" || s.role === "cloning");
      // A server whose data isn't a copy of the crowned master's never takes the crown from it.
      if (isCopy || !crownedElsewhere) {
        // Rule 3: never under a term a member or a crown already used.
        const seen = Math.max(maxTerm, s.term, s.crown?.term ?? 0);
        const term = isCopy ? seen + 1 : s.crown && s.crown.holder === opts.self ? s.crown.term : Math.max(1, seen);
        const r = await askCrown(s, term);
        if (r?.reason === "direct-preferred") {
          deferredUntil.set(s.serviceId, now() + DIRECT_DEFER_MS);
          ops.log?.(`[app-sync] ${s.serviceId}: a server with direct access takes over first; standing down for a moment`);
        }
        if (r?.granted && r.crown && r.crown.holder === opts.self && r.crown.term === term) {
          if (isCopy) await ops.promote(s.serviceId);
          await set(s, { role: "primary", term, primary: opts.self, lastError: undefined });
          if (isCopy) ops.event?.(s.serviceId, "promoted", `this server took over the app with its data (term ${term})`);
          await ops.startApp(s.serviceId);
          await ops.preparePrimary(s.serviceId, members);
          return;
        }
        // Not crowned: follow the crowned master below when it answers; otherwise wait, data kept.
      }
    }
    // With the switch on, only the crowned master writes: an app still running here on its own stops (data kept).
    if (s.role === "off") await ops.stopApp(s.serviceId).catch(() => {});

    // A copy: it follows only the master the newest crown names (any master while no crown is known yet).
    const primary = peer && peer.role === "primary" && (!s.crown || (peer.server === s.crown.holder && peer.term >= s.crown.term)) ? peer : null;
    if (!primary) return; // no crowned master answers: wait for leadership and the crown to settle
    await set(s, { primary: primary.server, primarySeenAt: now(), term: Math.max(maxTerm, s.term) });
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
    /** Take a crown a peer or `.com` handed over (already verified). */
    async learnCrown(serviceId: string, c: Crown): Promise<void> {
      const s = states.get(serviceId);
      if (s) await learn(s, c);
    },
    /** Whether this server may write the app now: master, and the crown it holds names it at its term. */
    writeLead(serviceId: string): boolean {
      const s = states.get(serviceId);
      return !!s && crowned(s) && asked.has(serviceId);
    },
    inElection(serviceId: string): boolean {
      const s = states.get(serviceId);
      if (!s || s.role === "off" || s.role === "primary") return true;
      if (!s.cloned || deferred(serviceId)) return false;
      return s.primarySeenAt === undefined || now() - s.primarySeenAt > takeoverAfter;
    },
    view(serviceId: string): PeerView | null {
      const s = states.get(serviceId);
      return s ? { server: opts.self, role: s.role, term: s.term, ...(s.crown ? { crown: s.crown } : {}) } : null;
    },
  };
}

export type SyncManager = ReturnType<typeof createSyncManager>;
