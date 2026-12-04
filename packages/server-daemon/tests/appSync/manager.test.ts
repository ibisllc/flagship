import { describe, expect, it } from "vitest";
import { decideCrownClaim, type AppSyncOrder, type CrownRow } from "@flagship/protocol";
import { createSyncManager, type AppSyncState, type SyncManager, type SyncOps, type SyncSwitch } from "../../src/appSync/manager.js";

const SID = "alice--notes";
const H = "home.alice.flagship.services";
const C = "cabin.alice.flagship.services";
const V = "vps.alice.flagship.services";

/** A tiny world: which server holds the name, who is up, and each server's manager. */
function world(servers: string[]) {
  let clock = 1_000_000;
  const now = () => clock;
  const route: { holder: string | null } = { holder: null };
  const up = new Set(servers);
  const log: string[] = [];
  const failDemotion = { current: false };
  const managers = new Map<string, SyncManager>();
  const appRunning = new Map<string, boolean>();
  const sw: { current: SyncSwitch } = { current: { on: true, source: "owner" } };
  /** `.com`: the crown row (the D1 compare-and-set) and which servers can reach it. Per-server route views allow a partition. */
  const com: { row: CrownRow | null; reach: Set<string>; claims: string[]; prefer: string | null; preferUntil: number } = { row: null, reach: new Set(servers), claims: [], prefer: null, preferUntil: 0 };
  const routeView = new Map<string, boolean>();
  const opsOf = new Map<string, SyncOps>();
  for (const self of servers) {
    const ops: SyncOps = {
      holdsRoute: () => routeView.get(self) ?? route.holder === self,
      claimCrown: async (_id, term) => {
        if (!com.reach.has(self)) return null;
        com.claims.push(`${self}@${term}`);
        const crownOf = (r: CrownRow | null) => (r ? { term: r.term, holder: r.holder } : null);
        if (term === 0) return { granted: com.row?.holder === self, crown: crownOf(com.row) };
        const d = decideCrownClaim(com.row, { term, holder: self, at: clock }, clock);
        if (d.kind === "refuse") return { granted: false, crown: crownOf(com.row) };
        // `.com`'s direct-name preference on failover (control-plane appSyncCrown.ts), for a bounded window.
        if (d.kind === "replace" && com.prefer && com.prefer !== self && clock < com.preferUntil) {
          return { granted: false, crown: crownOf(com.row), reason: "direct-preferred" };
        }
        com.row = d.row;
        return { granted: true, crown: crownOf(com.row) };
      },
      members: () => servers.filter((x) => x !== self),
      switchFor: async () => sw.current,
      peerState: async (server) => (up.has(server) ? managers.get(server)!.view(SID) : null),
      preparePrimary: async () => {},
      cloneFrom: async (p) => void log.push(`${self} clone ${p}`),
      keepStreaming: async () => {},
      promote: async () => void log.push(`${self} promote`),
      demote: async (_s, t) => {
        log.push(`${self} demote ${t}`);
        if (failDemotion.current) throw new Error("database unavailable");
      },
      startApp: async () => void appRunning.set(self, true),
      stopApp: async () => void appRunning.set(self, false),
      save: async (_s: AppSyncState) => {},
    };
    opsOf.set(self, ops);
    managers.set(self, createSyncManager({ self, ops, now, takeoverAfterMs: 60_000 }));
  }
  const order: AppSyncOrder = { serviceId: SID, enabled: true, issuedAt: 1 };
  return {
    managers,
    com,
    routeView,
    failDemotion,
    route,
    up,
    log,
    appRunning,
    advance: (ms: number) => void (clock += ms),
    /** A server goes down: no peer and no `.com` reaches it. */
    kill(x: string) {
      up.delete(x);
      com.reach.delete(x);
    },
    revive(x: string) {
      up.add(x);
      com.reach.add(x);
    },
    /** A daemon restart: the saved state stays, the process's memory (first look) goes. */
    restart(x: string) {
      const old = managers.get(x)!;
      const saved = old.states.get(SID)!;
      const fresh = createSyncManager({ self: x, ops: opsOf.get(x)!, now, takeoverAfterMs: 60_000 });
      fresh.states.set(SID, saved);
      managers.set(x, fresh);
    },
    /** H leads and is crowned, C copies; H dies, C takes over at term 2 once H's crown is stale. */
    async failover() {
      for (const m of managers.values()) await m.adopt(order, "00");
      route.holder = H;
      for (const [x, m] of managers) if (up.has(x)) await m.tick();
      for (const [x, m] of managers) if (up.has(x)) await m.tick();
      up.delete(H);
      com.reach.delete(H);
      route.holder = C;
      clock += 91_000;
      for (const [x, m] of managers) if (up.has(x)) await m.tick();
    },
    sw,
    async adoptAll(o: AppSyncOrder = order) {
      for (const m of managers.values()) await m.adopt(o, "00");
    },
    async tickUp() {
      for (const [s, m] of managers) if (up.has(s)) await m.tick();
    },
    st: (s: string) => managers.get(s)!.states.get(SID)!,
  };
}

describe("app sync manager (docs/app-sync-and-failover.md §2)", () => {
  it("the name holder is primary; the other clones and streams", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    expect(w.st(H).role).toBe("primary");
    expect(w.st(C)).toMatchObject({ role: "standby", cloned: true, primary: H });
    expect(w.log).toContain(`${C} clone ${H}`);
    expect(w.appRunning.get(C)).toBe(false);
  });

  it("a standby stays out of the election while its primary answers, joins once it stops", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    expect(w.managers.get(C)!.inElection(SID)).toBe(false);
    w.up.delete(H);
    w.advance(30_000);
    await w.tickUp();
    expect(w.managers.get(C)!.inElection(SID)).toBe(false);
    w.advance(31_000);
    expect(w.managers.get(C)!.inElection(SID)).toBe(true);
  });

  it("takes over: the standby wins the name, gets the crown once the old one is stale, promotes and starts the app", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.kill(H);
    w.route.holder = C;
    await w.tickUp();
    // H renewed moments ago: `.com` keeps its crown, so C holds the app stopped and keeps its copy.
    expect(w.st(C)).toMatchObject({ role: "standby", cloned: true });
    expect(w.appRunning.get(C)).toBe(false);
    w.advance(91_000);
    await w.tickUp();
    expect(w.st(C)).toMatchObject({ role: "primary", term: 2 });
    expect(w.com.row).toMatchObject({ term: 2, holder: C });
    expect(w.log).toContain(`${C} promote`);
    expect(w.appRunning.get(C)).toBe(true);
  });

  it("direct-preferred: a copy without direct access stands down so a direct-capable copy takes the crown; later it may", async () => {
    const w = world([H, C, V]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.kill(H);
    w.advance(91_000);
    // C won the name, but `.com` prefers V (direct-capable) for a while.
    w.com.prefer = V;
    w.com.preferUntil = 1_000_000 + 91_000 + 120_000;
    w.route.holder = C;
    await w.tickUp();
    expect(w.st(C)).toMatchObject({ role: "standby" });
    expect(w.managers.get(C)!.inElection(SID)).toBe(false);
    expect(w.appRunning.get(C)).toBe(false);
    // Gossip moves the name to V, which is crowned at once; C copies from it.
    w.route.holder = V;
    await w.tickUp();
    await w.tickUp();
    expect(w.st(V)).toMatchObject({ role: "primary", term: 2 });
    expect(w.com.row).toMatchObject({ holder: V, term: 2 });
    expect(w.st(C)).toMatchObject({ role: "standby", primary: V });
  });

  it("direct-preferred is bounded: with the preferred copy never claiming, the other copy is crowned after the wait", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.kill(H);
    w.advance(91_000);
    w.com.prefer = V;
    w.com.preferUntil = 1_000_000 + 91_000 + 120_000;
    w.route.holder = C;
    await w.tickUp();
    expect(w.st(C).role).toBe("standby");
    w.advance(151_000);
    expect(w.managers.get(C)!.inElection(SID)).toBe(true);
    await w.tickUp();
    expect(w.st(C)).toMatchObject({ role: "primary", term: 2 });
    expect(w.appRunning.get(C)).toBe(true);
  });

  it("the old primary comes back without the name, learns the higher crown from .com and steps down, keeping its data", async () => {
    const w = world([H, C]);
    await w.failover();
    // H returns; its peer can't be reached yet (only `.com` tells it).
    w.revive(H);
    w.up.delete(C);
    w.restart(H);
    await w.managers.get(H)!.tick();
    expect(w.log).toContain(`${H} demote 2`);
    expect(w.appRunning.get(H)).toBe(false);
    expect(w.log.some((l) => l.startsWith(`${H} drop`))).toBe(false);
    expect(w.st(H)).toMatchObject({ role: "standby", cloned: false, crown: { term: 2, holder: C } });
    w.up.add(C);
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "standby", cloned: true, primary: C });
    expect(w.log).toContain(`${H} clone ${C}`);
  });

  it("the old primary still holding the name renews at its old term, is refused and steps down", async () => {
    const w = world([H, C]);
    await w.failover();
    w.revive(H);
    w.route.holder = H;
    w.restart(H);
    await w.managers.get(H)!.tick();
    expect(w.log).toContain(`${H} demote 2`);
    expect(w.com.row).toMatchObject({ term: 2, holder: C });
  });

  it("a peer relays the higher crown: the old primary steps down with .com out of reach", async () => {
    const w = world([H, C]);
    await w.failover();
    w.revive(H);
    w.com.reach.delete(H);
    w.restart(H);
    await w.managers.get(H)!.tick();
    expect(w.log).toContain(`${H} demote 2`);
  });

  it("a primary that learns of a crown naming another server at its term steps down", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    Object.assign(w.st(H), { role: "primary", term: 2, primary: H, crown: { term: 1, holder: H } });
    Object.assign(w.st(C), { role: "primary", term: 2, primary: C, crown: { term: 2, holder: C } });
    w.com.row = { term: 2, holder: C, grantedAt: 0, confirmedAt: 0 };
    w.route.holder = C;
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "standby", term: 2, cloned: false });
    expect(w.appRunning.get(H)).toBe(false);
  });

  it("does not resurrect a primary when a demotion fails and its peer disappears", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    Object.assign(w.st(H), { role: "primary", term: 1, primary: H, crown: { term: 1, holder: H } });
    Object.assign(w.st(C), { role: "primary", term: 2, primary: C, crown: { term: 2, holder: C } });
    w.com.row = { term: 2, holder: C, grantedAt: 0, confirmedAt: 0 };
    w.route.holder = C;
    w.failDemotion.current = true;
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "demoting", term: 2 });
    w.up.delete(C);
    w.route.holder = H;
    w.sw.current = { on: false, source: "owner" };
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "demoting", term: 2 });
    expect(w.appRunning.get(H)).toBe(false);
    w.failDemotion.current = false;
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "standby", cloned: false });
  });

  it("never promotes under a term a peer or a crown already used", async () => {
    const w = world([H, C, V]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.kill(H);
    w.route.holder = C;
    w.advance(91_000);
    await w.tickUp();
    expect(w.st(C).term).toBe(2);
    w.kill(C);
    w.route.holder = V;
    w.advance(91_000);
    await w.tickUp();
    await w.tickUp();
    expect(w.st(V)).toMatchObject({ role: "primary", term: 3 });
  });

  it("switch off: every server keeps its data and runs the app on its own (no set-aside)", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.sw.current = { on: false, source: "owner" };
    await w.tickUp();
    expect(w.st(H).role).toBe("off");
    expect(w.st(C).role).toBe("off");
    expect(w.log).toContain(`${C} promote`);
    expect(w.appRunning.get(C)).toBe(true);
    expect(w.log.some((l) => l.includes("demote"))).toBe(false);
  });

  it("the plan or a shared database holds the switch back with a reason", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.sw.current = { on: false, source: "app", blocked: "Live sync is part of Pro" };
    w.route.holder = H;
    await w.tickUp();
    expect(w.st(H)).toMatchObject({ role: "off", lastError: "Live sync is part of Pro" });
  });

  it("ignores an older order", async () => {
    const w = world([H, C]);
    await w.adoptAll({ serviceId: SID, enabled: true, issuedAt: 5 });
    const r = await w.managers.get(H)!.adopt({ serviceId: SID, enabled: false, issuedAt: 4 }, "00");
    expect(r.changed).toBe(false);
    expect(r.state.order?.enabled).toBe(true);
  });
  it("partition: both servers think they hold the name and can't reach each other; at most one writes", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    expect(w.st(C)).toMatchObject({ role: "standby", cloned: true });
    // The reproduced partition (0.5-RESUME §10): peers unreachable, both see themselves as the route holder.
    w.up.clear();
    w.routeView.set(H, true);
    w.routeView.set(C, true);
    const writers = () => [H, C].filter((x) => w.managers.get(x)!.writeLead(SID));
    for (let i = 0; i < 12; i++) {
      w.advance(20_000);
      for (const x of [H, C]) await w.managers.get(x)!.tick();
      expect(writers().length).toBeLessThanOrEqual(1);
    }
    expect(writers()).toEqual([H]);
    expect(w.appRunning.get(C)).toBe(false);
    expect(w.log.some((l) => l === `${C} promote`)).toBe(false);
  });

  it("partition: the writer loses .com too; the other is crowned after the stale window and the first steps down when it learns", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.up.clear();
    w.routeView.set(H, true);
    w.routeView.set(C, true);
    w.com.reach.delete(H);
    w.advance(91_000);
    await w.managers.get(C)!.tick();
    expect(w.managers.get(C)!.writeLead(SID)).toBe(true);
    // Lazy: H, cut off from `.com` and from C, keeps the crown it holds until it learns of the higher one.
    w.com.reach.add(H);
    w.advance(31_000);
    await w.managers.get(H)!.tick();
    expect(w.managers.get(H)!.writeLead(SID)).toBe(false);
    expect(w.log).toContain(`${H} demote 2`);
  });

  it("without .com a leader never starts writing (no crown), and a crowned one keeps writing (lazy)", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.com.reach.clear();
    w.route.holder = H;
    await w.tickUp();
    expect(w.st(H).role).not.toBe("primary");
    expect(w.appRunning.get(H)).not.toBe(true);
    w.com.reach.add(H);
    w.com.reach.add(C);
    await w.tickUp();
    expect(w.managers.get(H)!.writeLead(SID)).toBe(true);
    w.com.reach.clear();
    w.advance(120_000);
    await w.tickUp();
    expect(w.managers.get(H)!.writeLead(SID)).toBe(true);
    expect(w.appRunning.get(H)).toBe(true);
  });

  it("a restart holds the app until the first look, then starts a crowned master's app even with .com away", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    w.restart(H);
    expect(w.managers.get(H)!.writeLead(SID)).toBe(false);
    w.appRunning.set(H, false);
    w.com.reach.clear();
    await w.managers.get(H)!.tick();
    expect(w.managers.get(H)!.writeLead(SID)).toBe(true);
    expect(w.appRunning.get(H)).toBe(true);
  });
});
