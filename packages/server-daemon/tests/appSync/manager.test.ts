import { describe, expect, it } from "vitest";
import type { AppSyncOrder } from "@flagship/protocol";
import { createSyncManager, type AppSyncState, type SyncManager, type SyncOps } from "../../src/appSync/manager.js";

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
  const managers = new Map<string, SyncManager>();
  const appRunning = new Map<string, boolean>();
  for (const self of servers) {
    const ops: SyncOps = {
      holdsRoute: () => route.holder === self,
      peerState: async (server) => (up.has(server) ? managers.get(server)!.view(SID) : null),
      preparePrimary: async () => {},
      cloneFrom: async (p) => void log.push(`${self} clone ${p}`),
      keepStreaming: async () => {},
      promote: async () => void log.push(`${self} promote`),
      demote: async (_s, t) => void log.push(`${self} demote ${t}`),
      startApp: async () => void appRunning.set(self, true),
      stopApp: async () => void appRunning.set(self, false),
      planAllows: async () => true,
      save: async (_s: AppSyncState) => {},
    };
    managers.set(self, createSyncManager({ self, ops, now, takeoverAfterMs: 60_000 }));
  }
  const order: AppSyncOrder = { serviceId: SID, enabled: true, servers, issuedAt: 1 };
  return {
    managers,
    route,
    up,
    log,
    appRunning,
    advance: (ms: number) => void (clock += ms),
    async adoptAll(o: AppSyncOrder = order) {
      for (const m of managers.values()) await m.adopt(o);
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

  it("takes over: the standby wins the name, promotes at a higher term and starts the app", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.up.delete(H);
    w.route.holder = C;
    await w.tickUp();
    expect(w.st(C)).toMatchObject({ role: "primary", term: 1 });
    expect(w.log).toContain(`${C} promote`);
    expect(w.appRunning.get(C)).toBe(true);
  });

  it("the old primary comes back without the name, sees the higher term and steps down", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.up.delete(H);
    w.route.holder = C;
    await w.tickUp();
    w.up.add(H);
    await w.managers.get(H)!.tick();
    expect(w.log).toContain(`${H} demote 1`);
    expect(w.appRunning.get(H)).toBe(false);
    await w.managers.get(H)!.tick();
    expect(w.st(H)).toMatchObject({ role: "standby", cloned: true, primary: C });
  });

  it("a stale slot: a primary still holding the name steps down for a peer promoted at a higher term", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.up.delete(H);
    w.route.holder = C;
    await w.tickUp();
    // The relay briefly reports H as the holder again while C is primary at term 1.
    w.up.add(H);
    w.route.holder = H;
    await w.managers.get(H)!.tick();
    expect(w.log).toContain(`${H} demote 1`);
  });

  it("never promotes under a term a peer already used", async () => {
    const w = world([H, C, V]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.tickUp();
    w.up.delete(H);
    w.route.holder = C;
    await w.tickUp();
    w.up.delete(C);
    w.route.holder = V;
    await w.tickUp();
    await w.tickUp();
    expect(w.st(V).term).toBeGreaterThan(1);
  });

  it("an order without this server, or turned off, stops the role and keeps the data", async () => {
    const w = world([H, C]);
    await w.adoptAll();
    w.route.holder = H;
    await w.tickUp();
    await w.adoptAll({ serviceId: SID, enabled: false, servers: [H, C], issuedAt: 2 });
    await w.tickUp();
    expect(w.st(H).role).toBe("off");
    expect(w.st(C).role).toBe("off");
    expect(w.log.some((l) => l.includes("demote"))).toBe(false);
  });

  it("ignores an older order", async () => {
    const w = world([H, C]);
    await w.adoptAll({ serviceId: SID, enabled: true, servers: [H, C], issuedAt: 5 });
    const s = await w.managers.get(H)!.adopt({ serviceId: SID, enabled: false, servers: [H, C], issuedAt: 4 });
    expect(s.order.enabled).toBe(true);
  });
});
