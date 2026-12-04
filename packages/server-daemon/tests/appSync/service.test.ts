import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  appSyncCrownRequestBytes,
  hybridSigKeygen,
  hybridSign,
  hybridVerify,
  TAG_APP_SYNC_CROWN_REQUEST,
  appSyncHelloBytes,
  decideCrownClaim,
  ed,
  parseAppSyncHello,
  signAppSyncCrown,
  signAppSyncOrder,
  verifyCaSignedAppSyncCrown,
  type AppSyncCrown,
  type AppSyncOrder,
  type CrownRow,
} from "@flagship/protocol";
import { SYNC_PLAN_REFUSED, SYNC_PLAN_UNKNOWN, buildAppSyncService } from "../../src/appSync/service.js";
import { syncHelloBytes, type SyncHello } from "../../src/appSync/wire.js";

const H = "home.alice.flagship.services";
const C = "cabin.alice.flagship.services";
const SID = "alice--notes";
const owner = { privateKey: new Uint8Array(32).fill(7), publicKey: ed.getPublicKey(new Uint8Array(32).fill(7)) };
const cabinKey = new Uint8Array(32).fill(9);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const creds = (profile: "dedicated" | undefined) => ({ creator: "alice", slug: "notes", postgres: { main: { url: "postgresql://r:pw-aaaaaaaaaaaaaaaa@h:1/d", database: "d", role: "r", ...(profile ? { profile } : {}) } } });

// The CA's hybrid key and the ca-track holder of the shared vectors (tools/feature-rights-vectors.ts).
const K = JSON.parse(readFileSync(new URL("../../../protocol/test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const caKey = { edSeed: Uint8Array.from(Buffer.from(K.caEd25519SeedHex, "hex")), mldsaSeed: Uint8Array.from(Buffer.from(K.caMldsaSeedHex, "hex")), caPq: K.caPq };
const caChain = { authorizedCaKeys: () => [K.caEd25519PubHex as string] };
const caOpts = { holderBindings: [K.holderBinding], pinnedMandateHash: "cd".repeat(32), caLeasePqPin: K.pin };
const signedCrowns = new Map<string, AppSyncCrown>();
const boxKey = new Uint8Array(32).fill(3);
/** keyd's two box keys: the STK seed and its ML-DSA-65 seed (the crown request is hybrid only). */
const boxSecret = Uint8Array.from([...boxKey, ...new Uint8Array(32).fill(0x43)]);
const boxHybridPub = hybridSigKeygen(boxKey, boxSecret.subarray(32)).publicKey;

/** A stand-in for `.com`'s crown route: the same compare-and-set rule, CA-signed answers, the box's hello checked. */
function fakeCom(now: () => number, o: { direct?: boolean; down?: boolean } = {}) {
  const state: { row: CrownRow | null; direct: boolean; down: boolean } = { row: null, direct: o.direct ?? false, down: o.down ?? false };
  const sign = (r: CrownRow | null) => {
    if (!r) return null;
    const k = `${r.term}|${r.holder}|${r.grantedAt}`;
    const hit = signedCrowns.get(k);
    if (hit) return hit;
    const c = signAppSyncCrown({ username: "alice", serviceId: SID, term: r.term, holder: r.holder, issuedAt: r.grantedAt }, caKey);
    signedCrowns.set(k, c);
    return c;
  };
  return {
    state,
    crown: {
      host: "flagshipserver.com",
      post: async (_path: string, body: string) => {
        if (state.down) throw new Error("unreachable");
        const b = JSON.parse(body) as { hello: unknown; pqSignature?: { suite?: string; signature?: string } };
        const h = parseAppSyncHello(b.hello)!;
        try {
          if (b.pqSignature?.suite !== "hybrid-ed25519-mldsa65/v1") throw new Error("not hybrid");
          hybridVerify(boxHybridPub, TAG_APP_SYNC_CROWN_REQUEST, appSyncCrownRequestBytes(h), Buffer.from(b.pqSignature.signature ?? "", "hex"));
        } catch {
          return new Response("{}", { status: 403 });
        }
        if (h.term === 0) return Response.json({ granted: state.row?.holder === h.from, crown: sign(state.row) });
        if (state.direct) return Response.json({ code: "sync-direct-access", error: "direct" }, { status: 409 });
        const d = decideCrownClaim(state.row, { term: h.term, holder: h.from, at: now() }, now());
        if (d.kind === "refuse") return Response.json({ granted: false, crown: sign(state.row) });
        state.row = d.row;
        return Response.json({ granted: true, crown: sign(state.row) });
      },
      verify: (c: AppSyncCrown) => verifyCaSignedAppSyncCrown(c, caChain, c.issuedAt, caOpts).ok,
      signHybrid: (m: Uint8Array) => hybridSign(boxSecret, TAG_APP_SYNC_CROWN_REQUEST, m),
    },
    sign,
  };
}

function make(o: { tier?: "free" | "hobby" | "maker" | null; profile?: "dedicated"; holds?: boolean; peer?: (url: string) => unknown; appSwitch?: boolean; refreshPlan?: () => Promise<unknown>; com?: { direct?: boolean; down?: boolean }; directApps?: string[]; running?: Map<string, boolean>; syncApps?: () => number | "unlimited" | null; syncAppsRunning?: () => number | "unlimited" | null | "ended" } = {}) {
  let t = 1_800_000_000_000;
  const com = fakeCom(() => t, o.com);
  const svc = buildAppSyncService({
    self: H,
    dataDir: mkdtempSync(join(tmpdir(), "appsync-")),
    username: "alice",
    ownerIrkPub: owner.publicKey,
    holdsRoute: () => o.holds ?? true,
    signAsBox: (m) => ed.sign(m, new Uint8Array(32).fill(3)),
    resolveCallerKey: async (s) => (s === C ? ed.getPublicKey(cabinKey) : null),
    fetch: async (url) => (o.peer ? new Response(JSON.stringify(o.peer(url)), { status: 200 }) : new Response("{}", { status: 503 })),
    instance: async () => ({ key: "a".repeat(24), adminPassword: "x".repeat(24), diskBytes: 1 << 30, host: "127.0.0.1", port: 1 }),
    ensureInstance: async () => {},
    credentials: () => creds("profile" in o ? o.profile : "dedicated"),
    installed: (id) => id === SID,
    stopApp: async (id) => void o.running?.set(id, false),
    startApp: async (id) => void o.running?.set(id, true),
    crown: com.crown,
    ...(o.directApps ? { directApps: () => new Set(o.directApps) } : {}),
    network: "flagship-apps",
    gateway: () => null,
    portFor: async () => 40000,
    tier: () => ("tier" in o ? o.tier! : "maker"),
    ...(o.syncApps ? { syncApps: o.syncApps } : {}),
    ...(o.syncAppsRunning ? { syncAppsRunning: o.syncAppsRunning } : {}),
    refreshPlan: o.refreshPlan,
    members: (id) => (id === SID ? [C] : []),
    appSwitch: () => o.appSwitch ?? false,
    installedApps: () => [SID],
    note: () => {},
    cmd: { run: async () => {}, capture: async () => ({ stdout: "", stderr: "" }) },
    log: () => {},
    now: () => t,
  });
  return { svc, com, advance: (ms: number) => (t += ms), now: () => t };
}
const helloReq = (m: ReturnType<typeof make>, over: Partial<SyncHello> = {}, key = cabinKey, channel = "state") => {
  const h: SyncHello = { from: C, to: H, serviceId: SID, channel: channel as SyncHello["channel"], orderIssuedAt: 0, term: 0, issuedAt: m.now(), ...over };
  return { method: "POST", path: `/api/app-sync/peer/${channel}`, headers: {}, body: Buffer.from(JSON.stringify({ hello: h, signature: hex(ed.sign(syncHelloBytes(h), key)) })) };
};
const order = (now: number, over: Partial<AppSyncOrder> = {}): AppSyncOrder => ({ serviceId: SID, enabled: true, issuedAt: now, ...over });
const post = (o: AppSyncOrder, sig = hex(signAppSyncOrder(o, owner))) => ({ method: "POST", path: "/api/screens/app-sync/order", headers: {}, body: Buffer.from(JSON.stringify({ order: o, signature: sig })) });
const send = (svc: ReturnType<typeof make>["svc"], o: AppSyncOrder, sig?: string) => svc.screensHandle("/api/screens/app-sync/order", "POST", post(o, sig), { companion: false });

describe("app sync service: the owner's order", () => {
  it("adopts a signed order naming this server", async () => {
    const m = make();
    const r = await send(m.svc, order(m.now()));
    expect(r!.status).toBe(200);
    expect(JSON.parse(String(r!.body))).toMatchObject({ serviceId: SID, on: true, source: "owner", members: [C] });
  });
  it("refuses a forged, stale, foreign or replayed order", async () => {
    const m = make();
    expect((await send(m.svc, order(m.now()), "00".repeat(64)))!.status).toBe(403);
    expect((await send(m.svc, order(m.now() - 11 * 60_000)))!.status).toBe(403);
    expect((await send(m.svc, order(m.now(), { serviceId: "alice--other" })))!.status).toBe(409);
    const o = order(m.now());
    expect((await send(m.svc, o))!.status).toBe(200);
    expect((await send(m.svc, o))!.status).toBe(409);
  });
  it("refuses a companion session", async () => {
    const m = make();
    const r = await m.svc.screensHandle("/api/screens/app-sync/order", "POST", post(order(m.now())), { companion: true });
    expect(r!.status).toBe(403);
  });
  it("keeps the owner's switch but holds it back without the app's own database, and says why", async () => {
    const m = make({ profile: undefined });
    const r = await send(m.svc, order(m.now()));
    expect(r!.status).toBe(200);
    const v = JSON.parse(String(r!.body));
    expect(v.on).toBe(false);
    expect(v.blocked).toMatch(/shared database/);
  });
  it("refreshes a stale Free plan before deciding whether sync can start", async () => {
    const options: { tier: "free" | "hobby"; refreshPlan?: () => Promise<void> } = { tier: "free" };
    options.refreshPlan = async () => { options.tier = "hobby"; };
    const m = make(options);
    const response = await send(m.svc, order(m.now()));
    expect(JSON.parse(String(response!.body))).toMatchObject({ on: true });
  });
  it("keeps sync blocked when refreshing the Free plan fails", async () => {
    const m = make({ tier: "free", refreshPlan: async () => { throw new Error("offline"); } });
    const response = await send(m.svc, order(m.now()));
    expect(JSON.parse(String(response!.body))).toMatchObject({ on: false });
  });
  it("a plan without room holds it back, in a sentence that names no tier", async () => {
    const m = make({ tier: "free" });
    const v = JSON.parse(String((await send(m.svc, order(m.now())))!.body));
    expect(v).toMatchObject({ on: false, blocked: SYNC_PLAN_REFUSED });
    expect(v.blocked).not.toMatch(/Pro/);
  });

  it("signed rights: a new sync needs a fresh document; unknown waits with its own sentence", async () => {
    const m = make({ tier: null, syncApps: () => null, syncAppsRunning: () => 1 });
    const v = JSON.parse(String((await send(m.svc, order(m.now())))!.body));
    expect(v).toMatchObject({ on: false, blocked: SYNC_PLAN_UNKNOWN });
  });

  it("offline (owner, 2026-12-04): a running sync keeps going on the held rights until runningUntil, then stops; data stays", async () => {
    let fresh: number | null = 1;
    let running: number | null | "ended" = 1;
    const m = make({ tier: null, syncApps: () => fresh, syncAppsRunning: () => running });
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    expect(m.svc.manager.states.get(SID)?.role).not.toBe("off");
    fresh = null;
    await m.svc.manager.tick();
    expect(m.svc.manager.states.get(SID)?.role).not.toBe("off");
    running = "ended";
    await m.svc.manager.tick();
    expect(m.svc.manager.states.get(SID)).toMatchObject({ role: "off", lastError: SYNC_PLAN_UNKNOWN });
  });
});

describe("app sync service: a peer's hello", () => {
  async function primary() {
    const m = make();
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    return m;
  }
  it("answers a signed hello from a server the order names", async () => {
    const m = await primary();
    const r = await m.svc.peerHandle(helloReq(m));
    expect(r!.status).toBe(200);
    const v = JSON.parse(String(r!.body));
    expect(v).toMatchObject({ server: H, role: "primary", order: { serviceId: SID, enabled: true } });
    expect(v.orderSignature).toMatch(/^[0-9a-f]{128}$/);
  });
  it("refuses another target, another account, a stale or forged hello, and another order", async () => {
    const m = await primary();
    expect((await m.svc.peerHandle(helloReq(m, { to: "x.alice.flagship.services" })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { from: "home.bob.flagship.services" })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { issuedAt: m.now() - 6 * 60_000 })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, {}, new Uint8Array(32).fill(1))))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { from: "vps.alice.flagship.services" })))!.status).toBe(403);
  });
  it("hands a pairing only from the primary, to a named standby", async () => {
    const m = await primary();
    const r = await m.svc.peerHandle(helloReq(m, {}, cabinKey, "pair"));
    expect(r!.status).toBe(200);
    const p = JSON.parse(String(r!.body));
    expect(p.role).toMatch(/^flagship_repl_[0-9a-f]{16}$/);
    expect(p.stores).toEqual({ main: { db: "d", role: "r" } });
    const s = make({ holds: false });
    await send(s.svc, order(s.now()));
    expect((await s.svc.peerHandle(helloReq(s, {}, cabinKey, "pair")))!.status).toBe(409);
  });
});

describe("app sync service: the switch's sources", () => {
  it("the app's own definition turns sync on with no order", async () => {
    const m = make({ appSwitch: true });
    await m.svc.start();
    await m.svc.manager.tick();
    const v = JSON.parse(String((await m.svc.screensHandle(`/api/screens/app-sync/status/${SID}`, "GET", { method: "GET", path: "", headers: {}, body: Buffer.alloc(0) }, { companion: false }))!.body));
    expect(v).toMatchObject({ on: true, source: "app", role: "primary" });
    await m.svc.stop();
  });
  it("a newer owner order held by a peer reaches this server; a forged one doesn't", async () => {
    const newer = { serviceId: SID, enabled: false, issuedAt: 1_800_000_100_000 };
    const good = make({ appSwitch: true, holds: false, peer: () => ({ server: C, role: "primary", term: 3, order: newer, orderSignature: hex(signAppSyncOrder(newer, owner)) }) });
    await good.svc.start();
    await new Promise((r) => setTimeout(r, 50));
    await good.svc.manager.tick();
    expect(good.svc.manager.states.get(SID)?.order).toEqual(newer);
    await good.svc.stop();
    const bad = make({ appSwitch: true, holds: false, peer: () => ({ server: C, role: "primary", term: 3, order: newer, orderSignature: "00".repeat(64) }) });
    await bad.svc.start();
    await new Promise((r) => setTimeout(r, 50));
    await bad.svc.manager.tick();
    expect(bad.svc.manager.states.get(SID)?.order).toBeUndefined();
    await bad.svc.stop();
  });
});

describe("app sync service: an order offered in a probe", () => {
  const probe = (m: ReturnType<typeof make>, order: unknown, orderSignature: string) => {
    const h: SyncHello = { from: C, to: H, serviceId: SID, channel: "state", orderIssuedAt: 0, term: 0, issuedAt: m.now() };
    return m.svc.peerHandle({ method: "POST", path: "/api/app-sync/peer/state", headers: {}, body: Buffer.from(JSON.stringify({ hello: h, signature: hex(ed.sign(syncHelloBytes(h), cabinKey)), order, orderSignature })) });
  };
  it("a server that never heard of sync for the app learns the owner's switch from a member's probe", async () => {
    const m = make();
    const o = { serviceId: SID, enabled: true, issuedAt: m.now() };
    const r = await probe(m, o, hex(signAppSyncOrder(o, owner)));
    expect(r!.status).toBe(200);
    expect(m.svc.manager.states.get(SID)?.order).toEqual(o);
  });
  it("a forged offer teaches nothing", async () => {
    const m = make();
    const o = { serviceId: SID, enabled: true, issuedAt: m.now() };
    await probe(m, o, "00".repeat(64));
    expect(m.svc.manager.states.get(SID)?.order).toBeUndefined();
  });
});

describe("app sync service under strict quantum-safe protection", () => {
  it("refuses a classical-only order and a broken quantum-safe half, and says why", async () => {
    const { setPqAuthority } = await import("../../src/pqAuthority.js");
    const { GENESIS_DIGEST } = await import("@flagship/protocol");
    setPqAuthority({ policy: () => ({ scope: { kind: "installation", id: H }, profile: "strict", rollout: "enforced", generation: 1, headDigest: GENESIS_DIGEST, enforcedEver: true }) as never, bindingFor: () => null });
    try {
      const m = make();
      const o = order(m.now());
      const classical = await send(m.svc, o);
      expect(classical!.status).toBe(403);
      expect(JSON.parse(String(classical!.body)).code).toBe("order-signature");
      const req = { method: "POST", path: "/api/screens/app-sync/order", headers: {}, body: Buffer.from(JSON.stringify({ order: o, signature: hex(signAppSyncOrder(o, owner)), pqSignature: { suite: "ed25519+ml-dsa-65", signature: "00" } })) };
      expect((await m.svc.screensHandle("/api/screens/app-sync/order", "POST", req, { companion: false }))!.status).toBe(403);
      expect(m.svc.manager.states.get(SID)?.order).toBeUndefined();
    } finally {
      setPqAuthority(null);
    }
  });
  it("keeps the quantum-safe half with the order and hands it on in the state answer", async () => {
    const m = make();
    const o = order(m.now());
    const pq = { suite: "ed25519+ml-dsa-65", signature: "ab".repeat(8) };
    const r = await m.svc.screensHandle("/api/screens/app-sync/order", "POST", { method: "POST", path: "", headers: {}, body: Buffer.from(JSON.stringify({ order: o, signature: hex(signAppSyncOrder(o, owner)), pqSignature: pq })) }, { companion: false });
    expect(r!.status).toBe(200);
    expect(m.svc.manager.states.get(SID)?.orderPq).toEqual(pq);
  });
});

describe("app sync service: the crown (docs/app-sync-and-failover.md §10)", () => {
  it("the leader writes only once .com crowned it; peers get the signed crown in the state answer", async () => {
    const running = new Map<string, boolean>();
    const m = make({ running });
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    expect(m.com.state.row).toMatchObject({ term: 1, holder: H });
    expect(m.svc.manager.writeLead(SID)).toBe(true);
    expect(m.svc.holdStopped(SID)).toBe(false);
    expect(running.get(SID)).toBe(true);
    const v = JSON.parse(String((await m.svc.peerHandle(helloReq(m)))!.body));
    expect(v.crown).toMatchObject({ kind: "AppSyncCrown", term: 1, holder: H });
  });
  it("a leader .com doesn't crown keeps the app stopped, its data kept, and serves no copies", async () => {
    const running = new Map<string, boolean>();
    const m = make({ running });
    m.com.state.row = { term: 1, holder: C, grantedAt: m.now(), confirmedAt: m.now() };
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    expect(m.svc.manager.writeLead(SID)).toBe(false);
    expect(m.svc.holdStopped(SID)).toBe(true);
    expect(running.get(SID)).not.toBe(true);
    expect((await m.svc.peerHandle(helloReq(m, {}, cabinKey, "pair")))!.status).toBe(409);
  });
  it("a crown that doesn't verify is ignored (a forged peer or .com answer)", async () => {
    const m = make({ holds: false, peer: () => ({ server: C, role: "primary", term: 5, crown: { ...m.com.sign({ term: 5, holder: C, grantedAt: 1, confirmedAt: 1 })!, holder: H } }) });
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    expect(m.svc.manager.states.get(SID)?.crown).toBeUndefined();
  });
  it("an old master learns the higher crown from .com on its first look and steps down", async () => {
    const running = new Map<string, boolean>();
    const m = make({ running });
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    m.com.state.row = { term: 2, holder: C, grantedAt: m.now(), confirmedAt: m.now() };
    m.advance(31_000);
    await m.svc.manager.tick();
    expect(m.svc.manager.states.get(SID)).toMatchObject({ role: "standby", term: 2, crown: { term: 2, holder: C } });
    expect(m.svc.holdStopped(SID)).toBe(true);
    expect(running.get(SID)).toBe(false);
  });
});

describe("app sync service: direct access forgoes sync (owner, 2026-12-04)", () => {
  it("refuses turning sync on for an app with a direct name, with the code", async () => {
    const m = make({ directApps: [SID] });
    const r = await send(m.svc, order(m.now()));
    expect(r!.status).toBe(409);
    expect(JSON.parse(String(r!.body))).toMatchObject({ code: "sync-direct-access" });
    expect((await send(m.svc, order(m.now() + 1, { enabled: false })))!.status).toBe(200);
  });
  it("holds the switch back when .com refuses the crown for a direct-access app", async () => {
    const m = make({ com: { direct: true } });
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    expect(m.svc.manager.writeLead(SID)).toBe(false);
    await m.svc.manager.tick();
    const v = JSON.parse(String((await m.svc.screensHandle(`/api/screens/app-sync/status/${SID}`, "GET", { method: "GET", path: "", headers: {}, body: Buffer.alloc(0) }, { companion: false }))!.body));
    expect(v.writeLead).toBe(false);
  });
});

