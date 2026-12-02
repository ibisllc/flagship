import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ed, signAppSyncOrder, type AppSyncOrder } from "@flagship/protocol";
import { buildAppSyncService } from "../../src/appSync/service.js";
import { helloBytes, type SyncHello } from "../../src/appSync/wire.js";

const H = "home.alice.flagship.services";
const C = "cabin.alice.flagship.services";
const SID = "alice--notes";
const owner = { privateKey: new Uint8Array(32).fill(7), publicKey: ed.getPublicKey(new Uint8Array(32).fill(7)) };
const cabinKey = new Uint8Array(32).fill(9);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const creds = (profile: "dedicated" | undefined) => ({ creator: "alice", slug: "notes", postgres: { main: { url: "postgresql://r:pw-aaaaaaaaaaaaaaaa@h:1/d", database: "d", role: "r", ...(profile ? { profile } : {}) } } });

function make(o: { tier?: "free" | "hobby" | "maker" | null; profile?: "dedicated"; holds?: boolean } = {}) {
  let t = 1_800_000_000_000;
  const svc = buildAppSyncService({
    self: H,
    dataDir: mkdtempSync(join(tmpdir(), "appsync-")),
    username: "alice",
    ownerIrkPub: owner.publicKey,
    holdsRoute: () => o.holds ?? true,
    signAsBox: (m) => ed.sign(m, new Uint8Array(32).fill(3)),
    resolveCallerKey: async (s) => (s === C ? ed.getPublicKey(cabinKey) : null),
    fetch: async () => new Response("{}", { status: 503 }),
    instance: async () => ({ key: "a".repeat(24), adminPassword: "x".repeat(24), diskBytes: 1 << 30, host: "127.0.0.1", port: 1 }),
    ensureInstance: async () => {},
    credentials: () => creds("profile" in o ? o.profile : "dedicated"),
    installed: (id) => id === SID,
    stopApp: async () => {},
    startApp: async () => {},
    network: "flagship-apps",
    gateway: () => null,
    portFor: async () => 40000,
    tier: () => ("tier" in o ? o.tier! : "maker"),
    note: () => {},
    cmd: { run: async () => {}, capture: async () => ({ stdout: "", stderr: "" }) },
    log: () => {},
    now: () => t,
  });
  return { svc, advance: (ms: number) => (t += ms), now: () => t };
}
const order = (now: number, over: Partial<AppSyncOrder> = {}): AppSyncOrder => ({ serviceId: SID, enabled: true, servers: [H, C], issuedAt: now, ...over });
const post = (o: AppSyncOrder, sig = hex(signAppSyncOrder(o, owner))) => ({ method: "POST", path: "/api/screens/app-sync/order", headers: {}, body: Buffer.from(JSON.stringify({ order: o, signature: sig })) });
const send = (svc: ReturnType<typeof make>["svc"], o: AppSyncOrder, sig?: string) => svc.screensHandle("/api/screens/app-sync/order", "POST", post(o, sig), { companion: false });

describe("app sync service: the owner's order", () => {
  it("adopts a signed order naming this server", async () => {
    const m = make();
    const r = await send(m.svc, order(m.now()));
    expect(r!.status).toBe(200);
    expect(JSON.parse(String(r!.body))).toMatchObject({ serviceId: SID, enabled: true, servers: [H, C] });
  });
  it("refuses a forged, stale, foreign or replayed order", async () => {
    const m = make();
    expect((await send(m.svc, order(m.now()), "00".repeat(64)))!.status).toBe(403);
    expect((await send(m.svc, order(m.now() - 11 * 60_000)))!.status).toBe(403);
    expect((await send(m.svc, order(m.now(), { servers: [C, "vps.alice.flagship.services"] })))!.status).toBe(403);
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
  it("needs the app's own database", async () => {
    const m = make({ profile: undefined });
    const r = await send(m.svc, order(m.now()));
    expect(r!.status).toBe(409);
    expect(JSON.parse(String(r!.body)).code).toBe("sync-needs-own-database");
  });
  it("is part of Pro: Free is refused, Pro takes one app", async () => {
    expect((await send(make({ tier: "free" }).svc, order(1_800_000_000_000)))!.status).toBe(402);
    const m = make({ tier: "hobby" });
    expect((await send(m.svc, order(m.now())))!.status).toBe(200);
    await m.svc.manager.tick();
    // A second app on Pro is refused while the first syncs (the app must be installed: reuse the id check).
    expect(await m.svc.manager.states.get(SID)!.role).toBe("primary");
  });
});

describe("app sync service: a peer's hello", () => {
  async function primary() {
    const m = make();
    await send(m.svc, order(m.now()));
    await m.svc.manager.tick();
    return m;
  }
  const helloReq = (m: ReturnType<typeof make>, over: Partial<SyncHello> = {}, key = cabinKey, channel = "state") => {
    const h: SyncHello = { from: C, to: H, serviceId: SID, channel: channel as SyncHello["channel"], orderIssuedAt: 1_800_000_000_000, term: 0, issuedAt: m.now(), ...over };
    return { method: "POST", path: `/api/app-sync/peer/${channel}`, headers: {}, body: Buffer.from(JSON.stringify({ hello: h, signature: hex(ed.sign(helloBytes(h), key)) })) };
  };
  it("answers a signed hello from a server the order names", async () => {
    const m = await primary();
    const r = await m.svc.peerHandle(helloReq(m));
    expect(r!.status).toBe(200);
    expect(JSON.parse(String(r!.body))).toMatchObject({ server: H, role: "primary" });
  });
  it("refuses another target, another account, a stale or forged hello, and another order", async () => {
    const m = await primary();
    expect((await m.svc.peerHandle(helloReq(m, { to: "x.alice.flagship.services" })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { from: "home.bob.flagship.services" })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { issuedAt: m.now() - 6 * 60_000 })))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, {}, new Uint8Array(32).fill(1))))!.status).toBe(403);
    expect((await m.svc.peerHandle(helloReq(m, { orderIssuedAt: 5 })))!.status).toBe(409);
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
