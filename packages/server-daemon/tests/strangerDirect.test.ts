import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ed, signOverlayStrangerOrder, type OverlayStrangerOrder } from "@flagship/protocol";
import { buildStrangerDirectHttp, STRANGER_DIRECT_PATH, StrangerDirectController } from "../src/transport/strangerDirect.js";
import type { HttpRequest } from "../src/runtime.js";

const SERVER = "home.alice.flagship.services";
const kp = (fill: number) => {
  const privateKey = new Uint8Array(32).fill(fill);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const admin = kp(0x5a);
const irk = kp(0x2a);
const NOW = 1_790_000_000_000;

const order = (patch: Partial<OverlayStrangerOrder> = {}): OverlayStrangerOrder => ({ serverDomain: SERVER, enabled: true, issuedAt: NOW, ...patch });
const signed = (o: OverlayStrangerOrder, key = admin) => ({ order: o, signatureHex: Buffer.from(signOverlayStrangerOrder(o, key)).toString("hex") });

function controller(opts: { adminPinned?: boolean; statePath?: string; now?: () => number } = {}) {
  const statePath = opts.statePath ?? join(mkdtempSync(join(tmpdir(), "stranger-")), "overlay-stranger-direct.json");
  const activity: string[] = [];
  const c = new StrangerDirectController({
    serverDomain: SERVER,
    authority: () => ({ ownerIrkPub: irk.publicKey, ...(opts.adminPinned === false ? {} : { adminRootPub: admin.publicKey }), username: "alice" }),
    statePath,
    activity: (kind) => activity.push(kind),
    now: opts.now ?? (() => NOW),
  });
  return { c, activity, statePath };
}

describe("the owner's opt-in for showing strangers a direct path", () => {
  it("is off until an admin device signs it on, and the picker reads it", async () => {
    const { c, activity } = controller();
    await c.start();
    expect(c.enabled()).toBe(false);
    const r = await c.take(signed(order()));
    expect(r).toMatchObject({ ok: true, change: "on", view: { on: true, issuedAt: NOW } });
    expect(c.enabled()).toBe(true);
    const off = await c.take(signed(order({ enabled: false, issuedAt: NOW + 1 })));
    expect(off).toMatchObject({ ok: true, change: "off" });
    expect(c.enabled()).toBe(false);
    expect(activity).toEqual(["server.overlay.stranger-direct.on", "server.overlay.stranger-direct.off"]);
  });

  it("refuses the IRK on a box that pins an admin root, a replay, another server and a far clock", async () => {
    const { c } = controller();
    expect(await c.take(signed(order(), irk))).toMatchObject({ ok: false, code: "not-admin", status: 403 });
    expect(await c.take(signed(order({ serverDomain: "other.alice.flagship.services" })))).toMatchObject({ ok: false, code: "wrong-server" });
    expect(await c.take(signed(order({ issuedAt: NOW - 60 * 60_000 })))).toMatchObject({ ok: false, code: "stale" });
    expect(await c.take(signed(order()))).toMatchObject({ ok: true });
    expect(await c.take(signed(order()))).toMatchObject({ ok: false, code: "replayed" });
    expect(await c.take({ order: order({ issuedAt: NOW + 5 }), signatureHex: "00" })).toMatchObject({ ok: false, code: "malformed" });
    const flipped = signed(order({ issuedAt: NOW + 6 }));
    expect(await c.take({ order: { ...flipped.order, enabled: false }, signatureHex: flipped.signatureHex })).toMatchObject({ ok: false, code: "not-admin" });
    expect(c.enabled()).toBe(true);
  });

  it("takes the IRK only on a box that pins no admin root", async () => {
    const { c } = controller({ adminPinned: false });
    expect(await c.take(signed(order(), irk))).toMatchObject({ ok: true, change: "on" });
  });

  it("keeps its state across a restart, and fails off on a damaged file", async () => {
    const first = controller();
    await first.c.take(signed(order()));
    const again = controller({ statePath: first.statePath });
    await again.c.start();
    expect(again.c.enabled()).toBe(true);
    writeFileSync(first.statePath, "{not json");
    const damaged = controller({ statePath: first.statePath, now: () => NOW + 10 });
    await damaged.c.start();
    expect(damaged.c.enabled()).toBe(false);
    // Nothing signed before the damage is taken again.
    expect(await damaged.c.take(signed(order({ issuedAt: NOW + 5 })))).toMatchObject({ ok: false, code: "replayed" });
  });

  it("serves GET and POST, and refuses a companion session's write", async () => {
    const { c } = controller();
    const req = (method: string, body: unknown): HttpRequest => ({ method, url: STRANGER_DIRECT_PATH, headers: {}, body: Buffer.from(body === undefined ? "" : JSON.stringify(body)) }) as unknown as HttpRequest;
    const open = buildStrangerDirectHttp({ controller: c, denyCompanion: () => null });
    const get = await open(STRANGER_DIRECT_PATH, "GET", req("GET", undefined));
    expect(JSON.parse(String(get!.body))).toEqual({ on: false, issuedAt: null });
    const post = await open(STRANGER_DIRECT_PATH, "POST", req("POST", signed(order())));
    expect(post!.status).toBe(200);
    expect(JSON.parse(String(post!.body))).toMatchObject({ ok: true, change: "on", strangerDirect: { on: true } });
    const companion = buildStrangerDirectHttp({ controller: c, denyCompanion: () => ({ status: 403, headers: {}, body: "{}" }) });
    expect((await companion(STRANGER_DIRECT_PATH, "POST", req("POST", signed(order({ issuedAt: NOW + 1 })))))!.status).toBe(403);
    expect(await open("/api/screens/other", "GET", req("GET", undefined))).toBeNull();
  });
});
