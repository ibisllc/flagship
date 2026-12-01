// The strict-pq group's phone half (lib/pqPhone.ts), offline against the box's own PQ channel server, strict guard
// and admin gate (server-daemon pqChannel.ts / pqAuthority.ts): a device's bound key opens a session under the box's
// STK binding, a request over it reaches the box marked as the device's while the same request plain is refused, an
// unknown device is refused at the hello, and the hybrid half a deposit carries passes the gate a strict box applies
// (a classical-only order does not).
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalUpdateOrder, hybridSign, signUpdateOrder, verifyPqKeyBinding, type PolicyState, type UpdateOrder } from "@flagship/protocol";
import { PqChannelServer, pqStrictGuard } from "../../../packages/server-daemon/src/pqChannel.js";
import { gateSigner, withTransportAuthority } from "../../../packages/server-daemon/src/pqAuthority.js";
import type { HttpRequest, HttpResponse } from "../../../packages/server-daemon/src/runtime.js";
import { PqChannelRefused, bindingWire, boxBinding, deviceIdentity, devicePqFetch, hybridKeyFor, jsonVia, orderPqSignature } from "../lib/pqPhone.js";
import { linesSince, strictPq } from "../groups/release05/strictPq.js";

const BOX = "home.ga1.gym.flagship.services";
const DEVICE = "0".repeat(31) + "7";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const boxKey = hybridKeyFor(new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x12));
const boxWire = bindingWire("box-stk", BOX, boxKey);
const boxStk = boxWire.ed25519PubHex;
const devSeed = new Uint8Array(32).fill(0x21);
const devKey = hybridKeyFor(devSeed, new Uint8Array(32).fill(0x22));
const STRICT: PolicyState = { scope: { kind: "installation", id: BOX }, profile: "strict", rollout: "enforced", generation: 1, headDigest: "00".repeat(32), enforcedEver: true } as PolicyState;

function world(inBook = true) {
  const self = verifyPqKeyBinding(boxWire, { role: "box-stk", subjectId: BOX, ed25519PubHex: boxStk, now: Date.now() });
  const dev = deviceIdentity(DEVICE, devKey);
  const seen: Array<{ path: string; via: string | null; session: string | undefined }> = [];
  const server: PqChannelServer = new PqChannelServer({
    self: () => ({ binding: self, sign: (p, m) => hybridSign(boxKey.secretKey, p, m) }),
    lookup: (role, subject, kid) => (inBook && role === "device" && subject === DEVICE && kid === dev.identity.binding.keyIdHex ? dev.identity.binding : null),
    dispatch: (r) => dispatch(r),
  });
  const guard = pqStrictGuard({ strict: () => true, browsersAllowed: () => false, channelOf: (r) => server.channelOf(r) });
  const dispatch = async (r: HttpRequest): Promise<HttpResponse> => {
    for (const g of [guard, (x: HttpRequest) => server.handle(x)]) {
      const out = await g(r);
      if (out) return out;
    }
    seen.push({ path: r.path, via: server.channelOf(r)?.role ?? null, session: r.headers["x-flagship-session"] });
    return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ ok: true, path: r.path }) };
  };
  const wire: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    const out = await dispatch({ method: init?.method ?? "GET", path: url.pathname + url.search, headers, body: Buffer.from(String(init?.body ?? "")) });
    return new Response(out.body as string, { status: out.status, headers: out.headers });
  };
  return { wire, seen, dev };
}

describe("the phone's PQ channel (the strict-pq group's device half)", () => {
  it("opens a session under the box's STK binding and carries a session request the strict box refuses plain", async () => {
    const w = world();
    const f = devicePqFetch({ identity: w.dev.identity, responder: async () => verifyPqKeyBinding(boxWire, { role: "box-stk", subjectId: BOX, ed25519PubHex: boxStk, now: Date.now() }), fetchImpl: w.wire });
    const over = await jsonVia(f, `https://${BOX}/api/screens/server-detail`, { headers: { "x-flagship-session": "tok" } });
    expect(over.status).toBe(200);
    expect(over.json).toEqual({ ok: true, path: "/api/screens/server-detail" });
    const plain = await jsonVia(w.wire, `https://${BOX}/api/screens/server-detail`, { headers: { "x-flagship-session": "tok" } });
    expect(plain.status).toBe(403);
    expect(plain.json.code).toBe("pq-channel-required");
    expect(await jsonVia(f, `https://${BOX}/api/journal`, { body: { a: 1 } })).toMatchObject({ status: 200 });
    expect(f.opened()).toBe(1);
    expect(w.seen).toEqual([
      { path: "/api/screens/server-detail", via: "device", session: "tok" },
      { path: "/api/journal", via: "device", session: undefined },
    ]);
  });

  it("is refused at the hello while the box's device book does not hold the device", async () => {
    const w = world(false);
    const f = devicePqFetch({ identity: w.dev.identity, responder: async () => verifyPqKeyBinding(boxWire, { role: "box-stk", subjectId: BOX, ed25519PubHex: boxStk, now: Date.now() }), fetchImpl: w.wire });
    const e = await f(`https://${BOX}/api/journal`, { method: "POST", body: "{}" }).catch((x) => x);
    expect(e).toBeInstanceOf(PqChannelRefused);
    expect(e).toMatchObject({ step: "hello", status: 403 });
    expect(w.seen).toEqual([]);
  });

  it("reads the box's binding from .com and verifies it under the STK /pods names (another STK refused)", async () => {
    const com: typeof fetch = async (input) => (String(input).endsWith(`/api/server/${BOX}/pq-key-binding`) ? new Response(JSON.stringify(boxWire)) : new Response("{}", { status: 404 }));
    expect((await boxBinding("https://gym.flagshipserver.com", BOX, boxStk, com)).subjectId).toBe(BOX);
    await expect(boxBinding("https://gym.flagshipserver.com", BOX, hex(ed25519.getPublicKey(new Uint8Array(32).fill(9))), com)).rejects.toThrow();
  });

  it("signs a deposit's hybrid half the way a strict box's admin gate takes it; classical-only is refused off the channel", () => {
    const root = hybridKeyFor(new Uint8Array(32).fill(0x31), new Uint8Array(32).fill(0x32));
    const rootPub = hex(root.publicKey.subarray(0, 32));
    const binding = verifyPqKeyBinding(bindingWire("admin-root", "ga1", root), { role: "admin-root", subjectId: "ga1", ed25519PubHex: rootPub, now: Date.now() });
    const ctx = { policy: () => STRICT, bindingFor: (p: string) => (p === rootPub ? binding : null) };
    const order: UpdateOrder = { serverDomain: BOX, targetCommit: "a".repeat(40), fromCommit: "b".repeat(40), nonce: "c".repeat(64), issuedAt: Date.now() };
    expect(signUpdateOrder(order, { privateKey: root.secretKey.subarray(0, 32), publicKey: root.publicKey.subarray(0, 32) }).length).toBe(64);
    const canonical = canonicalUpdateOrder(order);
    const pq = orderPqSignature(root, canonical);
    expect(gateSigner(ctx, rootPub, { message: canonical, envelope: pq as never })).toBeNull();
    expect(gateSigner(ctx, rootPub, undefined)).toBe("strict-requires-hybrid");
    // Over the device's channel the classical order is carried by the device's transport.
    expect(withTransportAuthority({ kind: "device", actsFor: new Set([rootPub]) }, () => gateSigner(ctx, rootPub, undefined))).toBeNull();
  });

  it("reads only the journal lines after a moment, and needs home3 with home", () => {
    const lines = ["2026-12-01T12:00:00+0000 h flagship-daemon[1]: old", "2026-12-01T12:10:00+0000 h flagship-daemon[1]: new", "garbage"];
    expect(linesSince(lines, Date.parse("2026-12-01T12:05:00Z"))).toEqual([lines[1]]);
    expect(strictPq.needs).toEqual(["A1", "A3"]);
  });
});
