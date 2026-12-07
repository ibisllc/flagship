import { afterEach, describe, expect, it } from "vitest";
import Fastify, { type FastifyInstance } from "fastify";
import type { AddressInfo } from "node:net";
import { WebSocket } from "ws";
import { decodeFrame, encodeFrame, FRAME_HELLO, FRAME_HELLO_ACK, parseHelloAck, type ParsedHelloAck } from "@flagship/tunnel-protocol";
import {
  ed,
  hybridSign,
  hybridSigKeygen,
  mintDevEntitlements,
  rootEntitlementCertId,
  signPqKeyBinding,
  signTunnelHelloV2,
  signTunnelHelloV3,
  tunnelBindingDigestHex,
  type HybridServiceBlessing,
  type Keypair,
  type ServiceBlessing,
  type PqKeyBindingWire,
} from "@flagship/protocol";
import { TunnelRegistry } from "../src/tunnel/registry.js";
import { startTunnelHub, type TunnelHubHandle, type TunnelHubOptions } from "../src/tunnel/tunnelHub.js";

const HOME = "home.alice.flagship.services";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (v: number) => new Uint8Array(32).fill(v);

const stkSeed = fill(3);
const mldsaSeed = fill(4);
const stk: Keypair = { privateKey: stkSeed, publicKey: ed.getPublicKey(stkSeed) };
const hybridSk = new Uint8Array([...stkSeed, ...mldsaSeed]);
const sign = (purpose: string) => (m: Uint8Array) => hybridSign(hybridSk, purpose, m, { deterministic: true });
const mldsaPubHex = hex(hybridSigKeygen(stkSeed, mldsaSeed).publicKey.subarray(32));
const binding = (domain = HOME): PqKeyBindingWire =>
  signPqKeyBinding({ role: "box-stk", subjectId: domain, ed25519PubHex: hex(stk.publicKey), mldsaPubHex, issuedAt: Date.now() }, sign("flagship/pq-key-binding/v1"));
const DIGEST = tunnelBindingDigestHex(mldsaPubHex);

function v3(opts: { issuedAt?: number; purpose?: string; serverId?: string; binding?: unknown } = {}): Uint8Array {
  const issuedAt = opts.issuedAt ?? Date.now();
  const nonce = fill(7);
  const env = signTunnelHelloV3({ serverId: opts.serverId ?? HOME, nonce, issuedAt }, hex(stk.publicKey), sign(opts.purpose ?? "flagship/tunnel-hello/v3"));
  return new TextEncoder().encode(JSON.stringify({ version: 3, serverId: opts.serverId ?? HOME, nonce: hex(nonce), issuedAt, signature: env.signature, binding: "binding" in opts ? opts.binding : binding() }));
}

async function v2(): Promise<Uint8Array> {
  const irk: Keypair = { privateKey: fill(9), publicKey: ed.getPublicKey(fill(9)) };
  const b = mintDevEntitlements({ irk, podPubKey: stk.publicKey, username: "alice", podCanonical: HOME });
  const certId = await rootEntitlementCertId(b.rootEntitlement);
  const nonce = fill(7);
  const issuedAt = Date.now();
  const signature = signTunnelHelloV2({ serverId: HOME, rootEntitlementCertId: certId, serviceEntitlementCertId: "", nonce, issuedAt }, stk);
  return new TextEncoder().encode(
    JSON.stringify({
      version: 2,
      serverId: HOME,
      rootEntitlement: { username: "alice", podPubKey: hex(stk.publicKey), podCanonical: HOME, issuedAt: b.rootEntitlement.issuedAt },
      rootEntitlementSig: hex(b.rootEntitlementSig),
      rootEntitlementCertId: certId,
      serviceEntitlement: null,
      serviceEntitlementSig: null,
      serviceEntitlementCertId: "",
      nonce: hex(nonce),
      issuedAt,
      signature: hex(signature),
    }),
  );
}

let app: FastifyInstance | null = null;
let hub: TunnelHubHandle | null = null;
const sockets: WebSocket[] = [];

async function start(opts: TunnelHubOptions) {
  const registry = new TunnelRegistry();
  app = Fastify({ logger: false });
  await app.listen({ port: 0, host: "127.0.0.1" });
  hub = startTunnelHub(app.server, registry, opts);
  return { registry, port: (app.server.address() as AddressInfo).port };
}

async function hello(port: number, payload: Uint8Array): Promise<ParsedHelloAck> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/tunnel`);
  sockets.push(ws);
  const ack = new Promise<ParsedHelloAck>((resolve) => {
    ws.on("message", (raw: Buffer) => {
      const r = decodeFrame(new Uint8Array(raw), { drainNotice: true });
      if (r.kind === "ok" && r.frame.type === FRAME_HELLO_ACK) {
        const a = parseHelloAck(r.frame.payload);
        resolve(a ?? { ok: false });
      }
    });
  });
  await new Promise<void>((res, rej) => {
    ws.once("open", () => res());
    ws.once("error", rej);
  });
  ws.send(encodeFrame({ streamId: 0, type: FRAME_HELLO, payload }));
  return ack;
}

const lookups = (digest: string | null): TunnelHubOptions => ({
  authLookup: async (id) => (id === HOME ? stk.publicKey : null),
  bindingLookup: async (id) => (id === HOME ? digest : null),
});

afterEach(async () => {
  for (const s of sockets.splice(0)) s.terminate();
  await hub?.();
  await app?.close();
  hub = null;
  app = null;
});

describe("tunnel hub: the hybrid hello (pq-suites.md §36)", () => {
  it("registers a box that proves itself with both STK keys, with no certificates", async () => {
    const { port, registry } = await start(lookups(DIGEST));
    expect((await hello(port, v3())).ok).toBe(true);
    expect(registry.findBySni(HOME)).toBeDefined();
  });

  it("attaches only the hybrid service blessing to a hybrid HELLO when the relay has one", async () => {
    const legacy = { kind: "ServiceBlessing", version: 1 } as ServiceBlessing;
    const hybrid = { kind: "ServiceBlessing", version: 2 } as HybridServiceBlessing;
    const { port } = await start({
      ...lookups(DIGEST),
      blessingSource: {
        currentBlessing: () => legacy,
        currentHybridBlessing: () => hybrid,
        signNonce: (nonce) => hex(ed.sign(nonce, fill(8))),
      },
    });
    expect(await hello(port, v3())).toMatchObject({ ok: true, serviceBlessing: hybrid });
  });

  it("refuses a hello with no binding on file", async () => {
    const { port, registry } = await start(lookups(null));
    const r = await hello(port, v3());
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/no hybrid binding/);
    expect(registry.findBySni(HOME)).toBeUndefined();
  });

  it("refuses a binding of another ML-DSA key, a missing binding and a binding of another server", async () => {
    const { port } = await start(lookups(tunnelBindingDigestHex("ab".repeat(1952))));
    expect((await hello(port, v3())).reason).toMatch(/hello-binding/);
    await hub?.();
    await app?.close();
    const again = await start(lookups(DIGEST));
    expect((await hello(again.port, v3({ binding: undefined }))).reason).toMatch(/hello-binding/);
    expect((await hello(again.port, v3({ binding: binding("work.alice.flagship.services") }))).reason).toMatch(/hello-binding/);
  });

  it("refuses a hub that has no binding source (it cannot check one)", async () => {
    const { port } = await start({ authLookup: async () => stk.publicKey });
    expect((await hello(port, v3())).reason).toMatch(/not supported/);
  });

  it("refuses a stale hello, a signature under another purpose and another server's name", async () => {
    const { port } = await start(lookups(DIGEST));
    expect((await hello(port, v3({ issuedAt: Date.now() - 600_000 }))).ok).toBe(false);
    expect((await hello(port, v3({ purpose: "flagship/server-join/v1" }))).reason).toMatch(/hello-signature/);
    expect((await hello(port, v3({ serverId: "work.alice.flagship.services" }))).ok).toBe(false);
  });

  it("refuses the old hello once the server has a binding (downgrade), and still takes it before", async () => {
    const withBinding = await start(lookups(DIGEST));
    const r = await hello(withBinding.port, await v2());
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("hybrid-required");
    await hub?.();
    await app?.close();
    const before = await start({ ...lookups(null), irkLookup: async () => ed.getPublicKey(fill(9)) });
    expect((await hello(before.port, await v2())).ok).toBe(true);
  });
});
