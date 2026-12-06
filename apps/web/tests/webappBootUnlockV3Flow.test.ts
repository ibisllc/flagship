// The webapp's start-up unlock flow (pq-suites.md §30.4-§30.9, O-11): list and verify pending requests, answer one from this
// credential's own unlock wrap, and keep a lease deposited. The network is a fake; the crypto is real and the replies open
// with the box-side verifier.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  TAG_UNLOCK_AUTHORITY, canonicalJsonBytes, credentialId, hybridSealKeygen, hybridSigKeygen, hybridSign, mldsa65PublicKey,
  sealUnlockWrap, sigKeyId as tsSigKeyId, signSecretRequestV3,
} from "@flagship/protocol";

const holder = vi.hoisted(() => ({ session: null as any, creds: null as any }));
vi.mock("../public/webapp/lib/state.js", () => ({ getSession: () => holder.session }));
vi.mock("../public/webapp/lib/i18n.js", () => ({ tr: (s: string) => s }));
vi.mock("../public/webapp/lib/apex.js", () => ({ controlApex: () => "https://com.test", bootOrigin: () => "https://boot.test" }));
vi.mock("../public/webapp/lib/browserSession.js", () => ({
  holds: (s: any, p: string) => s.permissions.includes(p),
  sessionReadToken: async () => "tok",
  signSessionCommand: async (_s: any, c: any) => ({ op: c.op, payload: c.payload }),
  refreshAuthState: async () => ({}),
}));
vi.mock("../public/webapp/lib/credential.js", async () => {
  const real = await vi.importActual<any>("../public/webapp/lib/credential.js");
  return {
    ...real,
    openBrowserCredential: async () => ({ kemUnlockSeed: holder.creds.kemUnlockSeed }),
    wipeSecrets: () => {},
    signWithBrowserCredential: (_c: any, purpose: string, payload: Uint8Array) => real.signCredential(holder.creds, purpose, payload),
  };
});
import { fetchBootRequestsV3, respondUnlockV3, ensureLeaseDeposited } from "../public/webapp/lib/bootUnlockV3Flow.js";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(__dirname, "../public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const rnd = (n: number) => new Uint8Array(randomBytes(n));

function world(over: { permissions?: string[]; unlockMode?: string; wrapGen?: number } = {}) {
  const stk = hybridSigKeygen(rnd(32), rnd(32));
  const boot = hybridSigKeygen(rnd(32), rnd(32));
  const edSeed = rnd(32), mldsaSeed = rnd(32), kemUnlockSeed = rnd(32);
  const edPub = hex(ed25519.getPublicKey(edSeed)), mldsaPub = hex(mldsa65PublicKey(mldsaSeed));
  const credId = credentialId(unhex(edPub), unhex(mldsaPub));
  const accountId = hex(rnd(16)), serverId = tsSigKeyId(stk.publicKey), domain = "home.alice.flagship.services";
  const share = rnd(64), shareGen = 2, kBoot = rnd(64);
  const wrap = sealUnlockWrap({ accountId, serverId, holder: { id: credId, kemUnlockPub: hex(hybridSealKeygen(kemUnlockSeed).publicKey) }, shareGen: over.wrapGen ?? shareGen, shareId: hex(rnd(16)), authVersion: 4, share, issuedAt: Date.now() });
  holder.creds = { edSeed, mldsaSeed, kemUnlockSeed };
  const session = {
    username: "alice", accountId, credId, credential: {}, permissions: over.permissions ?? [`unlock:${serverId}`, `lease:${serverId}`],
    authState: { body: { version: 4, servers: [{ serverId, domain, stkEd: hex(stk.publicKey.subarray(0, 32)), unlockMode: over.unlockMode ?? "approve" }] }, stateHash: hex(rnd(32)) },
  };
  holder.session = session;
  const replySeed = rnd(32);
  const request = signSecretRequestV3(
    { serverDomain: domain, bootPubHex: hex(boot.publicKey.subarray(0, 32)), bootKeyId: tsSigKeyId(boot.publicKey), nonce: hex(rnd(32)), replyKemPub: hex(hybridSealKeygen(replySeed).publicKey), issuedAt: Date.now(), expiresAt: Date.now() + 6 * 3_600_000, projVersion: 4, projHash: session.authState.stateHash, shareGen },
    boot.secretKey,
  );
  const posts: any[] = [];
  const fetchFn = vi.fn(async (url: string, init?: any) => {
    const j = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
    if (url.endsWith("/boot-requests")) return j({ requests: [{ serverId, serverDomain: domain, request }] });
    if (url.endsWith("/boot-key")) return j({ binding: { bootPubHex: hex(boot.publicKey.subarray(0, 32)) } });
    if (url.endsWith("/unlock-wrap")) return j({ wrap });
    if (url.endsWith("/api/boot/unlock/reply") || url.includes("/api/boot/unlock/lease/")) { posts.push({ url, method: init.method, body: JSON.parse(init.body) }); return j({}); }
    return j({}, 404);
  });
  const pqMaterial = async () => ({ bootHybridPublicKey: boot.publicKey, leaseKemPublicKey: hex(hybridSealKeygen(rnd(32)).publicKey) });
  const kvStore = new Map<string, unknown>();
  const kv = { get: async (k: string) => kvStore.get(k) ?? null, put: async (k: string, v: unknown) => void kvStore.set(k, v) };
  const deps = { fetch: fetchFn, pqMaterial, kv, now: () => Date.now() };
  return { session, request, deps, posts, share, kBoot, replySeed, serverId, domain, boot, stk, kvStore, fetchFn };
}

describe("webapp unlock v3 flow", () => {
  it("lists a verified request and answers it with a reply posted to the boot host", async () => {
    const w = world();
    const [req] = await fetchBootRequestsV3(w.deps);
    expect(req.v3).toBe(true);
    expect(req.serverDomain).toBe(w.domain);
    await respondUnlockV3(req, w.deps);
    const post = w.posts.find((p) => p.url.endsWith("/api/boot/unlock/reply"))!;
    expect(post.body.nonce).toBe(w.request.nonce);
    expect(post.body.serverId).toBe(w.serverId);
    expect(post.body.reply.signer).toBe(w.session.credId);
    expect(post.body.reply.kind).toBe("unlock");
  });

  it("drops a request that names a server the chain doesn't, or a boot key that doesn't verify", async () => {
    const w = world();
    w.session.authState.body.servers[0].serverId = hex(rnd(32));
    expect(await fetchBootRequestsV3(w.deps)).toHaveLength(0);
    const w2 = world();
    const other = hybridSigKeygen(rnd(32), rnd(32));
    expect(await fetchBootRequestsV3({ ...w2.deps, pqMaterial: async () => ({ bootHybridPublicKey: other.publicKey }) })).toHaveLength(0);
  });

  it("refuses a credential without the unlock permission before it reads anything", async () => {
    const w = world({ permissions: [] });
    const [req] = await fetchBootRequestsV3(w.deps);
    await expect(respondUnlockV3(req, w.deps)).rejects.toMatchObject({ code: "needs-unlock-permission" });
    expect(w.fetchFn.mock.calls.some((c) => String(c[0]).endsWith("/unlock-wrap"))).toBe(false);
    expect(w.posts).toHaveLength(0);
  });

  it("refuses when the share generation moved on", async () => {
    const w = world({ wrapGen: 3 });
    const [req] = await fetchBootRequestsV3(w.deps);
    await expect(respondUnlockV3(req, w.deps)).rejects.toMatchObject({ code: "share-stale" });
    expect(w.posts).toHaveLength(0);
  });

  it("deposits a lease once in lease mode, then reports it current, and does nothing without the lease permission", async () => {
    const w = world({ unlockMode: "lease" });
    expect(await ensureLeaseDeposited(w.session, w.domain, w.deps)).toBe("deposited");
    const put = w.posts.find((p) => p.method === "PUT")!;
    expect(put.body.lease.serverId).toBe(w.serverId);
    expect(await ensureLeaseDeposited(w.session, w.domain, w.deps)).toBe("current");
    expect(w.posts.filter((p) => p.method === "PUT")).toHaveLength(1);
    const n = world({ unlockMode: "lease", permissions: [`unlock:${"x"}`] });
    expect(await ensureLeaseDeposited(n.session, n.domain, n.deps)).toBe("not-applicable");
    const a = world({ unlockMode: "approve" });
    expect(await ensureLeaseDeposited(a.session, a.domain, a.deps)).toBe("not-applicable");
  });

  it("deposits again when the head moved", async () => {
    const w = world({ unlockMode: "lease" });
    await ensureLeaseDeposited(w.session, w.domain, w.deps);
    w.session.authState.body.version = 5;
    expect(await ensureLeaseDeposited(w.session, w.domain, w.deps)).toBe("deposited");
  });
});
