/**
 * Carrying the quantum-safe state across an account rename on `.com` (assurancePolicyCarry.ts; naming doc §5): the
 * chain moves with the server's scope, goes on only through a carry that names the old head and the rename order
 * `.com` holds, and the account-irk / admin-root bindings under the new name keep the ML-DSA key bound before.
 */
import { describe, expect, it } from "vitest";
import {
  GENESIS_DIGEST,
  assurancePolicyDigest,
  bootKeyBindingToWire,
  canonicalAssurancePolicyCarry,
  canonicalAssurancePolicyChange,
  canonicalNameChange,
  canonicalPqKeyBinding,
  carryForRename,
  ed,
  hybridSigKeygen,
  hybridSign,
  messagePurpose,
  signBootKeyBinding,
  signBootKeyBindingV2,
  signDeviceCapabilityGrant,
  type AssurancePolicyCarry,
  type AssurancePolicyChange,
  type NameChange,
  type PolicyState,
  type PqBindingRole,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleGetAssurancePolicy,
  handleGetAssurancePolicyCarries,
  handlePostAssurancePolicyChange,
  handlePutAccountPqKeyBinding,
} from "../src/accountPqTrust.js";
import { handlePutBootKey } from "../src/bootKeys.js";
import { handlePutPqKeyBinding } from "../src/pqKeyBindings.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const T = 1_790_000_000_000;
const OLD = "brave-otter";
const NEW = "alice";
const S_OLD = `home.${OLD}.flagship.services`;
const S_NEW = `home.${NEW}.flagship.services`;
const AID = "11".repeat(32);
const seed = (n: number) => new Uint8Array(32).fill(n);

function identity(edN: number, pqN: number) {
  const pub = hex(ed.getPublicKey(seed(edN)));
  const sk = Uint8Array.from([...seed(edN), ...seed(pqN)]);
  return {
    pub,
    mldsa: hex(hybridSigKeygen(seed(edN), seed(pqN)).publicKey.subarray(32)),
    edSign: (m: Uint8Array) => ed.sign(m, seed(edN)),
    hybrid: (m: Uint8Array) => hex(hybridSign(sk, messagePurpose(m), m)),
  };
}
const irk = identity(1, 101);
const admin = identity(2, 102);
const dev = identity(3, 103);
const stk = identity(4, 104);
const DEVICE_ID = "d1".repeat(16);

function binding(id: ReturnType<typeof identity>, role: PqBindingRole, subjectId: string, issuedAt = T, mldsa = id.mldsa) {
  const st = { role, subjectId, ed25519PubHex: id.pub, mldsaPubHex: mldsa, issuedAt };
  return { v: 1 as const, ...st, signature: id.hybrid(canonicalPqKeyBinding(st)) };
}

async function world() {
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: OLD, irkPubHex: irk.pub, claimedAt: T, adminRootPubHex: admin.pub, aidPubHex: AID });
  await storage.deviceIdentities.put({ accountId: OLD, deviceId: DEVICE_ID, devicePubHex: dev.pub, platformClass: "ios", createdAt: T, lastSeenAt: T, revokedAt: null });
  const g = { grantId: "11111111-1111-4111-8111-111111111111", username: OLD, deviceId: DEVICE_ID, devicePubKey: ed.getPublicKey(seed(3)), scopes: ["browse", "admin"], issuedAt: T - 1000, expiresAt: T + 90 * 86_400_000 };
  const sig = signDeviceCapabilityGrant(g as never, { privateKey: seed(2), publicKey: ed.getPublicKey(seed(2)) } as never);
  await storage.deviceCapabilityGrants.put({ grantId: g.grantId, username: OLD, deviceId: DEVICE_ID, devicePubHex: dev.pub, scopesJson: JSON.stringify(g.scopes), issuedAt: g.issuedAt, expiresAt: g.expiresAt, signatureHex: hex(sig), revokedAt: null, signerRoot: "admin-root" });
  await storage.servers.put({ serverDomain: S_OLD, username: OLD, identityPubKeyHex: stk.pub, registeredAt: T });
  const now = () => T + 60_000;
  const deps = { usernames: storage.usernames, identities: storage.deviceIdentities, grants: storage.deviceCapabilityGrants, servers: storage.servers, pqTrust: storage.pqTrust, recovery: storage.webauthnRecovery, nameChanges: storage.nameChanges, now };
  // The box's own evidence and the admin's bindings, then strict under the old name.
  const pq = { servers: storage.servers, pqTrust: storage.pqTrust, now };
  expect((await handlePutPqKeyBinding(pq, S_OLD, binding(stk, "box-stk", S_OLD))).status).toBe(200);
  const b = { serverDomain: S_OLD, bootPubHex: hex(ed.getPublicKey(seed(9))), issuedAt: T };
  const boot = bootKeyBindingToWire(b, signBootKeyBinding(b, stk.edSign), signBootKeyBindingV2(b, (m) => Buffer.from(stk.hybrid(m), "hex")));
  expect((await handlePutBootKey({ servers: storage.servers, serverBootKeys: storage.serverBootKeys, pqTrust: storage.pqTrust, now }, S_OLD, boot)).status).toBe(200);
  expect((await handlePutAccountPqKeyBinding(deps, OLD, binding(dev, "device", DEVICE_ID))).status).toBe(200);
  expect((await handlePutAccountPqKeyBinding(deps, OLD, binding(admin, "admin-root", OLD))).status).toBe(200);
  expect((await handlePutAccountPqKeyBinding(deps, OLD, binding(irk, "account-irk", OLD))).status).toBe(200);
  await storage.webauthnRecovery.upsert({
    username: OLD, credentialIdHex: "ab", wrappedUmkB64: "x", irkPubHex: irk.pub, createdAt: T, updatedAt: T,
    signed: { digestHex: "cd".repeat(32), generation: 1, signedClaimJson: "{}", signatureHex: "ef".repeat(64) },
    passkey: { coseHex: "a5", alg: -7 },
  } as never);
  const strict: AssurancePolicyChange = {
    account: OLD, scope: { kind: "installation", id: S_OLD }, prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST,
    affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: [], signerKind: "admin-root", signerKeyId: admin.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T,
  };
  const r = await handlePostAssurancePolicyChange(deps, OLD, { change: strict, signature: { suite: strict.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(strict)) } });
  expect(r.status).toBe(200);
  return { storage, deps, strict };
}

/** What the D1 rename batch does for these rows. */
async function rename(w: Awaited<ReturnType<typeof world>>): Promise<{ request: NameChange; signatureHex: string }> {
  const request: NameChange = { aidPubHex: AID, oldUsername: OLD, newUsername: NEW, issuedAt: T + 30_000 };
  const signatureHex = hex(admin.edSign(canonicalNameChange(request)));
  expect(await w.storage.nameChanges.renameAccount({ aidPubHex: AID, oldUsername: OLD, newUsername: NEW, at: T + 30_000, requestJson: JSON.stringify(request), signatureHex })).toEqual({ ok: true });
  await w.storage.servers.put({ serverDomain: S_NEW, username: NEW, identityPubKeyHex: stk.pub, registeredAt: T });
  await w.storage.deviceIdentities.put({ accountId: NEW, deviceId: DEVICE_ID, devicePubHex: dev.pub, platformClass: "ios", createdAt: T, lastSeenAt: T, revokedAt: null });
  w.storage.pqTrust.moveServerScopes(S_OLD, S_NEW);
  return { request, signatureHex };
}

function signedCarry(c: AssurancePolicyCarry, by = admin, classical = false) {
  const m = canonicalAssurancePolicyCarry(c);
  return { carry: c, signature: classical ? { suite: "ed25519/v1", signature: hex(by.edSign(m)) } : { suite: c.suite, signature: by.hybrid(m) } };
}

describe("carrying the policy chain across a rename", () => {
  it("lists what to carry, refuses a plain change, a carry without its rename order, at the wrong head or classical, and takes the right one", async () => {
    const w = await world();
    const order = await rename(w);
    // The admin root binds again under the new name, with the key it bound before.
    expect((await handlePutAccountPqKeyBinding(w.deps, NEW, binding(admin, "admin-root", NEW, T + 40_000))).status).toBe(200);

    const listed = (await handleGetAssurancePolicyCarries(w.deps, NEW)).body as { carries: Array<{ state: PolicyState; renameOrder: typeof order }> };
    expect(listed.carries).toHaveLength(1);
    const { state, renameOrder } = listed.carries[0]!;
    expect(state).toMatchObject({ scope: { kind: "installation", id: S_OLD }, profile: "strict", rollout: "enforced", generation: 1, headDigest: assurancePolicyDigest(w.strict) });
    expect(renameOrder).toEqual(order);

    // Strict stays strict at .com with no carry yet, and a plain change can't skip the carry.
    const before = (await handleGetAssurancePolicy(w.deps, NEW, "installation", S_NEW)).body as { state: PolicyState };
    expect(before.state).toMatchObject({ profile: "strict", rollout: "enforced", generation: 1 });
    const plain: AssurancePolicyChange = { ...w.strict, account: NEW, scope: { kind: "installation", id: S_NEW }, prior: "strict", next: "compatibility", generation: 2, prevDigest: state.headDigest, acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: T + 50_000 };
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, { change: plain, signature: { suite: plain.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(plain)) } })).body).toEqual({ error: "compatibility-withdrawn" });
    const plainStrict: AssurancePolicyChange = { ...plain, next: "strict", acknowledgedLoss: [] };
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, { change: plainStrict, signature: { suite: plainStrict.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(plainStrict)) } })).body).toEqual({ error: "carry-required" });

    const carry = carryForRename({ state, order: renameOrder.request, signerKind: "admin-root", signerKeyId: admin.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T + 50_000 })!;
    expect(carry.scope.id).toBe(S_NEW);
    const noOrder = { ...carry, renameOrderDigest: "ee".repeat(32) };
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry(noOrder))).body).toEqual({ error: "no-rename-order" });
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry({ ...carry, fromHeadDigest: "ab".repeat(32) }))).body).toEqual({ error: "broken-chain" });
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry({ ...carry, suite: "ed25519/v1" }, admin, true))).body).toEqual({ error: "strict-requires-hybrid" });
    expect((await handlePostAssurancePolicyChange(w.deps, "bob", signedCarry(carry))).status).toBe(404);
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry(carry, irk))).body).toEqual({ error: "bad-signature" });

    const ok = await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry(carry));
    expect(ok.status).toBe(200);
    expect((ok.body as { state: PolicyState }).state).toMatchObject({ scope: { id: S_NEW }, profile: "strict", rollout: "enforced", generation: 2 });
    expect(((await handleGetAssurancePolicyCarries(w.deps, NEW)).body as { carries: unknown[] }).carries).toEqual([]);

    // Served with the order it names, after the old entry; a change then follows the carry.
    const got = (await handleGetAssurancePolicy(w.deps, NEW, "installation", S_NEW)).body as { chain: Array<Record<string, unknown>> };
    expect(got.chain.map((e) => ("carry" in e ? "carry" : "change"))).toEqual(["change", "carry"]);
    expect(got.chain[1]!.renameOrder).toEqual(order);
    const after = { ...plain, prevDigest: (ok.body as { state: PolicyState }).state.headDigest, generation: 3 };
    // Judged as any change: leaving strict is withdrawn (0.5-RESUME §13).
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, { change: after, signature: { suite: after.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(after)) } })).body).toEqual({ error: "compatibility-withdrawn" });
  });

  it("an admin phone without the admin root's quantum-safe half carries as its own admin device", async () => {
    const w = await world();
    const order = await rename(w);
    // The renaming phone minted its grant again under the new name (the admin root signs it).
    const g = { grantId: "22222222-2222-4222-8222-222222222222", username: NEW, deviceId: DEVICE_ID, devicePubKey: ed.getPublicKey(seed(3)), scopes: ["browse", "admin"], issuedAt: T + 35_000, expiresAt: T + 90 * 86_400_000 };
    const gsig = signDeviceCapabilityGrant(g as never, { privateKey: seed(2), publicKey: ed.getPublicKey(seed(2)) } as never);
    await w.storage.deviceCapabilityGrants.put({ grantId: g.grantId, username: NEW, deviceId: DEVICE_ID, devicePubHex: dev.pub, scopesJson: JSON.stringify(g.scopes), issuedAt: g.issuedAt, expiresAt: g.expiresAt, signatureHex: hex(gsig), revokedAt: null, signerRoot: "admin-root" });
    const { state } = ((await handleGetAssurancePolicyCarries(w.deps, NEW)).body as { carries: Array<{ state: PolicyState }> }).carries[0]!;
    const carry = carryForRename({ state, order: order.request, signerKind: "admin-device", signerKeyId: dev.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T + 50_000 })!;
    // The phone's Ed25519 half alone is refused on a strict scope.
    expect((await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry({ ...carry, suite: "ed25519/v1" }, dev, true))).status).toBe(403);
    const ok = await handlePostAssurancePolicyChange(w.deps, NEW, signedCarry(carry, dev));
    expect(ok.status).toBe(200);
    expect((ok.body as { state: PolicyState }).state).toMatchObject({ scope: { id: S_NEW }, profile: "strict", generation: 2 });
    expect(((await handleGetAssurancePolicyCarries(w.deps, NEW)).body as { carries: unknown[] }).carries).toEqual([]);
  });

  it("keeps the first ML-DSA key per Ed25519 key across the rename", async () => {
    const w = await world();
    await rename(w);
    const other = identity(1, 77);
    expect(await handlePutAccountPqKeyBinding(w.deps, NEW, binding(other, "account-irk", NEW, T + 40_000))).toEqual({ status: 409, body: { error: "pq-key-changed" } });
    expect((await handlePutAccountPqKeyBinding(w.deps, NEW, binding(irk, "account-irk", NEW, T + 40_000))).status).toBe(200);
  });
});
