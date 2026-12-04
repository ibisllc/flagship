/**
 * Architecture v2 milestone 2 on the box: the device book verifies and pins the account's ML-DSA
 * bindings, the box replays the owner's assurance policy chain itself (anti-rollback, fail
 * closed), and while strict is in force every sensitive order needs a hybrid signature by the
 * signer's bound key.
 */
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  GENESIS_DIGEST,
  assurancePolicyDigest,
  COMPATIBILITY_WITHDRAWN_AT,
  canonicalAssurancePolicyChange,
  canonicalPqKeyBinding,
  ed,
  hybridSigKeygen,
  hybridSign,
  legacyPolicyState,
  messagePurpose,
  signDeviceCapabilityGrant,
  type AssurancePolicyChange,
  type PqBindingRole,
  appRestoreUndoCanonicalBytes,
  serverRestoreMergeCanonicalBytes,
  serverRestoreStageCanonicalBytes,
} from "@flagship/protocol";
import { AccountDeviceBook } from "../src/accessPrincipals.js";
import { AssurancePolicySync } from "../src/assurancePolicySync.js";
import { authorizeSensitiveOrder } from "../src/adminAuthorityLocal.js";
import { setPqAuthority } from "../src/pqAuthority.js";
import { authorizeRestoreOrder } from "../src/serverArchive/merge/authorize.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const T = 1_790_000_000_000;
const U = "alice";
const S = "home.alice.flagship.services";
const seed = (n: number) => new Uint8Array(32).fill(n);

function identity(edN: number, pqN: number) {
  const sk = Uint8Array.from([...seed(edN), ...seed(pqN)]);
  return {
    seed: seed(edN),
    pubBytes: ed.getPublicKey(seed(edN)),
    pub: hex(ed.getPublicKey(seed(edN))),
    mldsa: hex(hybridSigKeygen(seed(edN), seed(pqN)).publicKey.subarray(32)),
    edSign: (m: Uint8Array) => ed.sign(m, seed(edN)),
    hybrid: (m: Uint8Array) => hex(hybridSign(sk, messagePurpose(m), m)),
  };
}
const irk = identity(1, 101);
const admin = identity(2, 102);
const dev = identity(3, 103);
const DEVICE_ID = "d1".repeat(16);

function binding(id: ReturnType<typeof identity>, role: PqBindingRole, subjectId: string, mldsa = id.mldsa, issuedAt = T) {
  const st = { role, subjectId, ed25519PubHex: id.pub, mldsaPubHex: mldsa, issuedAt };
  return { v: 1 as const, ...st, signature: id.hybrid(canonicalPqKeyBinding(st)) };
}

function listedGrant(pqKeyBinding?: unknown) {
  const g = { grantId: "11111111-1111-4111-8111-111111111111", username: U, deviceId: DEVICE_ID, devicePubKey: dev.pubBytes, scopes: ["browse", "admin"] as ("browse" | "admin")[], issuedAt: T - 1000, expiresAt: T + 90 * 86_400_000 };
  const sig = signDeviceCapabilityGrant(g, { privateKey: admin.seed, publicKey: admin.pubBytes } as never);
  return { grantId: g.grantId, username: U, deviceId: DEVICE_ID, devicePubHex: dev.pub, scopes: g.scopes, issuedAt: g.issuedAt, expiresAt: g.expiresAt, signatureHex: hex(sig), signerRoot: "admin-root", ...(pqKeyBinding ? { pqKeyBinding } : {}) };
}

function makeBook(body: () => unknown, path = join(mkdtempSync(join(tmpdir(), "pqbook-")), "account-devices.json")) {
  return new AccountDeviceBook({
    path,
    username: U,
    ownerIrkPub: () => irk.pubBytes,
    adminRootPub: () => admin.pubBytes,
    fetchGrants: async () => body(),
    now: () => T,
    minRefreshMs: 0,
  });
}

afterEach(() => setPqAuthority(null));

describe("device book bindings", () => {
  it("verifies each binding under the key the box trusts and pins the first ML-DSA key", async () => {
    let served: unknown = { grants: [listedGrant(binding(dev, "device", DEVICE_ID))], pqKeyBindings: { accountIrk: binding(irk, "account-irk", U), adminRoot: binding(admin, "admin-root", U) } };
    const path = join(mkdtempSync(join(tmpdir(), "pqbook-")), "account-devices.json");
    const b = makeBook(() => served, path);
    await b.refresh();
    expect(b.pqBindingFor(dev.pub)?.mldsaPubHex).toBe(dev.mldsa);
    expect(b.pqBindingFor(irk.pub)?.role).toBe("account-irk");
    expect(b.pqBindingFor(admin.pub)?.role).toBe("admin-root");

    // `.com` later relays the same device with another ML-DSA key: ignored, the pin holds.
    const swapped = identity(3, 77);
    served = { grants: [listedGrant(binding(swapped, "device", DEVICE_ID, swapped.mldsa, T + 1))], pqKeyBindings: {} };
    await b.refresh();
    expect(b.pqBindingFor(dev.pub)).toBeNull();
    expect(b.pqBindingFor(irk.pub)).toBeNull();

    // A binding under another key, or relabelled for another device, never verifies.
    const other = identity(9, 109);
    served = { grants: [listedGrant(binding(other, "device", DEVICE_ID))], pqKeyBindings: { accountIrk: binding(other, "account-irk", U) } };
    await b.refresh();
    expect(b.pqBindingFor(dev.pub)).toBeNull();
    expect(b.pqBindingFor(other.pub)).toBeNull();

    // The pin survives a restart.
    const again = makeBook(() => ({ grants: [listedGrant(binding(swapped, "device", DEVICE_ID, swapped.mldsa, T + 1))] }), path);
    await again.load();
    await again.refresh();
    expect(again.pqBindingFor(dev.pub)).toBeNull();
  });
});

function change(over: Partial<AssurancePolicyChange> = {}): AssurancePolicyChange {
  return {
    account: U, scope: { kind: "installation", id: S }, prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST,
    affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: [], signerKind: "admin-device", signerKeyId: dev.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T, ...over,
  };
}
const entry = (c: AssurancePolicyChange, by = dev) => ({
  change: c,
  signature: c.suite === "ed25519/v1" ? { suite: c.suite, signature: hex(by.edSign(canonicalAssurancePolicyChange(c))) } : { suite: c.suite, signature: by.hybrid(canonicalAssurancePolicyChange(c)) },
});

async function world(chain: () => unknown[], statePath = join(mkdtempSync(join(tmpdir(), "pqpol-")), "assurance-policy.json")) {
  const b = makeBook(() => ({ grants: [listedGrant(binding(dev, "device", DEVICE_ID))], pqKeyBindings: { adminRoot: binding(admin, "admin-root", U) } }));
  await b.refresh();
  const sync = new AssurancePolicySync({
    path: statePath,
    account: U,
    serverDomain: S,
    fetchChain: async () => ({ chain: chain(), evidence: { recoveryChecked: true } }),
    adminRootHex: () => admin.pub,
    isAdminDevice: (pub) => b.classify(pub)?.tier === "admin",
    bindingFor: (pub) => b.pqBindingFor(pub),
    ownEvidence: () => ({ stkBound: true, bootKeyHybrid: true }),
    now: () => T,
  });
  await sync.load();
  return { b, sync, statePath };
}

describe("the box replays the owner's chain", () => {
  const one = change();
  const back = change({ prior: "strict", next: "compatibility", generation: 2, prevDigest: assurancePolicyDigest(one), acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: T + 5 });

  it("adopts a verified chain and refuses a shorter one later", async () => {
    let chain: unknown[] = [entry(one)];
    const w = await world(() => chain);
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 1 });
    chain = [];
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", generation: 1 });
    chain = [entry(one), entry(back)];
    // A pre-0.5 leave is history: the chain moves to generation 2, the box stays strict (B-1).
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 2 });
    expect(w.sync.replayedState()).toMatchObject({ profile: "compatibility", generation: 2, enforcedEver: true });
    const restarted = await world(() => [], w.statePath);
    expect(restarted.sync.replayedState()).toMatchObject({ profile: "compatibility", generation: 2 });
    expect(restarted.sync.policy()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 2 });
  });

  it("strict from genesis (B-1): strict and enforced with no chain at all, browsers under the genesis exception; a connector's scope stays the owner's choice", async () => {
    const w = await world(() => []);
    expect(w.sync.policy()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 0 });
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 0 });
    expect(w.sync.replayedState()).toMatchObject({ profile: "compatibility", rollout: "legacy", generation: 0 });
    expect(w.sync.browsersAllowed()).toBe(true);
    const connector = new AssurancePolicySync({
      path: join(mkdtempSync(join(tmpdir(), "pqpol-")), "assurance-connector.json"),
      account: U,
      serverDomain: S,
      scope: { kind: "connector", id: `${S}:ai-openai` },
      fetchChain: async () => ({ chain: [] }),
      adminRootHex: () => admin.pub,
      isAdminDevice: () => false,
      bindingFor: () => null,
      ownEvidence: () => ({ stkBound: true, bootKeyHybrid: true }),
    });
    await connector.load();
    expect(connector.policy()).toMatchObject({ profile: "compatibility", rollout: "legacy" });
  });

  it("an owner's strict change that said only the Flagship app closes the browser exception", async () => {
    const w = await world(() => [entry(one)]);
    await w.sync.refresh();
    expect(w.sync.browsersAllowed()).toBe(false);
    const w2 = await world(() => [entry(change({ acknowledgedLoss: ["browser-without-pq-authentication"] }))]);
    await w2.sync.refresh();
    expect(w2.sync.browsersAllowed()).toBe(true);
  });

  it("no downgrade path: a change to compatibility issued at or after the cut-over stops the replay (0.5-RESUME §13)", async () => {
    const late = change({ prior: "strict", next: "compatibility", generation: 2, prevDigest: assurancePolicyDigest(one), acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: COMPATIBILITY_WITHDRAWN_AT });
    const w = await world(() => [entry(one), entry(late)]);
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 1 });
    expect(w.sync.replayedState()).toMatchObject({ profile: "strict", generation: 1 });
  });

  it("stops at a change it cannot verify: a forged one, a classical strict signer, a non-admin", async () => {
    const forged = entry(one);
    forged.signature.signature = entry(change({ issuedAt: T + 1 })).signature.signature;
    const replayed = async (chain: unknown[]) => {
      const w = await world(() => chain);
      await w.sync.refresh();
      return w.sync.replayedState();
    };
    expect((await replayed([forged])).generation).toBe(0);
    expect((await replayed([entry(change({ suite: "ed25519/v1" }))])).generation).toBe(0);
    expect((await replayed([entry(change({ signerKeyId: irk.pub }), irk)])).generation).toBe(0);
    expect((await replayed([entry(change({ account: "bob" }))])).generation).toBe(0);
    // A valid prefix is still taken.
    const tail = entry(back);
    tail.signature.signature = entry(change({ issuedAt: T + 2 })).signature.signature;
    expect(await replayed([entry(one), tail])).toMatchObject({ profile: "strict", generation: 1 });
  });

  it("reads an unreadable state file as strict until a chain that verifies a change arrives", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "pqpol-")), "assurance-policy.json");
    writeFileSync(path, "{not json");
    let chain: unknown[] = [];
    const w = await world(() => chain, path);
    expect(w.sync.policy()).toMatchObject({ profile: "strict", rollout: "enforced" });
    // An empty chain (or one that verifies nothing) never stands in for the lost state.
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced" });
    const forged = entry(one);
    forged.signature.signature = entry(change({ issuedAt: T + 1 })).signature.signature;
    chain = [forged];
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", rollout: "enforced" });
    chain = [entry(one), entry(back)];
    expect(await w.sync.refresh()).toMatchObject({ profile: "strict", generation: 2 });
    expect(w.sync.replayedState()).toMatchObject({ profile: "compatibility", generation: 2 });
  });

  it("keeps a second copy of the state: a damaged file falls back to it, never to legacy", async () => {
    const w = await world(() => [entry(one)]);
    await w.sync.refresh();
    writeFileSync(w.statePath, "{damaged");
    const again = await world(() => [], w.statePath);
    expect(again.sync.policy()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 1 });
    expect(await again.sync.refresh()).toMatchObject({ profile: "strict", generation: 1 });
    // The damaged file is rewritten from the copy.
    expect(JSON.parse(readFileSync(w.statePath, "utf8"))).toMatchObject({ profile: "strict", generation: 1 });
  });

  it("continues the chain from the state it holds, so a later admin-root change is adopted after the first signer is revoked", async () => {
    let chain: unknown[] = [entry(one)];
    let devAdmin = true;
    const b = makeBook(() => ({ grants: [listedGrant(binding(dev, "device", DEVICE_ID))], pqKeyBindings: { adminRoot: binding(admin, "admin-root", U) } }));
    await b.refresh();
    const sync = new AssurancePolicySync({
      path: join(mkdtempSync(join(tmpdir(), "pqpol-")), "assurance-policy.json"),
      account: U,
      serverDomain: S,
      fetchChain: async () => ({ chain, evidence: { recoveryChecked: true } }),
      adminRootHex: () => admin.pub,
      isAdminDevice: (pub) => devAdmin && b.classify(pub)?.tier === "admin",
      bindingFor: (pub) => b.pqBindingFor(pub),
      ownEvidence: () => ({ stkBound: true, bootKeyHybrid: true }),
      now: () => T,
    });
    await sync.load();
    expect(await sync.refresh()).toMatchObject({ profile: "strict", generation: 1 });
    devAdmin = false;
    const byRoot = change({ prior: "strict", next: "compatibility", generation: 2, prevDigest: assurancePolicyDigest(one), acknowledgedLoss: ["classical-signatures-accepted"], signerKind: "admin-root", signerKeyId: admin.pub, issuedAt: T + 10 });
    // The revoked device cannot sign the next change itself.
    chain = [entry(one), entry(back)];
    expect(await sync.refresh()).toMatchObject({ profile: "strict", generation: 1 });
    chain = [entry(one), entry(byRoot, admin)];
    expect(await sync.refresh()).toMatchObject({ profile: "strict", generation: 2 });
    expect(sync.replayedState()).toMatchObject({ profile: "compatibility", generation: 2 });
  });
});

describe("sensitive orders under strict", () => {
  const order = new TextEncoder().encode("flagship/server-self-delete/v1|alice|home|1");
  const verify = (o: Uint8Array, sig: Uint8Array, pub: Uint8Array) => ed.verify(sig, o, pub);
  const base = { order, verify, ownerIrkPub: irk.pubBytes, adminRootPub: admin.pubBytes, username: U, now: T };

  it("needs the signer's hybrid signature from genesis (B-1), before and after the owner's chain", async () => {
    const w = await world(() => [entry(change())]);
    const ctx = { policy: () => w.sync.policy(), bindingFor: (p: string) => w.b.pqBindingFor(p) };
    const classical = { ...base, signature: admin.edSign(order), pq: ctx };
    expect(authorizeSensitiveOrder(classical)).toBe(false);
    await w.sync.refresh();
    expect(authorizeSensitiveOrder(classical)).toBe(false);
    setPqAuthority(ctx);
    expect(authorizeSensitiveOrder({ ...base, signature: admin.edSign(order) })).toBe(false);
    const hybrid = { message: order, envelope: { suite: "hybrid-ed25519-mldsa65/v1" as const, signature: admin.hybrid(order) } };
    expect(authorizeSensitiveOrder({ ...base, signature: admin.edSign(order), hybrid })).toBe(true);
    // Another key's hybrid signature does not stand in for the signer's.
    expect(authorizeSensitiveOrder({ ...base, signature: admin.edSign(order), hybrid: { ...hybrid, envelope: { ...hybrid.envelope, signature: dev.hybrid(order) } } })).toBe(false);
  });

  it("restore-into-server orders: the admin root's hybrid half from genesis (B-1), else needs-hybrid", async () => {
    const w = await world(() => [entry(change())]);
    const pq = { policy: () => w.sync.policy(), bindingFor: (p: string) => w.b.pqBindingFor(p) };
    const a = { ownerIrkPub: irk.pubBytes, adminRootPub: admin.pubBytes, username: U, verify, pq };
    const orders = [
      serverRestoreStageCanonicalBytes({ serverDomain: S, archiveId: "00".repeat(16), bytes: 10, sha256: "ab".repeat(32), source: "saved", issuedAt: T }),
      serverRestoreMergeCanonicalBytes({ serverDomain: S, restoreId: "01".repeat(16), archiveId: "00".repeat(16), sha256: "ab".repeat(32), planSha256: "cd".repeat(32), issuedAt: T, expiresAt: T + 3_600_000 }),
      appRestoreUndoCanonicalBytes({ serverDomain: S, restoreId: "01".repeat(16), serviceId: "alice--notes", action: "undo", issuedAt: T }),
      appRestoreUndoCanonicalBytes({ serverDomain: S, restoreId: "01".repeat(16), serviceId: "alice--notes", action: "discard", issuedAt: T }),
    ];
    for (const o of orders) expect(authorizeRestoreOrder(a, o, admin.edSign(o), undefined)).toBe("needs-hybrid");
    await w.sync.refresh();
    for (const [i, o] of orders.entries()) {
      const pqSignature = { suite: "hybrid-ed25519-mldsa65/v1", signature: admin.hybrid(o) };
      expect(authorizeRestoreOrder(a, o, admin.edSign(o), undefined)).toBe("needs-hybrid");
      expect(authorizeRestoreOrder(a, o, admin.edSign(o), pqSignature)).toBe(true);
      // A hybrid half over another order (an undo for a discard) does not carry this one.
      const other = orders[(i + 1) % orders.length]!;
      expect(authorizeRestoreOrder(a, o, admin.edSign(o), { suite: "hybrid-ed25519-mldsa65/v1", signature: admin.hybrid(other) })).toBe("needs-hybrid");
      // Someone else's signature is never the admin's, quantum-safe or not.
      expect(authorizeRestoreOrder(a, o, dev.edSign(o), { suite: "hybrid-ed25519-mldsa65/v1", signature: dev.hybrid(o) })).toBe(false);
    }
  });
});
