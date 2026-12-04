/**
 * The box keeps its quantum-safe state across an account rename (assurancePolicyCarry.ts; naming doc §5): after the
 * re-home it holds the strict state it had, follows the owner's carry only with the rename order it verifies itself,
 * and refuses a plain change, a carry without its order, at the wrong head, or meant for another account.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  GENESIS_DIGEST,
  assurancePolicyDigest,
  canonicalAssurancePolicyCarry,
  canonicalAssurancePolicyChange,
  canonicalNameChange,
  carryForRename,
  ed,
  hybridSigKeygen,
  hybridSign,
  messagePurpose,
  verifyNameChange,
  type AssurancePolicyCarry,
  type AssurancePolicyChange,
  type CarriedRenameOrder,
  type NameChange,
  type PolicyState,
  type VerifiedPqKeyBinding,
  verifyPqKeyBinding,
  canonicalPqKeyBinding,
} from "@flagship/protocol";
import { AssurancePolicySync } from "../src/assurancePolicySync.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const T = 1_790_000_000_000;
const OLD = "brave-otter";
const NEW = "alice";
const S_OLD = `home.${OLD}.flagship.services`;
const S_NEW = `home.${NEW}.flagship.services`;
const seed = (n: number) => new Uint8Array(32).fill(n);
const sk = Uint8Array.from([...seed(2), ...seed(102)]);
const admin = {
  pub: hex(ed.getPublicKey(seed(2))),
  mldsa: hex(hybridSigKeygen(seed(2), seed(102)).publicKey.subarray(32)),
  edSign: (m: Uint8Array) => ed.sign(m, seed(2)),
  hybrid: (m: Uint8Array) => hex(hybridSign(sk, messagePurpose(m), m)),
};
const rootBinding: VerifiedPqKeyBinding = (() => {
  const st = { role: "admin-root" as const, subjectId: NEW, ed25519PubHex: admin.pub, mldsaPubHex: admin.mldsa, issuedAt: T };
  return verifyPqKeyBinding({ v: 1, ...st, signature: admin.hybrid(canonicalPqKeyBinding(st)) }, { role: "admin-root", subjectId: NEW, ed25519PubHex: admin.pub, now: T });
})();

const strict: AssurancePolicyChange = {
  account: OLD, scope: { kind: "installation", id: S_OLD }, prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST,
  affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: ["browser-without-pq-authentication"], signerKind: "admin-root", signerKeyId: admin.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T,
};
const changeEntry = (c: AssurancePolicyChange) => ({ change: c, signature: { suite: c.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(c)) } });
const request: NameChange = { aidPubHex: "11".repeat(32), oldUsername: OLD, newUsername: NEW, issuedAt: T + 30_000 };
const order: CarriedRenameOrder = { request, signatureHex: hex(admin.edSign(canonicalNameChange(request))) };
const headState: PolicyState = { scope: { kind: "installation", id: S_OLD }, profile: "strict", rollout: "enforced", generation: 1, headDigest: assurancePolicyDigest(strict), enforcedEver: true };
const carry = carryForRename({ state: headState, order: request, signerKind: "admin-root", signerKeyId: admin.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T + 60_000 })!;
const carryEntry = (c: AssurancePolicyCarry = carry, o: unknown = order) => ({ carry: c, ...(o ? { renameOrder: o } : {}), signature: { suite: c.suite, signature: admin.hybrid(canonicalAssurancePolicyCarry(c)) } });

const phoneSk = Uint8Array.from([...seed(3), ...seed(103)]);
const phone = {
  pub: hex(ed.getPublicKey(seed(3))),
  mldsa: hex(hybridSigKeygen(seed(3), seed(103)).publicKey.subarray(32)),
  hybrid: (m: Uint8Array) => hex(hybridSign(phoneSk, messagePurpose(m), m)),
};
const phoneBinding: VerifiedPqKeyBinding = (() => {
  const st = { role: "device" as const, subjectId: "d1".repeat(16), ed25519PubHex: phone.pub, mldsaPubHex: phone.mldsa, issuedAt: T };
  return verifyPqKeyBinding({ v: 1, ...st, signature: phone.hybrid(canonicalPqKeyBinding(st)) }, { role: "device", subjectId: "d1".repeat(16), ed25519PubHex: phone.pub, now: T });
})();

function sync(account: string, serverDomain: string, chain: () => unknown[], path: string, adminPhone = false) {
  return new AssurancePolicySync({
    path,
    account,
    serverDomain,
    fetchChain: async () => ({ chain: chain(), evidence: { recoveryChecked: true } }),
    adminRootHex: () => admin.pub,
    isAdminDevice: (pub) => adminPhone && pub === phone.pub,
    bindingFor: (pub) => (pub === admin.pub ? rootBinding : pub === phone.pub ? phoneBinding : null),
    ownEvidence: () => ({ stkBound: true, bootKeyHybrid: true }),
    verifyRenameOrder: (o) => verifyNameChange(o.request, Uint8Array.from(Buffer.from(o.signatureHex, "hex")), ed.getPublicKey(seed(2))),
    now: () => T,
  });
}

async function strictBeforeRename(): Promise<string> {
  const path = join(mkdtempSync(join(tmpdir(), "pqcarry-")), "assurance-policy.json");
  const before = sync(OLD, S_OLD, () => [changeEntry(strict)], path);
  await before.load();
  expect(await before.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 1 });
  return path;
}

describe("a strict box through its account's rename", () => {
  it("stays strict after the re-home with no carry yet, and refuses a plain change under the new name", async () => {
    const path = await strictBeforeRename();
    const plain: AssurancePolicyChange = { ...strict, account: NEW, scope: { kind: "installation", id: S_NEW }, prior: "strict", next: "compatibility", generation: 2, prevDigest: assurancePolicyDigest(strict), acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: T + 70_000 };
    let chain: unknown[] = [changeEntry(strict)];
    const after = sync(NEW, S_NEW, () => chain, path);
    await after.load();
    expect(after.policy()).toMatchObject({ profile: "strict", generation: 1 });
    expect(await after.refresh()).toMatchObject({ profile: "strict", generation: 1 });
    chain = [changeEntry(strict), changeEntry(plain)];
    expect(await after.refresh()).toMatchObject({ profile: "strict", generation: 1 });
  });

  it("follows the carry only with its verified rename order, at the right head, for this account", async () => {
    const path = await strictBeforeRename();
    let chain: unknown[] = [changeEntry(strict), carryEntry(carry, null)];
    const after = sync(NEW, S_NEW, () => chain, path);
    await after.load();
    expect(await after.refresh()).toMatchObject({ generation: 1 });
    chain = [changeEntry(strict), carryEntry({ ...carry, fromHeadDigest: "ab".repeat(32) })];
    expect(await after.refresh()).toMatchObject({ generation: 1 });
    const forged = { ...order, signatureHex: hex(ed.sign(canonicalNameChange(request), seed(9))) };
    chain = [changeEntry(strict), carryEntry(carry, forged)];
    expect(await after.refresh()).toMatchObject({ generation: 1 });
    chain = [changeEntry(strict), carryEntry()];
    expect(await after.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 2 });
    expect(after.policy().scope.id).toBe(S_NEW);
    expect(after.browsersAllowed()).toBe(true);

    // A change after the carry chains to it as usual.
    const next: AssurancePolicyChange = { ...strict, account: NEW, scope: { kind: "installation", id: S_NEW }, prior: "strict", next: "compatibility", generation: 3, prevDigest: after.policy().headDigest, acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: T + 80_000 };
    chain = [changeEntry(strict), carryEntry(), changeEntry(next)];
    // A pre-0.5 leave continues the chain (history); the box stays strict from genesis (B-1).
    expect(await after.refresh()).toMatchObject({ profile: "strict", generation: 3 });
    expect(after.replayedState()).toMatchObject({ profile: "compatibility", generation: 3 });
  });

  it("follows a carry an admin phone signed as its admin device, only while the box holds it as one", async () => {
    const byPhone = carryForRename({ state: headState, order: request, signerKind: "admin-device", signerKeyId: phone.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T + 60_000 })!;
    const entry = { carry: byPhone, renameOrder: order, signature: { suite: byPhone.suite, signature: phone.hybrid(canonicalAssurancePolicyCarry(byPhone)) } };
    const notAdmin = sync(NEW, S_NEW, () => [changeEntry(strict), entry], await strictBeforeRename());
    await notAdmin.load();
    expect(await notAdmin.refresh()).toMatchObject({ generation: 1 });
    const held = sync(NEW, S_NEW, () => [changeEntry(strict), entry], await strictBeforeRename(), true);
    await held.load();
    expect(await held.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 2 });
    expect(held.policy().scope.id).toBe(S_NEW);
  });

  it("a box with no state replays the old part and the carry; another account's box takes none of it", async () => {
    const chain = [changeEntry(strict), carryEntry()];
    const fresh = sync(NEW, S_NEW, () => chain, join(mkdtempSync(join(tmpdir(), "pqcarry-")), "assurance-policy.json"));
    await fresh.load();
    expect(await fresh.refresh()).toMatchObject({ profile: "strict", rollout: "enforced", generation: 2 });
    const other = sync("bob", "home.bob.flagship.services", () => chain, join(mkdtempSync(join(tmpdir(), "pqcarry-")), "assurance-policy.json"));
    await other.load();
    expect(await other.refresh()).toMatchObject({ profile: "strict", generation: 0 });
    expect(other.replayedState()).toMatchObject({ profile: "compatibility", generation: 0 });
  });
});
