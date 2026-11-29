#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for carrying an assurance-policy chain across an account rename
 * (packages/protocol/src/assurancePolicyCarry.ts): the carry's canonical bytes and digest, the scope ids it moves, and
 * the decision every port makes, and the carry a signing device builds from what `.com` lists (`forRename`). The carry's own signature is checked by the caller's gate and taken as valid here;
 * the rename order's Ed25519 signature is real (under `authorityPubHex`) and each port verifies it before applying.
 *
 * Run:          npx tsx tools/assurance-policy-carry-vectors.ts
 * CI freshness: npx tsx tools/assurance-policy-carry-vectors.ts --check
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed } from "../packages/protocol/src/edSync.js";
import { canonicalNameChange, type NameChange } from "../packages/protocol/src/nameDibs.js";
import { PolicyError, type PolicyState } from "../packages/protocol/src/assurancePolicy.js";
import {
  applyPolicyCarry,
  assurancePolicyCarryDigest,
  canonicalAssurancePolicyCarry,
  carryForRename,
  renamedPolicyScopeId,
  renameOrderDigest,
  type AssurancePolicyCarry,
} from "../packages/protocol/src/assurancePolicyCarry.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/assurance-policy/carry.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const seed = new Uint8Array(32).fill(0x5a);
const authorityPub = hex(ed.getPublicKey(seed));

function order(oldUsername: string, newUsername: string, issuedAt: number) {
  const request: NameChange = { aidPubHex: "11".repeat(32), oldUsername, newUsername, issuedAt };
  return { request, signatureHex: hex(ed.sign(canonicalNameChange(request), seed)) };
}

const rename = order("brave-otter", "alice", 1_795_000_000_000);
const otherRename = order("quiet-heron", "bob", 1_795_000_000_000);

const state: PolicyState = {
  scope: { kind: "installation", id: "home.brave-otter.flagship.services" },
  profile: "strict",
  rollout: "enforced",
  generation: 2,
  headDigest: "c3".repeat(32),
  enforcedEver: true,
};
const otherState: PolicyState = { ...state, scope: { kind: "installation", id: "home.quiet-heron.flagship.services" }, headDigest: "d4".repeat(32) };

const valid = carryForRename({
  state,
  order: rename.request,
  signerKind: "admin-root",
  signerKeyId: authorityPub,
  suite: "hybrid-ed25519-mldsa65/v1",
  issuedAt: 1_795_000_060_000,
})!;
const wrongHead: AssurancePolicyCarry = { ...valid, fromHeadDigest: "e5".repeat(32) };

function decide(s: PolicyState, carry: AssurancePolicyCarry, renameOrder: { request: NameChange } | null, account: string) {
  try {
    const next = applyPolicyCarry(s, carry, { account, renameOrder: renameOrder?.request ?? null, check: () => ({ suiteVerified: true, signerActive: true }) });
    return { ok: true, state: next };
  } catch (e) {
    if (e instanceof PolicyError) return { ok: false, error: e.code };
    throw e;
  }
}

const cases = [
  { name: "valid continuation", state, carry: valid, renameOrder: rename, account: "alice" },
  { name: "continuation without a rename order", state, carry: valid, renameOrder: null, account: "alice" },
  { name: "continuation pointing at the wrong head", state, carry: wrongHead, renameOrder: rename, account: "alice" },
  { name: "continuation replayed onto another account", state: otherState, carry: valid, renameOrder: rename, account: "bob" },
  { name: "continuation with another account's rename order", state, carry: valid, renameOrder: otherRename, account: "alice" },
].map((c) => ({ ...c, expect: decide(c.state, c.carry, c.renameOrder, c.account) }));

// What a signing device builds from a listed `{ state, renameOrder }` (GET /assurance-policy-carries): the admin root
// with its quantum-safe half, or an admin phone signing as its own admin device. Null where nothing is to be carried.
const DEVICE_KEY = "7c".repeat(32);
const forRename = [
  { name: "admin root, strict installation", state, signerKind: "admin-root", signerKeyId: authorityPub },
  { name: "admin phone as its admin device, strict installation", state, signerKind: "admin-device", signerKeyId: DEVICE_KEY },
  {
    name: "admin phone, an app's scope",
    state: { ...state, scope: { kind: "service", id: "home.brave-otter.flagship.services:notes" }, generation: 1, headDigest: "a1".repeat(32) },
    signerKind: "admin-device",
    signerKeyId: DEVICE_KEY.toUpperCase(),
  },
  { name: "a device scope keeps its id", state: { ...state, scope: { kind: "device", id: "0123456789abcdef0123456789abcdef" }, profile: "compatibility", rollout: "legacy", enforcedEver: false }, signerKind: "admin-device", signerKeyId: DEVICE_KEY },
  { name: "a scope of another account", state: otherState, signerKind: "admin-root", signerKeyId: authorityPub },
  { name: "a scope with no chain", state: { ...state, generation: 0, headDigest: "00".repeat(32) }, signerKind: "admin-root", signerKeyId: authorityPub },
].map((c) => {
  const built = carryForRename({ state: c.state as PolicyState, order: rename.request, signerKind: c.signerKind as "admin-root" | "admin-device", signerKeyId: c.signerKeyId, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: 1_795_000_060_000 });
  return {
    ...c,
    renameOrder: rename,
    suite: "hybrid-ed25519-mldsa65/v1",
    issuedAt: 1_795_000_060_000,
    expected: built ? { carry: built, canonical: new TextDecoder().decode(canonicalAssurancePolicyCarry(built)) } : null,
  };
});

const vectors = {
  description:
    "flagship/assurance-policy-carry/v1: the first entry of a scope's chain under an account's new name. It names the old head and the rename order; the carry's signature is taken as valid (the caller's gate checks it), the rename order's signature is real under authorityPubHex.",
  tag: "flagship/assurance-policy-carry/v1",
  authorityPubHex: authorityPub,
  carry: { carry: valid, canonical: new TextDecoder().decode(canonicalAssurancePolicyCarry(valid)), digest: assurancePolicyCarryDigest(valid) },
  renameOrderDigest: renameOrderDigest(rename.request),
  renamedScopeIds: [
    ["installation", "home.brave-otter.flagship.services"],
    ["service", "home.brave-otter.flagship.services:notes"],
    ["connector", "home.brave-otter.flagship.services:openai"],
    ["device", "0123456789abcdef0123456789abcdef"],
    ["installation", "home.bob.flagship.services"],
    ["service", "home.brave-otter.flagship.services"],
    ["installation", "brave-otter.flagship.services"],
  ].map(([kind, id]) => ({ kind, id, oldName: "brave-otter", newName: "alice", expected: renamedPolicyScopeId(kind!, id!, "brave-otter", "alice") })),
  cases,
  forRename,
};

const text = JSON.stringify(vectors, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error(`${OUT} is stale: run npx tsx tools/assurance-policy-carry-vectors.ts`);
    process.exit(1);
  }
} else {
  writeFileSync(OUT, text);
}
