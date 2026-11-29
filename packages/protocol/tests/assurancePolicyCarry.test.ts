import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  PolicyError,
  applyPolicyCarry,
  applyPolicyChange,
  assurancePolicyCarryDigest,
  canonicalAssurancePolicyCarry,
  carryForRename,
  parseAssurancePolicyCarry,
  parseCarriedRenameOrder,
  renamedPolicyScopeId,
  renameOrderDigest,
  verifyNameChange,
  type AssurancePolicyChange,
  type PolicyState,
} from "../src/index.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../test-vectors/assurance-policy/carry.json"), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const yes = () => ({ suiteVerified: true, signerActive: true });

describe("assurance-policy carry vectors", () => {
  it("canonical bytes, digest and the rename order digest", () => {
    expect(new TextDecoder().decode(canonicalAssurancePolicyCarry(V.carry.carry))).toBe(V.carry.canonical);
    expect(assurancePolicyCarryDigest(V.carry.carry)).toBe(V.carry.digest);
    expect(renameOrderDigest(V.cases[0].renameOrder.request)).toBe(V.renameOrderDigest);
    expect(parseAssurancePolicyCarry(V.carry.carry)).toEqual(V.carry.carry);
  });

  it("scope ids under the new name", () => {
    for (const s of V.renamedScopeIds) expect(renamedPolicyScopeId(s.kind, s.id, s.oldName, s.newName)).toBe(s.expected);
  });

  it("builds the carry a signing device sends for each listed scope", () => {
    for (const c of V.forRename) {
      const got = carryForRename({ state: c.state, order: c.renameOrder.request, signerKind: c.signerKind, signerKeyId: c.signerKeyId, suite: c.suite, issuedAt: c.issuedAt });
      expect(got, c.name).toEqual(c.expected?.carry ?? null);
      if (got) expect(new TextDecoder().decode(canonicalAssurancePolicyCarry(got)), c.name).toBe(c.expected.canonical);
    }
  });

  it("every case decides as the vectors say", () => {
    for (const c of V.cases) {
      const order = c.renameOrder ? parseCarriedRenameOrder(c.renameOrder) : null;
      if (order) expect(verifyNameChange(order.request, unhex(order.signatureHex), unhex(V.authorityPubHex))).toBe(true);
      let got: unknown;
      try {
        got = { ok: true, state: applyPolicyCarry(c.state, c.carry, { account: c.account, renameOrder: order?.request ?? null, check: yes }) };
      } catch (e) {
        got = { ok: false, error: (e as PolicyError).code };
      }
      expect(got, c.name).toEqual(c.expect);
    }
  });

  it("a strict scope refuses a classical carry, and a change after it chains to its digest", () => {
    const c = V.cases[0];
    expect(() =>
      applyPolicyCarry(c.state, { ...c.carry, suite: "ed25519/v1" }, { account: "alice", renameOrder: c.renameOrder.request, check: yes }),
    ).toThrow(expect.objectContaining({ code: "classical-signer-refused" }));
    const carried: PolicyState = applyPolicyCarry(c.state, c.carry, { account: "alice", renameOrder: c.renameOrder.request, check: yes });
    const next: AssurancePolicyChange = {
      account: "alice",
      scope: carried.scope,
      prior: "strict",
      next: "compatibility",
      generation: carried.generation + 1,
      prevDigest: carried.headDigest,
      affectedPeersDigest: "00".repeat(32),
      acknowledgedLoss: ["classical-signatures-accepted"],
      signerKind: "admin-root",
      signerKeyId: V.authorityPubHex,
      suite: "hybrid-ed25519-mldsa65/v1",
      issuedAt: 1_795_000_120_000,
    };
    expect(applyPolicyChange(carried, next, yes).generation).toBe(4);
  });
});
