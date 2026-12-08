import {readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";
// @ts-expect-error served webapp module
import {canonicalVaultGenesisV3, vaultGenesisDigestV3, signVaultGenesisV3, verifyVaultGenesisV3, canonicalVaultWriterEnrollmentV3, verifyVaultWriterPossessionV3} from "../public/webapp/lib/vaultAuthorityV3.js";
const v = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/vault-authority-v3/vectors.json", import.meta.url), "utf8"));
describe("Vault v3 authority shared vectors", () => {
  it("matches canonical genesis, digest and both hybrid components", () => {
    for (const x of v.genesis) {
      expect(new TextDecoder().decode(canonicalVaultGenesisV3(x.record))).toBe(x.canonical);
      expect(vaultGenesisDigestV3(x.record)).toBe(x.digest);
      expect(verifyVaultGenesisV3(x.record, x.signature)).toBe(true);
      expect(verifyVaultGenesisV3(x.record, signVaultGenesisV3(x.record, Uint8Array.from(Buffer.from(v.ownerSecretKeyHex, "hex"))))).toBe(true);
      for (const field of ["vaultId", "policyDigest", "ownerPub", "recoveryPub"]) {
        const old = x.record[field]; const changed = old ? (old[0] === "0" ? "1" : "0") + old.slice(1) : x.record.ownerPub;
        expect(verifyVaultGenesisV3({...x.record, [field]: changed}, x.signature)).toBe(false);
      }
      expect(verifyVaultGenesisV3({...x.record, ownerGeneration: 1}, x.signature)).toBe(false);
      for (const offset of [0, 128]) {
        const s = x.signature; const changed = s.slice(0, offset) + (s[offset] === "0" ? "1" : "0") + s.slice(offset + 1);
        expect(verifyVaultGenesisV3(x.record, changed)).toBe(false);
      }
      expect(verifyVaultGenesisV3(x.record, x.signature.slice(0, 128))).toBe(false);
    }
  });
  it("binds every enrollment field and refuses captured proof in a new ceremony", () => {
    const x = v.enrollment;
    expect(new TextDecoder().decode(canonicalVaultWriterEnrollmentV3(x.record))).toBe(x.canonical);
    expect(verifyVaultWriterPossessionV3(x.record, x.signature)).toBe(true);
    for (const [field, old] of Object.entries(x.record) as [string, string][]) {
      expect(verifyVaultWriterPossessionV3({...x.record, [field]: (old[0] === "0" ? "1" : "0") + old.slice(1)}, x.signature)).toBe(false);
    }
    expect(verifyVaultWriterPossessionV3(x.record, x.signature.slice(0, 128))).toBe(false);
  });
  it("rejects noncanonical and unsafe fields", () => {
    const g = v.genesis[0].record;
    for (const generation of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1]) expect(() => canonicalVaultGenesisV3({...g, ownerGeneration: generation})).toThrow();
    expect(() => canonicalVaultGenesisV3({...g, vaultId: g.vaultId.toUpperCase()})).toThrow();
    expect(() => canonicalVaultWriterEnrollmentV3({...v.enrollment.record, challenge: ""})).toThrow();
  });
});
