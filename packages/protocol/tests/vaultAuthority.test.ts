import { describe, expect, it } from "vitest";
import { hybridSigKeygen } from "../src/pqHybrid.js";
import { signVaultGenesisV3, verifyVaultGenesisV3, vaultGenesisDigestV3, signVaultWriterPossessionV3, verifyVaultWriterPossessionV3 } from "../src/vaultAuthority.js";
const owner = hybridSigKeygen(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2));
const writer = hybridSigKeygen(new Uint8Array(32).fill(3), new Uint8Array(32).fill(4));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const genesis = { vaultId: "ab".repeat(16), ownerPub: hex(owner.publicKey), ownerGeneration: 0, policyDigest: "cd".repeat(32), recoveryPub: "" };
describe("Vault authority v3", () => {
  it("authenticates genesis policy, identity and recovery commitment", () => {
    const sig = signVaultGenesisV3(genesis, owner.secretKey);
    expect(verifyVaultGenesisV3(genesis, sig)).toBe(true);
    for (const altered of [{ ...genesis, vaultId: "ef".repeat(16) }, { ...genesis, recoveryPub: hex(writer.publicKey) }, { ...genesis, ownerGeneration: 1 }]) expect(verifyVaultGenesisV3(altered, sig)).toBe(false);
    expect(verifyVaultGenesisV3(genesis, "00".repeat(64))).toBe(false);
  });
  it("binds writer possession to exact key, genesis, state and fresh pairing challenge", () => {
    const e = { vaultId: genesis.vaultId, genesisDigest: vaultGenesisDigestV3(genesis), stateDigest: "11".repeat(32), grantId: "22".repeat(16), writerPub: hex(writer.publicKey), permissionsDigest: "33".repeat(32), pairingSession: "44".repeat(32), challenge: "55".repeat(32) };
    const sig = signVaultWriterPossessionV3(e, writer.secretKey);
    expect(verifyVaultWriterPossessionV3(e, sig)).toBe(true);
    for (const altered of [{ ...e, writerPub: hex(owner.publicKey) }, { ...e, genesisDigest: "66".repeat(32) }, { ...e, stateDigest: "77".repeat(32) }, { ...e, challenge: "88".repeat(32) }, { ...e, pairingSession: "99".repeat(32) }]) expect(verifyVaultWriterPossessionV3(altered, sig)).toBe(false);
  });
});
