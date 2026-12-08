import { describe, expect, it } from "vitest";
import { signVaultWriterReplacementV3, verifyVaultWriterReplacementV3 } from "../src/vaultWriterReplacement.js";
import { signVaultWriteV3, verifyVaultWriteV3, vaultWritePayloadDigestV3, type VaultWriteV3 } from "../src/vaultWrite.js";
import { hybridSigKeygen } from "../src/pqHybrid.js";
import { signVaultGenesisV3, signVaultWriterPossessionV3, vaultGenesisDigestV3, type VaultWriterEnrollmentV3 } from "../src/vaultAuthority.js";
import { applyVaultAuthorityChangeV3, canonicalVaultAuthorityChangeV3, initializeVaultAuthorityV3, signVaultAuthorityChangeV3, signVaultOwnerSuccessorV3, vaultWriterAuthorizedV3, type VaultAuthorityChangeV3, type VaultAuthorityStateV3 } from "../src/vaultAuthorityState.js";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const key = (n: number) => hybridSigKeygen(new Uint8Array(32).fill(n), new Uint8Array(32).fill(n + 1));
const owner = key(91), writer = key(93), successor = key(95);
const genesis = { vaultId: "11".repeat(16), ownerPub: hex(owner.publicKey), ownerGeneration: 0, policyDigest: "22".repeat(32), recoveryPub: hex(key(97).publicKey) };
const genesisSignature = signVaultGenesisV3(genesis, owner.secretKey);
function initial() { return initializeVaultAuthorityV3(genesis, genesisSignature, vaultGenesisDigestV3(genesis))!; }
function enroll(state: VaultAuthorityStateV3, grantId = "33".repeat(16), replaces = ""): VaultAuthorityChangeV3 {
  const enrollment: VaultWriterEnrollmentV3 = {vaultId: state.vaultId, genesisDigest: state.genesisDigest, stateDigest: state.headDigest, grantId, writerPub: hex(writer.publicKey), permissionsDigest: "44".repeat(32), pairingSession: "55".repeat(32), challenge: "66".repeat(32)};
  return {...base(state), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, writer.secretKey), replaces};
}
function base(state: VaultAuthorityStateV3) { return {vaultId: state.vaultId, genesisDigest: state.genesisDigest, sequence: state.sequence + 1, previousDigest: state.headDigest}; }
function signed(state: VaultAuthorityStateV3, change: VaultAuthorityChangeV3) { return applyVaultAuthorityChangeV3(state, change, signVaultAuthorityChangeV3(change, owner.secretKey)); }

describe("Vault authority v3 continuity primitives", () => {
  it("starts only from the authenticated pinned genesis", () => {
    expect(initial()).toMatchObject({sequence: 0, grants: [], headDigest: vaultGenesisDigestV3(genesis)});
    expect(initializeVaultAuthorityV3(genesis, genesisSignature, "ff".repeat(32))).toBeNull();
    expect(initializeVaultAuthorityV3({...genesis, recoveryPub: ""}, genesisSignature, vaultGenesisDigestV3({...genesis, recoveryPub: ""}))).toBeNull();
  });
  it("requires owner authorization and exact pairing-bound writer possession", () => {
    const state = initial(), change = enroll(state);
    expect(signed(state, change)?.grants).toEqual([{grantId: "33".repeat(16), writerPub: hex(writer.publicKey), permissionsDigest: "44".repeat(32), writerGeneration: 0, retired: false}]);
    expect(applyVaultAuthorityChangeV3(state, change, signVaultAuthorityChangeV3(change, writer.secretKey))).toBeNull();
    if (change.operation !== "enroll-writer") throw new Error("fixture");
    for (const field of ["permissionsDigest", "pairingSession", "challenge", "stateDigest"] as const) {
      const tampered = {...change, enrollment: {...change.enrollment, [field]: "77".repeat(32)}};
      expect(signed(state, tampered)).toBeNull();
    }
  });
  it("retires a grant atomically with replacement and never reuses its identity", () => {
    const empty = initial(), state = signed(empty, enroll(empty))!;
    const change = enroll(state, "88".repeat(16), "33".repeat(16));
    const next = signed(state, change)!;
    expect(next.grants.map(g => g.retired)).toEqual([true, false]);
    expect(state.grants[0]!.retired).toBe(false);
    expect(signed(next, enroll(next))).toBeNull();
    expect(signed(state, enroll(state, "99".repeat(16), "ff".repeat(16)))).toBeNull();
  });
  it("requires a surviving grant and the exact current head for writes", () => {
    const empty = initial(), state = signed(empty, enroll(empty))!;
    const request = {vaultId: state.vaultId, headDigest: state.headDigest, ...state.grants[0]!};
    expect(vaultWriterAuthorizedV3(state, request)).toBe(true);
    const change: VaultAuthorityChangeV3 = {...base(state), operation: "retire-writer", grantId: request.grantId};
    const next = signed(state, change)!;
    expect(vaultWriterAuthorizedV3(next, request)).toBe(false);
    expect(vaultWriterAuthorizedV3(next, {...request, headDigest: next.headDigest})).toBe(false);
    expect(signed(next, {...base(next), operation: "retire-writer", grantId: request.grantId})).toBeNull();
    expect(vaultWriterAuthorizedV3(state, {...request, vaultId: "ff".repeat(16)})).toBe(false);
    expect(vaultWriterAuthorizedV3(state, {...request, permissionsDigest: "ff".repeat(32)})).toBe(false);
  });
  it("rotates only with the current owner's authorization and successor possession", () => {
    const state = initial();
    const change: VaultAuthorityChangeV3 = {...base(state), operation: "rotate-owner", ownerPub: hex(successor.publicKey), ownerGeneration: 1};
    const authorization = signVaultAuthorityChangeV3(change, owner.secretKey);
    expect(applyVaultAuthorityChangeV3(state, change, authorization)).toBeNull();
    expect(applyVaultAuthorityChangeV3(state, change, authorization, signVaultOwnerSuccessorV3(change, writer.secretKey))).toBeNull();
    const next = applyVaultAuthorityChangeV3(state, change, authorization, signVaultOwnerSuccessorV3(change, successor.secretKey))!;
    expect(next.ownerPub).toBe(hex(successor.publicKey));
    expect(next.recoveryPub).toBe(state.recoveryPub);
    const grant = enroll(next);
    expect(signed(next, grant)).toBeNull();
    expect(applyVaultAuthorityChangeV3(next, grant, signVaultAuthorityChangeV3(grant, successor.secretKey))).not.toBeNull();
    const backwards = {...change, ownerGeneration: 0};
    expect(() => signVaultAuthorityChangeV3(backwards, owner.secretKey)).toThrow();
  });
  it("rejects replay, branch substitution and either broken signature component", () => {
    const state = initial(), change = enroll(state), signature = signVaultAuthorityChangeV3(change, owner.secretKey);
    const next = applyVaultAuthorityChangeV3(state, change, signature)!;
    expect(applyVaultAuthorityChangeV3(next, change, signature)).toBeNull();
    for (const altered of [{...change, previousDigest: "ee".repeat(32)}, {...change, vaultId: "ee".repeat(16)}, {...change, genesisDigest: "ee".repeat(32)}, {...change, sequence: 2}]) {
      expect(signed(state, altered)).toBeNull();
    }
    for (const index of [0, signature.length - 1]) {
      const broken = signature.slice(0, index) + (signature[index] === "0" ? "1" : "0") + signature.slice(index + 1);
      expect(applyVaultAuthorityChangeV3(state, change, broken)).toBeNull();
    }
    expect(() => canonicalVaultAuthorityChangeV3({...change, sequence: Number.MAX_SAFE_INTEGER + 1})).toThrow();
  });
  it("allows fresh G2 writes with K but never replays a G1 write or enrollment proof as G2", () => {
    const empty = initial(), first = enroll(empty), g1 = signed(empty, first)!;
    const request: VaultWriteV3 = {vaultId: g1.vaultId, genesisDigest: g1.genesisDigest, grantId: "33".repeat(16), headDigest: g1.headDigest,
      writerPub: hex(writer.publicKey), permissionsDigest: "44".repeat(32), operationId: "12".repeat(16), op: "delete", target: "slot/object", payloadDigest: vaultWritePayloadDigestV3(new Uint8Array()), issuedAt: 1};
    const captured = signVaultWriteV3(request, writer.secretKey);
    expect(verifyVaultWriteV3(g1, request, captured)).toBe(true);
    const revoked = signed(g1, {...base(g1), operation: "retire-writer", grantId: request.grantId})!;
    expect(verifyVaultWriteV3(revoked, request, captured)).toBe(false);
    const second = enroll(revoked, "88".repeat(16));
    if (first.operation !== "enroll-writer" || second.operation !== "enroll-writer") throw new Error("fixture");
    expect(signed(revoked, {...second, writerProof: first.writerProof})).toBeNull();
    const g2 = signed(revoked, second)!;
    expect(verifyVaultWriteV3(g2, request, captured)).toBe(false);
    const fresh = {...request, grantId: second.enrollment.grantId, headDigest: g2.headDigest};
    expect(verifyVaultWriteV3(g2, fresh, captured)).toBe(false);
    expect(verifyVaultWriteV3(g2, fresh, signVaultWriteV3(fresh, writer.secretKey))).toBe(true);
    for (const field of ["grantId", "headDigest", "genesisDigest", "operationId", "target", "payloadDigest", "op"] as const) {
      const changed = {...fresh, [field]: field === "op" ? "upload-abort" : field === "target" ? "other" : field === "grantId" || field === "operationId" ? "ff".repeat(16) : "ff".repeat(32)};
      expect(verifyVaultWriteV3(g2, changed, signVaultWriteV3(fresh, writer.secretKey))).toBe(false);
    }
  });
  it("permanently retires compromised material through owner rotation and serialized restore", () => {
    const empty = initial(), state = signed(empty, enroll(empty))!;
    const duplicate = signed(state, enroll(state, "88".repeat(16)))!;
    const retirement: VaultAuthorityChangeV3 = {...base(duplicate), operation: "retire-writer-key", writerPub: hex(writer.publicKey)};
    const retired = signed(duplicate, retirement)!;
    expect(retired.grants.every(g => g.retired)).toBe(true);
    expect(retired.retiredWriterKeys).toEqual([hex(writer.publicKey)]);
    expect(duplicate.retiredWriterKeys).toEqual([]);
    const rotation: VaultAuthorityChangeV3 = {...base(retired), operation: "rotate-owner", ownerPub: hex(successor.publicKey), ownerGeneration: 1};
    const rotated = applyVaultAuthorityChangeV3(retired, rotation, signVaultAuthorityChangeV3(rotation, owner.secretKey), signVaultOwnerSuccessorV3(rotation, successor.secretKey))!;
    const restored: VaultAuthorityStateV3 = JSON.parse(JSON.stringify(rotated));
    const reentry = enroll(restored, "99".repeat(16));
    expect(applyVaultAuthorityChangeV3(restored, reentry, signVaultAuthorityChangeV3(reentry, successor.secretKey))).toBeNull();
    expect(restored.retiredWriterKeys).toEqual(retired.retiredWriterKeys);
  });
  it("atomically replaces a compromised writer only with both components changed", () => {
    const empty = initial(), state = signed(empty, enroll(empty))!;
    const candidate = enroll(state, "88".repeat(16));
    if (candidate.operation !== "enroll-writer") throw new Error("fixture");
    const replacement = (pub: string, secret: Uint8Array): VaultAuthorityChangeV3 => {
      const enrollment = {...candidate.enrollment, writerPub: pub};
      const replacement = {...enrollment, oldWriterPub: hex(writer.publicKey), oldGeneration: 0, newGeneration: 1};
      return {...base(state), operation: "replace-compromised-writer", writerPub: hex(writer.publicKey), replacement, writerProof: signVaultWriterReplacementV3(replacement, secret)};
    };
    expect(signed(state, replacement(hex(writer.publicKey), writer.secretKey))).toBeNull();
    const reuseEd = hybridSigKeygen(new Uint8Array(32).fill(93), new Uint8Array(32).fill(102));
    const reuseMl = hybridSigKeygen(new Uint8Array(32).fill(103), new Uint8Array(32).fill(94));
    for (const k of [reuseEd, reuseMl]) expect(signed(state, replacement(hex(k.publicKey), k.secretKey))).toBeNull();
    const change = replacement(hex(successor.publicKey), successor.secretKey);
    expect(applyVaultAuthorityChangeV3(state, change, signVaultAuthorityChangeV3(change, writer.secretKey))).toBeNull();
    const next = signed(state, change)!;
    expect(next.grants.map(g => g.retired)).toEqual([true, false]);
    expect(next.grants[1]!.writerGeneration).toBe(1);
    expect(next.retiredWriterKeys).toEqual([hex(writer.publicKey)]);
    expect(state.retiredWriterKeys).toEqual([]);
  });

  it("requires the exact old generation and a distinct replacement proof purpose", () => {
    const empty = initial(), state = signed(empty, enroll(empty))!;
    const proposal = enroll(state, "88".repeat(16));
    if (proposal.operation !== "enroll-writer") throw new Error("fixture");
    const replacement = {...proposal.enrollment, writerPub: hex(successor.publicKey), oldWriterPub: hex(writer.publicKey), oldGeneration: 0, newGeneration: 1};
    const proof = signVaultWriterReplacementV3(replacement, successor.secretKey);
    const transition: VaultAuthorityChangeV3 = {...base(state), operation: "replace-compromised-writer", writerPub: replacement.oldWriterPub, replacement, writerProof: proof};
    expect(signed(state, {...transition, writerProof: signVaultWriterPossessionV3(replacement, successor.secretKey)})).toBeNull();
    const wrongGeneration = {...replacement, oldGeneration: 1, newGeneration: 2};
    expect(signed(state, {...transition, replacement: wrongGeneration, writerProof: signVaultWriterReplacementV3(wrongGeneration, successor.secretKey)})).toBeNull();
    expect(verifyVaultWriterReplacementV3({...replacement, newGeneration: 2}, proof)).toBe(false);
    const next = signed(state, transition)!;
    expect(next.grants[1]!.writerGeneration).toBe(1);
    // An explicit grant-only revoke and re-admit of the successor retains its key generation.
    const retired = signed(next, {...base(next), operation: "retire-writer", grantId: "88".repeat(16)})!;
    const enrollment = {...proposal.enrollment, stateDigest: retired.headDigest, writerPub: replacement.writerPub, grantId: "99".repeat(16)};
    const readmit: VaultAuthorityChangeV3 = {...base(retired), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, successor.secretKey), replaces: ""};
    expect(signed(retired, readmit)?.grants[2]!.writerGeneration).toBe(1);
  });

});
