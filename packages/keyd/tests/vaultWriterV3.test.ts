import { describe, expect, it } from "vitest";
import { canonicalVaultWriteV3, hybridVerify, TAG_VAULT_WRITE_V3, verifyVaultWriterPossessionV3 } from "@flagship/protocol";
import { KeydService } from "../src/service.js";
const create = () => new KeydService({ identitySeed: new Uint8Array(32).fill(1), vaultWriterSeed: new Uint8Array(32).fill(2) });
const vaultId = "ab".repeat(16);
describe("keyd per-Vault writer v3", () => {
  it("separates Vaults, preserves identity on restart and authenticates the pairing transcript", () => {
    const service = create();
    const writerPub = String(service.handle({ id: 1, op: "vault.public.v3", args: { vaultId } }).result.publicKey);
    expect(create().handle({ id: 1, op: "vault.public.v3", args: { vaultId } }).result.publicKey).toBe(writerPub);
    expect(service.handle({ id: 2, op: "vault.public.v3", args: { vaultId: "cd".repeat(16) } }).result.publicKey).not.toBe(writerPub);
    const request = { vaultId, genesisDigest: "12".repeat(32), stateDigest: "13".repeat(32), grantId: "14".repeat(16), permissionsDigest: "15".repeat(32), pairingSession: "16".repeat(32), challenge: "17".repeat(32) };
    const signature = String(service.handle({ id: 3, op: "vault.prove.v3", args: request }).result.sig);
    expect(verifyVaultWriterPossessionV3({ ...request, writerPub }, signature)).toBe(true);
    expect(verifyVaultWriterPossessionV3({ ...request, writerPub, challenge: "18".repeat(32) }, signature)).toBe(false);
    expect(() => service.handle({ id: 4, op: "vault.prove.v3", args: { ...request, writerPub } })).toThrow();
    service.destroy();
    expect(() => service.handle({ id: 5, op: "vault.public.v3", args: { vaultId } })).toThrow();
    expect(() => service.handle({ id: 6, op: "vault.public", args: {} })).toThrow();
  });
  it("signs the exact grant/head/operation payload and rejects the old v3 argument shape", () => {
    const service = create();
    const writerPub = String(service.handle({id: 1, op: "vault.public.v3", args: {vaultId}}).result.publicKey);
    const write = {vaultId, genesisDigest: "12".repeat(32), grantId: "13".repeat(16), headDigest: "14".repeat(32),
      permissionsDigest: "15".repeat(32), operationId: "16".repeat(16), op: "delete" as const, target: "slot/object", payloadDigest: "17".repeat(32), issuedAt: 1};
    const signature = String(service.handle({id: 2, op: "vault.sign.v3", args: write}).result.sig);
    expect(() => hybridVerify(Buffer.from(writerPub, "hex"), TAG_VAULT_WRITE_V3, canonicalVaultWriteV3({...write, writerPub}), Buffer.from(signature, "hex"))).not.toThrow();
    for (const invalid of [{...write, writerPub}, {...write, operationId: ""}, {...write, target: "a|b"}, {...write, target: "\ud800"},
      {vaultId, op: "delete", slot: "12".repeat(16), object: "13".repeat(16), arg: "", issuedAt: 1}]) {
      expect(() => service.handle({id: 3, op: "vault.sign.v3", args: invalid})).toThrow();
    }
  });

});
