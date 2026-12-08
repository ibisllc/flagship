import {mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, chmodSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {fileKeyStore} from "../src/server.js";
import { describe, expect, it } from "vitest";
import { verifyVaultWriterReplacementV3, canonicalVaultWriteV3, hybridVerify, TAG_VAULT_WRITE_V3, verifyVaultWriterPossessionV3 } from "@flagship/protocol";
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

  it("prepares independent persistent material and binds replacement generations without exporting a seed", () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-generation-"));
    const start = () => new KeydService({identitySeed: new Uint8Array(32).fill(1), vaultWriterSeed: new Uint8Array(32).fill(2), store: fileKeyStore(dir)});
    let service = start();
    const call = (op: Parameters<KeydService["handle"]>[0]["op"], args: Record<string, unknown>) => service.handle({id: 1, op, args}).result;
    try {
      const old = String(call("vault.public.v3", {vaultId}).publicKey);
      expect(() => call("vault.replacement.public.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).toThrow();
      const prepared = call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)});
      expect(Object.keys(prepared).sort()).toEqual(["generation", "publicKey"]);
      const pub = String(prepared.publicKey), path = join(dir, `vault-writer-v3.${vaultId}.1.${"17".repeat(32)}.key`);
      expect(pub.slice(0, 64)).not.toBe(old.slice(0, 64)); expect(pub.slice(64)).not.toBe(old.slice(64));
      const secret = readFileSync(path, "utf8");
      expect(secret.trim()).toMatch(/^[0-9a-f]{64}$/);
      expect(statSync(path).mode & 0o777).toBe(0o400);
      service.destroy(); service = start();
      expect(call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).toEqual(prepared);
      expect(readFileSync(path, "utf8")).toBe(secret);
      const proof = {vaultId, generation: 1, preparationId: "17".repeat(32), oldWriterPub: old, oldGeneration: 0, newGeneration: 1,
        genesisDigest: "12".repeat(32), stateDigest: "13".repeat(32), grantId: "14".repeat(16), permissionsDigest: "15".repeat(32), pairingSession: "16".repeat(32), challenge: "17".repeat(32)};
      const signature = String(call("vault.replacement.prove.v3", proof).sig);
      expect(verifyVaultWriterReplacementV3({...proof, writerPub: pub}, signature)).toBe(true);
      for (const changed of [{...proof, newGeneration: 2}, {...proof, oldGeneration: 1}, {...proof, oldWriterPub: pub}, {...proof, challenge: "18".repeat(32)}, {...proof, grantId: "19".repeat(16)}])
        expect(verifyVaultWriterReplacementV3({...changed, writerPub: pub}, signature)).toBe(false);
      expect(() => call("vault.replacement.prove.v3", {...proof, newGeneration: 2})).toThrow();
      expect(() => call("vault.replacement.prove.v3", {...proof, writerPub: pub})).toThrow();
      const freshCeremony = call("vault.prepare.v3", {vaultId, generation: 1, preparationId: "18".repeat(32)});
      expect(freshCeremony.publicKey).not.toBe(pub);
      expect(() => call("vault.replacement.prove.v3", {...proof, preparationId: "18".repeat(32)})).toThrow();
      expect(verifyVaultWriterReplacementV3({...proof, challenge: "18".repeat(32), writerPub: String(freshCeremony.publicKey)}, signature)).toBe(false);
      expect(readFileSync(path, "utf8")).toBe(secret);
      expect(call("vault.prepare.v3", {vaultId, generation: 2, preparationId: "17".repeat(32)}).publicKey).not.toBe(pub);
      expect(call("vault.prepare.v3", {vaultId: "cd".repeat(16), generation: 1, preparationId: "17".repeat(32)}).publicKey).not.toBe(pub);
      service.destroy();
      expect(() => call("vault.replacement.public.v3", {vaultId, generation: 1, preparationId: "17".repeat(32)})).toThrow();
    } finally {service.destroy(); rmSync(dir, {recursive: true, force: true});}
  });
  it("refuses unsafe paths, nonprivate storage, symlinks and unknown generations", () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-generation-bad-"));
    const store = fileKeyStore(dir);
    try {
      expect(() => store.prepareVaultWriterGeneration!("../escape", 1, "17".repeat(32))).toThrow();
      expect(() => store.prepareVaultWriterGeneration!(vaultId, 0, "17".repeat(32))).toThrow();
      chmodSync(dir, 0o755);
      expect(() => store.prepareVaultWriterGeneration!(vaultId, 1, "17".repeat(32))).toThrow();
      chmodSync(dir, 0o700);
      symlinkSync("absent-target", join(dir, `vault-writer-v3.${vaultId}.1.${"17".repeat(32)}.key`));
      expect(() => store.prepareVaultWriterGeneration!(vaultId, 1, "17".repeat(32))).toThrow();
    } finally {rmSync(dir, {recursive: true, force: true});}
  });

});
