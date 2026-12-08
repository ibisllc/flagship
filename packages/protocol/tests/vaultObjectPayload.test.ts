import { describe, expect, it } from "vitest";
import { parseVaultObjectPayloadV3, serializeVaultObjectPayloadV3, vaultObjectKeyV3, vaultCiphertextCommitmentV3, VAULT_PAD_BYTES, type VaultObjectPayloadV3 } from "../src/index.js";
const uploadOperationId = "11".repeat(16);
const parts = [{etag: '"etag1"', bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)}, {etag: '"etag2"', bytes: VAULT_PAD_BYTES, sha256: "cd".repeat(32)}];
const cases: VaultObjectPayloadV3[] = [
  {version: 3, op: "upload-start", bytes: 2 * VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES},
  {version: 3, op: "upload-part", uploadOperationId, partNumber: 2, bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)},
  {version: 3, op: "upload-complete", uploadOperationId, ciphertextBytes: 2 * VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(2 * VAULT_PAD_BYTES, parts), parts},
  {version: 3, op: "upload-abort", uploadOperationId}, {version: 3, op: "delete", uploadOperationId},
];
describe("Vault v3 provider payloads", () => {
  it.each(cases)("round trips exact $op fields and refuses wrapper substitutions", p => {
    const text = serializeVaultObjectPayloadV3(p);
    expect(parseVaultObjectPayloadV3(p.op, text)).toEqual(p);
    expect(() => parseVaultObjectPayloadV3(p.op, text + " ")).toThrow();
    expect(() => serializeVaultObjectPayloadV3({...p, key: "attacker-controlled"} as VaultObjectPayloadV3)).toThrow();
    expect(() => parseVaultObjectPayloadV3(p.op === "delete" ? "upload-abort" : "delete", text)).toThrow();
  });
  it("bounds actual multipart sizes and part counts", () => {
    const p = cases[0]!;
    for (const changed of [{bytes: 0}, {bytes: VAULT_PAD_BYTES + 1}, {partBytes: 0}, {partBytes: 5 * 1024 ** 3 + VAULT_PAD_BYTES},
      {bytes: 5 * 1024 ** 4}, {bytes: 5 * 1024 ** 4 + VAULT_PAD_BYTES}]) {
      expect(() => serializeVaultObjectPayloadV3({...p, ...changed} as VaultObjectPayloadV3)).toThrow();
    }
    const big: VaultObjectPayloadV3 = {version: 3, op: "upload-start", bytes: 5 * 1024 ** 4, partBytes: 1024 ** 3};
    expect(parseVaultObjectPayloadV3(big.op, serializeVaultObjectPayloadV3(big))).toEqual(big);
  });
  it("refuses invalid provider identifiers, part indexes and ETag lists", () => {
    for (const p of [{version: 3, op: "delete", uploadOperationId: "../other"},
      {version: 3, op: "upload-part", uploadOperationId, partNumber: 0, bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)},
      {version: 3, op: "upload-part", uploadOperationId, partNumber: 10001, bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)},
      {version: 3, op: "upload-complete", uploadOperationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: "ab".repeat(32), parts: []},
      {version: 3, op: "upload-complete", uploadOperationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: "ab".repeat(32), parts: new Array(1)},
      {version: 3, op: "upload-complete", uploadOperationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, [parts[0]!]), parts: [{...parts[0]!, etag: "header\nsmuggle"}]}]) {
      expect(() => serializeVaultObjectPayloadV3(p as VaultObjectPayloadV3)).toThrow();
    }
  });
  it("commits ordered cryptographic part hashes and lengths rather than provider labels", () => {
    const root = vaultCiphertextCommitmentV3(2 * VAULT_PAD_BYTES, parts);
    expect(vaultCiphertextCommitmentV3(2 * VAULT_PAD_BYTES, [...parts].reverse())).not.toBe(root);
    expect(vaultCiphertextCommitmentV3(2 * VAULT_PAD_BYTES, [{...parts[0]!, sha256: "ee".repeat(32)}, parts[1]!])).not.toBe(root);
    expect(() => vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, parts)).toThrow();
    expect(() => serializeVaultObjectPayloadV3({...cases[2]!, contentCommitment: "00".repeat(32)} as VaultObjectPayloadV3)).toThrow();
  });
  it("uses an immutable generation key for each upload and validates every path component", () => {
    const vault = "22".repeat(16), genesis = "33".repeat(32), target = "aa".repeat(16) + "/" + "bb".repeat(16);
    expect(vaultObjectKeyV3(vault, genesis, target, uploadOperationId)).toBe(`v3/${vault}/${genesis}/${target}/${uploadOperationId}`);
    expect(vaultObjectKeyV3(vault, genesis, target, "66".repeat(16))).not.toBe(vaultObjectKeyV3(vault, genesis, target, uploadOperationId));
    for (const bad of ["../target", target + "/child", target.toUpperCase()]) expect(() => vaultObjectKeyV3(vault, genesis, bad, uploadOperationId)).toThrow();
  });
});
