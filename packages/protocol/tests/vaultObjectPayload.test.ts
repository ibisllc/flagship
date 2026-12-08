import { describe, expect, it } from "vitest";
import { parseVaultObjectPayloadV3, serializeVaultObjectPayloadV3, vaultObjectKeyV3, VAULT_PAD_BYTES, type VaultObjectPayloadV3 } from "../src/index.js";
const uploadOperationId = "11".repeat(16);
const cases: VaultObjectPayloadV3[] = [
  {version: 3, op: "upload-start", bytes: 2 * VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES},
  {version: 3, op: "upload-part", uploadOperationId, partNumber: 2},
  {version: 3, op: "upload-complete", uploadOperationId, etags: ['"etag1"', '"etag2"']},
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
      {version: 3, op: "upload-part", uploadOperationId, partNumber: 0},
      {version: 3, op: "upload-part", uploadOperationId, partNumber: 10001},
      {version: 3, op: "upload-complete", uploadOperationId, etags: []},
      {version: 3, op: "upload-complete", uploadOperationId, etags: new Array(1)},
      {version: 3, op: "upload-complete", uploadOperationId, etags: ["header\nsmuggle"]}]) {
      expect(() => serializeVaultObjectPayloadV3(p as VaultObjectPayloadV3)).toThrow();
    }
  });
  it("uses an immutable generation key for each upload and validates every path component", () => {
    const vault = "22".repeat(16), genesis = "33".repeat(32), target = "aa".repeat(16) + "/" + "bb".repeat(16);
    expect(vaultObjectKeyV3(vault, genesis, target, uploadOperationId)).toBe(`v3/${vault}/${genesis}/${target}/${uploadOperationId}`);
    expect(vaultObjectKeyV3(vault, genesis, target, "66".repeat(16))).not.toBe(vaultObjectKeyV3(vault, genesis, target, uploadOperationId));
    for (const bad of ["../target", target + "/child", target.toUpperCase()]) expect(() => vaultObjectKeyV3(vault, genesis, bad, uploadOperationId)).toThrow();
  });
});
