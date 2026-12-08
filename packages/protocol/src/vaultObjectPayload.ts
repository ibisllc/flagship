import { VAULT_PAD_BYTES } from "./vault.js";
import type { VaultWriteV3 } from "./vaultWrite.js";

export type VaultObjectPayloadV3 =
  {version: 3; op: "upload-start"; bytes: number; partBytes: number} |
  {version: 3; op: "upload-part"; uploadOperationId: string; partNumber: number} |
  {version: 3; op: "upload-complete"; uploadOperationId: string; etags: readonly string[]} |
  {version: 3; op: "upload-abort" | "delete"; uploadOperationId: string};
const id = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{32}$/.test(v);
const exact = (value: object, names: string[]) => Object.keys(value).sort().join(",") === names.sort().join(",");

/** Canonical payload bytes are hashed by the grant/head-bound write transcript. */
export function serializeVaultObjectPayloadV3(p: VaultObjectPayloadV3): string {
  if (!p || typeof p !== "object" || p.version !== 3) throw new Error("vault-object-payload: malformed");
  let fields: VaultObjectPayloadV3;
  if (p.op === "upload-start") {
    if (!exact(p, ["version", "op", "bytes", "partBytes"]) || !Number.isSafeInteger(p.bytes) || p.bytes < VAULT_PAD_BYTES ||
        p.bytes > 5 * 1024 ** 4 || p.bytes % VAULT_PAD_BYTES !== 0 || !Number.isSafeInteger(p.partBytes) ||
        p.partBytes < VAULT_PAD_BYTES || p.partBytes > 5 * 1024 ** 3 || p.partBytes % VAULT_PAD_BYTES !== 0 ||
        Math.ceil(p.bytes / p.partBytes) > 10_000) throw new Error("vault-object-payload: malformed");
    fields = {version: 3, op: p.op, bytes: p.bytes, partBytes: p.partBytes};
  } else if (p.op === "upload-part") {
    if (!exact(p, ["version", "op", "uploadOperationId", "partNumber"]) || !id(p.uploadOperationId) ||
        !Number.isSafeInteger(p.partNumber) || p.partNumber < 1 || p.partNumber > 10_000) throw new Error("vault-object-payload: malformed");
    fields = {version: 3, op: p.op, uploadOperationId: p.uploadOperationId, partNumber: p.partNumber};
  } else if (p.op === "upload-complete") {
    if (!exact(p, ["version", "op", "uploadOperationId", "etags"]) || !id(p.uploadOperationId) ||
        !Array.isArray(p.etags) || p.etags.length < 1 || p.etags.length > 10_000 || Array.from(p.etags).some(e =>
          typeof e !== "string" || e.length < 1 || e.length > 128 || /[^\x20-\x7e]/.test(e))) throw new Error("vault-object-payload: malformed");
    fields = {version: 3, op: p.op, uploadOperationId: p.uploadOperationId, etags: [...p.etags]};
  } else if (p.op === "upload-abort" || p.op === "delete") {
    if (!exact(p, ["version", "op", "uploadOperationId"]) || !id(p.uploadOperationId)) throw new Error("vault-object-payload: malformed");
    fields = {version: 3, op: p.op, uploadOperationId: p.uploadOperationId};
  } else throw new Error("vault-object-payload: malformed");
  const result = JSON.stringify(fields);
  if (new TextEncoder().encode(result).length > 1_048_576) throw new Error("vault-object-payload: too-large");
  return result;
}
export function parseVaultObjectPayloadV3(op: VaultWriteV3["op"], text: string): VaultObjectPayloadV3 {
  if (typeof text !== "string" || text.length > 1_048_576) throw new Error("vault-object-payload: malformed");
  const p = JSON.parse(text) as VaultObjectPayloadV3;
  if (serializeVaultObjectPayloadV3(p) !== text || p.op !== op) throw new Error("vault-object-payload: noncanonical");
  return p;
}
/** Never reuse a provider key for a later upload to the same logical object. */
export function vaultObjectKeyV3(vaultId: string, genesisDigest: string, target: string, uploadOperationId: string): string {
  if (!id(vaultId) || typeof genesisDigest !== "string" || !/^[0-9a-f]{64}$/.test(genesisDigest) ||
      typeof target !== "string" || !/^[0-9a-f]{32}\/[0-9a-f]{32}$/.test(target) || !id(uploadOperationId)) throw new Error("vault-object-key: malformed");
  return ["v3", vaultId, genesisDigest, target, uploadOperationId].join("/");
}
