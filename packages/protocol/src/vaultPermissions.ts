import { sha256 } from "@noble/hashes/sha256";
import { VAULT_WRITE_OPS_V3, type VaultWriteV3 } from "./vaultWrite.js";
import type { Bytes } from "./types.js";

export const TAG_VAULT_WRITER_PERMISSIONS_V3 = "flagship/vault-writer-permissions/v3";
/** Owner-committed write scope. Storage quotas and object lifecycle checks are separate. */
export interface VaultWriterPermissionsV3 {
  version: 3;
  slot: string;
  operations: readonly VaultWriteV3["op"][];
}
export function canonicalVaultWriterPermissionsV3(p: VaultWriterPermissionsV3): Bytes {
  if (!p || typeof p !== "object" || Object.keys(p).sort().join(",") !== "operations,slot,version" ||
      p.version !== 3 || typeof p.slot !== "string" || !/^[0-9a-f]{32}$/.test(p.slot) ||
      !Array.isArray(p.operations) || p.operations.length < 1 || p.operations.length > VAULT_WRITE_OPS_V3.length ||
      new Set(p.operations).size !== p.operations.length || Array.from(p.operations).some(op => !VAULT_WRITE_OPS_V3.includes(op))) {
    throw new Error("vault-writer-permissions: malformed");
  }
  return new TextEncoder().encode([TAG_VAULT_WRITER_PERMISSIONS_V3, p.slot, [...p.operations].sort().join(",")].join("|"));
}
export function vaultWriterPermissionsDigestV3(p: VaultWriterPermissionsV3): string {
  return Array.from(sha256(canonicalVaultWriterPermissionsV3(p)), b => b.toString(16).padStart(2, "0")).join("");
}
export function vaultWriterPermissionAllowsV3(p: VaultWriterPermissionsV3, request: VaultWriteV3): boolean {
  try {
    return vaultWriterPermissionsDigestV3(p) === request.permissionsDigest && p.operations.includes(request.op) &&
      /^[0-9a-f]{32}\/[0-9a-f]{32}$/.test(request.target) && request.target.split("/")[0] === p.slot;
  } catch { return false; }
}
