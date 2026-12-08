import { sha256 } from "@noble/hashes/sha256";
import { hybridSign, hybridVerify, HYBRID_SIG_PUBLIC_KEY_LEN, HYBRID_SIG_LEN } from "./pqHybrid.js";
import { vaultWriterAuthorizedV3, type VaultAuthorityStateV3 } from "./vaultAuthorityState.js";
import type { Bytes } from "./types.js";

export const TAG_VAULT_WRITE_V3 = "flagship/vault-write/v3";
export const VAULT_WRITE_OPS_V3 = ["upload-start", "upload-part", "upload-complete", "upload-abort", "delete"] as const;
export interface VaultWriteV3 {
  vaultId: string;
  genesisDigest: string;
  grantId: string;
  headDigest: string;
  writerPub: string;
  permissionsDigest: string;
  operationId: string;
  op: (typeof VAULT_WRITE_OPS_V3)[number];
  target: string;
  payloadDigest: string;
  issuedAt: number;
}
const hex = (b: Bytes): string => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const bytes = (s: string): Bytes => Uint8Array.from(s.match(/../g)!.map(x => parseInt(x, 16)));
export const vaultWritePayloadDigestV3 = (payload: Bytes): string => hex(sha256(payload));
export function canonicalVaultWriteV3(r: VaultWriteV3): Bytes {
  if (!r || ![r.vaultId, r.grantId, r.operationId].every(v => typeof v === "string" && /^[0-9a-f]{32}$/.test(v)) ||
      ![r.genesisDigest, r.headDigest, r.permissionsDigest, r.payloadDigest].every(v => typeof v === "string" && /^[0-9a-f]{64}$/.test(v)) ||
      typeof r.writerPub !== "string" || r.writerPub.length !== HYBRID_SIG_PUBLIC_KEY_LEN * 2 || !/^[0-9a-f]+$/.test(r.writerPub) ||
      !VAULT_WRITE_OPS_V3.includes(r.op) || typeof r.target !== "string" || r.target.length === 0 || r.target.length > 1024 ||
      /[\x00-\x1f\x7f|]/.test(r.target) || new TextEncoder().encode(r.target).length > 1024 || new TextDecoder().decode(new TextEncoder().encode(r.target)) !== r.target ||
      !Number.isSafeInteger(r.issuedAt) || r.issuedAt < 0) throw new Error("vault-write: malformed");
  return new TextEncoder().encode([TAG_VAULT_WRITE_V3, r.vaultId, r.genesisDigest, r.grantId, r.headDigest, r.writerPub,
    r.permissionsDigest, r.operationId, r.op, r.target, r.payloadDigest, String(r.issuedAt)].join("|"));
}
export function signVaultWriteV3(r: VaultWriteV3, writerSecret: Bytes): string {
  return hex(hybridSign(writerSecret, TAG_VAULT_WRITE_V3, canonicalVaultWriteV3(r)));
}
/** Freshness, exact permissions and atomic acceptance are enforced separately by the storage authority. */
export function verifyVaultWriteV3(state: VaultAuthorityStateV3, r: VaultWriteV3, signature: string): boolean {
  try {
    const canonical = canonicalVaultWriteV3(r);
    if (r.genesisDigest !== state.genesisDigest || !vaultWriterAuthorizedV3(state, r) || typeof signature !== "string" ||
        signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(signature)) return false;
    hybridVerify(bytes(r.writerPub), TAG_VAULT_WRITE_V3, canonical, bytes(signature));
    return true;
  } catch { return false; }
}
