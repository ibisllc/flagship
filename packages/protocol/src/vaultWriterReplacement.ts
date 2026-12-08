import { sha256 } from "@noble/hashes/sha256";
import { hybridSign, hybridVerify, HYBRID_SIG_PUBLIC_KEY_LEN, HYBRID_SIG_LEN } from "./pqHybrid.js";
import { canonicalVaultWriterEnrollmentV3, type VaultWriterEnrollmentV3 } from "./vaultAuthority.js";
import type { Bytes } from "./types.js";

export const TAG_VAULT_WRITER_REPLACEMENT_V3 = "flagship/vault-writer-replacement/v3";
const hex = (b: Bytes): string => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const bytes = (s: string): Bytes => Uint8Array.from(s.match(/../g)!.map(x => parseInt(x, 16)));
const key = (s: string) => typeof s === "string" && s.length === HYBRID_SIG_PUBLIC_KEY_LEN * 2 && /^[0-9a-f]+$/.test(s);
export interface VaultWriterReplacementV3 extends VaultWriterEnrollmentV3 {
  oldWriterPub: string;
  oldGeneration: number;
  newGeneration: number;
}
export function canonicalVaultWriterReplacementV3(r: VaultWriterReplacementV3): Bytes {
  if (!r || !key(r.oldWriterPub) || !Number.isSafeInteger(r.oldGeneration) || r.oldGeneration < 0 ||
      !Number.isSafeInteger(r.newGeneration) || r.newGeneration <= r.oldGeneration) throw new Error("vault-writer-replacement: malformed");
  const enrollment = new TextDecoder().decode(canonicalVaultWriterEnrollmentV3(r));
  // The canonical full old key is included as well as its fingerprint, so its identity is unambiguous.
  return new TextEncoder().encode([TAG_VAULT_WRITER_REPLACEMENT_V3, r.oldWriterPub, hex(sha256(bytes(r.oldWriterPub))),
    String(r.oldGeneration), String(r.newGeneration), enrollment].join("|"));
}
export function signVaultWriterReplacementV3(r: VaultWriterReplacementV3, successorSecret: Bytes): string {
  return hex(hybridSign(successorSecret, TAG_VAULT_WRITER_REPLACEMENT_V3, canonicalVaultWriterReplacementV3(r)));
}
export function verifyVaultWriterReplacementV3(r: VaultWriterReplacementV3, signature: string): boolean {
  try {
    if (typeof signature !== "string" || signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(signature)) return false;
    hybridVerify(bytes(r.writerPub), TAG_VAULT_WRITER_REPLACEMENT_V3, canonicalVaultWriterReplacementV3(r), bytes(signature));
    return true;
  } catch { return false; }
}
