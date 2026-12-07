import { sha256 } from "@noble/hashes/sha256";
import { hybridSign, hybridVerify, HYBRID_SIG_PUBLIC_KEY_LEN, HYBRID_SIG_LEN } from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const TAG_VAULT_GENESIS_V3 = "flagship/vault-genesis/v3";
export const TAG_VAULT_WRITER_ENROLLMENT_V3 = "flagship/vault-writer-enrollment/v3";
const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const key = (s: string) => typeof s === "string" && s.length === HYBRID_SIG_PUBLIC_KEY_LEN * 2 && /^[0-9a-f]+$/.test(s);
const enc = (s: string): Bytes => new TextEncoder().encode(s);
const hex = (b: Bytes): string => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const bytes = (s: string): Bytes => Uint8Array.from(s.match(/../g)!.map(x => parseInt(x, 16)));

export interface VaultGenesisV3 {
  vaultId: string;
  ownerPub: string;
  ownerGeneration: number;
  policyDigest: string;
  /** Empty when there is no independently committed compromise-recovery authority. */
  recoveryPub: string;
}

export function canonicalVaultGenesisV3(g: VaultGenesisV3): Bytes {
  if (typeof g.vaultId !== "string" || !HEX16.test(g.vaultId) || !key(g.ownerPub) || !Number.isSafeInteger(g.ownerGeneration) || g.ownerGeneration < 0 ||
      !HEX32.test(g.policyDigest) || (g.recoveryPub !== "" && !key(g.recoveryPub))) throw new Error("vault-genesis: malformed");
  return enc([TAG_VAULT_GENESIS_V3, g.vaultId, "hybrid-ed25519-mldsa65/v1", g.ownerPub, String(g.ownerGeneration), g.policyDigest, g.recoveryPub].join("|"));
}

export function vaultGenesisDigestV3(g: VaultGenesisV3): string { return hex(sha256(canonicalVaultGenesisV3(g))); }
export function signVaultGenesisV3(g: VaultGenesisV3, secret: Bytes): string { return hex(hybridSign(secret, TAG_VAULT_GENESIS_V3, canonicalVaultGenesisV3(g))); }
export function verifyVaultGenesisV3(g: VaultGenesisV3, signature: string): boolean {
  try {
    if (typeof signature !== "string" || signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(signature)) return false;
    const message = canonicalVaultGenesisV3(g);
    hybridVerify(bytes(g.ownerPub), TAG_VAULT_GENESIS_V3, message, bytes(signature));
    return true;
  } catch { return false; }
}

export interface VaultWriterEnrollmentV3 {
  vaultId: string;
  genesisDigest: string;
  stateDigest: string;
  grantId: string;
  writerPub: string;
  permissionsDigest: string;
  pairingSession: string;
  challenge: string;
}

/** The pairing channel must authenticate these exact fields before either party signs them. */
export function canonicalVaultWriterEnrollmentV3(e: VaultWriterEnrollmentV3): Bytes {
  if (typeof e.vaultId !== "string" || typeof e.grantId !== "string" || !HEX16.test(e.vaultId) || !HEX16.test(e.grantId) || !key(e.writerPub) ||
      ![e.genesisDigest, e.stateDigest, e.permissionsDigest, e.pairingSession, e.challenge].every(x => typeof x === "string" && HEX32.test(x))) throw new Error("vault-writer-enrollment: malformed");
  return enc([TAG_VAULT_WRITER_ENROLLMENT_V3, e.vaultId, e.genesisDigest, e.stateDigest, e.grantId, e.writerPub, e.permissionsDigest, e.pairingSession, e.challenge].join("|"));
}

export function signVaultWriterPossessionV3(e: VaultWriterEnrollmentV3, writerSecret: Bytes): string {
  return hex(hybridSign(writerSecret, TAG_VAULT_WRITER_ENROLLMENT_V3, canonicalVaultWriterEnrollmentV3(e)));
}

/** Possession proves the writer holds its key; it does not identify a box or authorize enrollment. */
export function verifyVaultWriterPossessionV3(e: VaultWriterEnrollmentV3, signature: string): boolean {
  try {
    if (typeof signature !== "string" || signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(signature)) return false;
    const message = canonicalVaultWriterEnrollmentV3(e);
    hybridVerify(bytes(e.writerPub), TAG_VAULT_WRITER_ENROLLMENT_V3, message, bytes(signature));
    return true;
  } catch { return false; }
}
