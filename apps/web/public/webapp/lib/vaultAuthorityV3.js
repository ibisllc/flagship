import { sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { hybridSign, hybridVerify } from "../vendor/flagship-org/org.js";
const GENESIS = "flagship/vault-genesis/v3", ENROLLMENT = "flagship/vault-writer-enrollment/v3";
const keyHexLength = 1984 * 2, signatureHexLength = 3373 * 2;
const hex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]+$/.test(s);
const bytes = s => Uint8Array.from(s.match(/../g).map(b => parseInt(b, 16)));
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const encode = fields => new TextEncoder().encode(fields.join("|"));
export function canonicalVaultGenesisV3(g) {
  if (!g || !hex(g.vaultId, 32) || !hex(g.ownerPub, keyHexLength) || !Number.isSafeInteger(g.ownerGeneration) || g.ownerGeneration < 0 ||
      !hex(g.policyDigest, 64) || (g.recoveryPub !== "" && !hex(g.recoveryPub, keyHexLength))) throw new Error("vault-genesis-malformed");
  return encode([GENESIS, g.vaultId, "hybrid-ed25519-mldsa65/v1", g.ownerPub, String(g.ownerGeneration), g.policyDigest, g.recoveryPub]);
}
export const vaultGenesisDigestV3 = g => toHex(sha256(canonicalVaultGenesisV3(g)));
export const signVaultGenesisV3 = (g, secret) => toHex(hybridSign(secret, GENESIS, canonicalVaultGenesisV3(g)));
export function verifyVaultGenesisV3(g, signature) {
  try {if (!hex(signature, signatureHexLength)) return false; hybridVerify(bytes(g.ownerPub), GENESIS, canonicalVaultGenesisV3(g), bytes(signature)); return true;} catch {return false;}
}
/** Possession is not identity: pairing must supply the authenticated expected writer key and transcript. */
export function canonicalVaultWriterEnrollmentV3(e) {
  if (!e || !hex(e.vaultId, 32) || !hex(e.grantId, 32) || !hex(e.writerPub, keyHexLength) ||
      ![e.genesisDigest, e.stateDigest, e.permissionsDigest, e.pairingSession, e.challenge].every(v => hex(v, 64))) throw new Error("vault-enrollment-malformed");
  return encode([ENROLLMENT, e.vaultId, e.genesisDigest, e.stateDigest, e.grantId, e.writerPub, e.permissionsDigest, e.pairingSession, e.challenge]);
}
export function verifyVaultWriterPossessionV3(e, signature) {
  try {if (!hex(signature, signatureHexLength)) return false; hybridVerify(bytes(e.writerPub), ENROLLMENT, canonicalVaultWriterEnrollmentV3(e), bytes(signature)); return true;} catch {return false;}
}
