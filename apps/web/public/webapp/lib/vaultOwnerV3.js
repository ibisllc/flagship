import { hkdf32 } from "../keystore.js";
import { hybridSigKeygen } from "../vendor/flagship-org/org.js";

/** Derivation only: callers must supply the designated owner master seed, not a legacy credential Vault sub-root. */
export async function deriveVaultOwnerV3(masterSeed, vaultId, generation) {
  if (!(masterSeed instanceof Uint8Array) || masterSeed.length !== 32 || typeof vaultId !== "string" || vaultId.length !== 32 ||
      !/^[0-9a-f]{32}$/.test(vaultId) || !Number.isSafeInteger(generation) || generation < 0) throw new Error("bad-owner-derivation-input");
  const context = `flagship/vault-owner-key/v3|${vaultId}|ed25519-mldsa65-v1|${generation}`;
  const edSeed = await hkdf32(masterSeed, `${context}|ed25519`);
  let mlSeed;
  try {
    mlSeed = await hkdf32(masterSeed, `${context}|ml-dsa-65`);
    return hybridSigKeygen(edSeed, mlSeed);
  } finally { edSeed.fill(0); mlSeed?.fill(0); }
}
