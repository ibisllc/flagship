/**
 * The account key's (IRK's) ML-DSA-65 half, derived (pq-suites.md §25, 0.5 gate B-1, owner decision Q-B1-1 (c)).
 *
 *   accountIrkMldsaSeed = HKDF-SHA256(IKM = the IRK's 32-byte Ed25519 seed, salt = "", info = "flagship/account-irk-mldsa/v1", 32)
 *
 * The IRK seed is itself HKDF(UMK, <the IRK's scheme and version>), so the ML-DSA half is a domain-separated
 * derivation from the account root, like the §24 receive key, and every holder of the account root (each device, the
 * webapp, a cloud recovery) signs as the account key under strict, not only the device that bound it first. Keying it
 * on the IRK seed rather than the UMK directly ties each ML-DSA key to exactly one IRK: a re-pair or Wipe & restart
 * (a new IRK version from the same UMK) and an account-key change (a new UMK) each get a new ML-DSA key, and no device
 * can derive a half that does not belong to the Ed25519 key it is bound beside. `.com` still keeps the first ML-DSA key
 * per Ed25519 key, so an account whose current IRK was bound to a random key before 0.5 moves to the derived one only
 * with its next IRK (an account-key change). A quantum attacker who breaks the IRK's Ed25519 key learns its secret
 * scalar (SHA-512 of the seed, clamped), never the seed, so the ML-DSA seed stays out of reach.
 * Vectors: test-vectors/account-irk-pq/vectors.json (tools/account-irk-pq-vectors.ts).
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { hybridSign, hybridSigKeygen } from "./pqHybrid.js";
import { signPqKeyBinding, TAG_PQ_KEY_BINDING, type PqKeyBindingWire } from "./pqTrust.js";
import type { Bytes } from "./types.js";

export const INFO_ACCOUNT_IRK_MLDSA = "flagship/account-irk-mldsa/v1";

const enc = new TextEncoder();
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** The account key's ML-DSA-65 seed from the IRK's Ed25519 seed. */
export function deriveAccountIrkMldsaSeed(irkSeed: Bytes): Bytes {
  if (irkSeed.length !== 32) throw new Error("account-irk-pq: the IRK seed is 32 bytes");
  return hkdf(sha256, irkSeed, new Uint8Array(0), enc.encode(INFO_ACCOUNT_IRK_MLDSA), 32);
}

/** The account key's hybrid key: public 1984 bytes (Ed25519 || ML-DSA-65), secret 64 (IRK seed || ML-DSA seed). */
export function accountIrkHybridKey(irkSeed: Bytes): { publicKey: Bytes; secretKey: Bytes } {
  return hybridSigKeygen(irkSeed, deriveAccountIrkMldsaSeed(irkSeed));
}

/** The account key's `account-irk` binding under its derived ML-DSA half, signed by both halves. */
export function signAccountIrkBinding(args: { username: string; irkSeed: Bytes; issuedAt: number; deterministic?: boolean }): PqKeyBindingWire {
  const k = accountIrkHybridKey(args.irkSeed);
  try {
    return signPqKeyBinding(
      {
        role: "account-irk",
        subjectId: args.username.toLowerCase(),
        ed25519PubHex: toHex(k.publicKey.subarray(0, 32)),
        mldsaPubHex: toHex(k.publicKey.subarray(32)),
        issuedAt: args.issuedAt,
      },
      (m) => hybridSign(k.secretKey, TAG_PQ_KEY_BINDING, m, { deterministic: args.deterministic }),
    );
  } finally {
    k.secretKey.subarray(32).fill(0);
  }
}
