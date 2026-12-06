/**
 * The inner seal of a push payload (Q01 P39, B-15). A device registers an X-Wing public key (`pushX25519Pub` on the
 * wire keeps its name; the bytes are the 1216-byte key) and a sender seals a payload to it with the shared hybrid seal
 * (`flagship/push-seal/v1`, `hybridSeal`): the push vendor, `.com` and the relays carry opaque ciphertext. The context
 * binds the token id, so a sealed payload cannot be replayed to another registration. The envelope is
 * `header ‖ enc(1120) ‖ AES-256-GCM`, about 1.2 KB over the payload, inside APNs' 4 KB.
 *
 * A classical (32-byte) key is not a push seal key: `sealPushPayload` refuses it.
 */
import {
  HYBRID_SEAL_PUBLIC_KEY_LEN,
  hybridOpen,
  hybridSeal,
  hybridSealWithRandomness,
  parseHybridSealPublicKey,
} from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const TAG_PUSH_SEAL = "flagship/push-seal/v1";
/** The longest payload sealed, so the envelope fits APNs' 4096 bytes with room for the alert. */
export const PUSH_SEAL_MAX_PLAINTEXT = 2048;
const te = new TextEncoder();

/** True for a registration key a sender may seal to: a valid 1216-byte X-Wing public key. */
export function isPushSealKey(pk: Bytes): boolean {
  if (pk.length !== HYBRID_SEAL_PUBLIC_KEY_LEN) return false;
  try {
    parseHybridSealPublicKey(pk);
    return true;
  } catch {
    return false;
  }
}

function contextOf(tokenId: string): Bytes[] {
  if (!/^[0-9a-f]{32}$/.test(tokenId)) throw new Error("push seal: tokenId must be 16 bytes of lowercase hex");
  return [te.encode(tokenId)];
}

export function sealPushPayload(recipientPub: Bytes, tokenId: string, payload: Bytes, issuedAt: number, eseed?: Bytes): Bytes {
  if (payload.length > PUSH_SEAL_MAX_PLAINTEXT) throw new Error("push seal: payload too large");
  const opts = { purpose: TAG_PUSH_SEAL, senderKeyId: new Uint8Array(32), issuedAt };
  return eseed
    ? hybridSealWithRandomness(recipientPub, opts, contextOf(tokenId), payload, eseed)
    : hybridSeal(recipientPub, opts, contextOf(tokenId), payload);
}

export function openPushPayload(recipientSeed: Bytes, tokenId: string, sealed: Bytes): { payload: Bytes; issuedAt: number } {
  const r = hybridOpen(recipientSeed, TAG_PUSH_SEAL, contextOf(tokenId), sealed);
  return { payload: r.plaintext, issuedAt: r.header.issuedAt };
}
