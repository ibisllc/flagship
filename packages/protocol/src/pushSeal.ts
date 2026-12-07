/**
 * The inner seal of a push payload (Q01 P39, B-15). A device registers an X-Wing public key (`pushX25519Pub` on the
 * wire keeps its name; the bytes are the 1216-byte key) and a sender seals a payload to it with the shared hybrid seal
 * (`flagship/push-seal/v1`, `hybridSeal`): the push vendor, `.com` and the relays carry opaque ciphertext. The context
 * binds the token id, so a sealed payload cannot be replayed to another registration. The envelope is
 * `header ‖ enc(1120) ‖ AES-256-GCM`, about 1.2 KB over the payload. The encoded field is bounded separately.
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
import { base64UrlEncode } from "./builderPairing.js";
import type { Bytes } from "./types.js";

export const TAG_PUSH_SEAL = "flagship/push-seal/v1";
/** Bound the binary envelope before encoding for a provider. */
export const PUSH_SEAL_MAX_PLAINTEXT = 2048;
/** Leave 512 bytes of APNs' 4096-byte budget for the alert and JSON framing. */
export const PUSH_SEAL_MAX_FIELD = 3584;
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

/** The optional provider field understood by native clients. The outer alert contains no inner fields. */
export function sealPushFields(recipientPub: Bytes, tokenId: string, fields: Record<string, string>, issuedAt: number): { sealedPush: string } {
  return encodePushSeal(recipientPub, tokenId, te.encode(JSON.stringify(fields)), issuedAt);
}

export function encodePushSeal(recipientPub: Bytes, tokenId: string, payload: Bytes, issuedAt: number): { sealedPush: string } {
  const sealedPush = base64UrlEncode(sealPushPayload(recipientPub, tokenId, payload, issuedAt));
  if (sealedPush.length > PUSH_SEAL_MAX_FIELD) throw new Error("push seal: encoded payload too large");
  return { sealedPush };
}
