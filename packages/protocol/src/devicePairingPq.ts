/**
 * Device pairing over `/qr-pipe`, quantum-safe (pq-suites.md §22). The pairing bundle carries the
 * account root (UMK), so it is sealed with `flagship/hybrid-seal/v1` (X-Wing) to a key the
 * incoming device made for this one pairing; the relay legs keep their SAS-checked X25519 channel
 * around it, which now also commits to that key.
 *
 *   QR / link           the admin's X25519 key (unchanged)
 *   hello (incoming)    phonePk = base64url(X25519 key (32) || X-Wing key (1216))
 *   both                ss = X25519(own, peer); kid = keyId(0x0001, X-Wing key)
 *                       kEnc = HKDF-SHA256(ss, "flagship/qr/v2", "flagship/qr/enc/v2" || kid, 32)
 *                       sas  = HKDF-SHA256(ss, "flagship/qr/v2", "flagship/qr/sas/v2" || kid, 4) mod 10^6
 *   leg 1 (incoming)    AES-GCM under kEnc: { devicePubHex, deviceId, returnSid, returnPkB64u } (public data)
 *   leg 2 (admin)       AES-GCM under kEnc of hybridSeal(X-Wing key, purpose flagship/device-pairing-bundle/v2,
 *                       sender = SHA-256(admin X25519 key), context [admin X25519, incoming X25519, deviceId])
 *
 * A recorded relay transcript opens only with both X25519 and ML-KEM-768 broken. A 32-byte hello
 * (the v1 form) is refused: there is no classical pairing any more.
 * Vectors: test-vectors/device-pairing-relay.json (tools/device-pairing-relay-vectors.mjs).
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  HYBRID_SEAL_PUBLIC_KEY_LEN,
  SUITE_HYBRID_SEAL_V1,
  hybridOpen,
  hybridSeal,
  hybridSealWithRandomness,
  parseHybridSealPublicKey,
  pqKeyId,
} from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const TAG_DEVICE_PAIRING_BUNDLE_V2 = "flagship/device-pairing-bundle/v2";
export const PAIRING_HELLO_KEY_LEN = 32 + HYBRID_SEAL_PUBLIC_KEY_LEN;
const SALT = "flagship/qr/v2";
const ENC_INFO = "flagship/qr/enc/v2";
const SAS_INFO = "flagship/qr/sas/v2";

export class DevicePairingError extends Error {
  constructor(readonly code: "bad-hello-key" | "bad-device-id" | "bad-shared-secret") {
    super(code);
    this.name = "DevicePairingError";
  }
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const concat = (...parts: Bytes[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** The incoming device's hello key: its X25519 handshake key, then its X-Wing key (validated). */
export function splitPairingHelloKey(helloKey: Bytes): { x25519: Bytes; kem: Bytes } {
  if (helloKey.length !== PAIRING_HELLO_KEY_LEN) throw new DevicePairingError("bad-hello-key");
  const kem = helloKey.slice(32);
  try {
    parseHybridSealPublicKey(kem);
  } catch {
    throw new DevicePairingError("bad-hello-key");
  }
  return { x25519: helloKey.slice(0, 32), kem };
}

export function joinPairingHelloKey(x25519Pub: Bytes, kemPub: Bytes): Bytes {
  if (x25519Pub.length !== 32) throw new DevicePairingError("bad-hello-key");
  return concat(x25519Pub, parseHybridSealPublicKey(kemPub));
}

/** The leg key and the six-digit code, both committed to the incoming device's X-Wing key. */
export function pairingMaterialV2(sharedSecret: Bytes, kemPub: Bytes): { kEnc: Bytes; sas: string } {
  if (sharedSecret.length !== 32 || sharedSecret.every((b) => b === 0)) throw new DevicePairingError("bad-shared-secret");
  const kid = pqKeyId(SUITE_HYBRID_SEAL_V1, parseHybridSealPublicKey(kemPub));
  const kEnc = hkdf(sha256, sharedSecret, utf8(SALT), concat(utf8(ENC_INFO), kid), 32);
  const s = hkdf(sha256, sharedSecret, utf8(SALT), concat(utf8(SAS_INFO), kid), 4);
  const u32 = ((s[0]! << 24) | (s[1]! << 16) | (s[2]! << 8) | s[3]!) >>> 0;
  return { kEnc, sas: String(u32 % 1_000_000).padStart(6, "0") };
}

function context(adminX25519Pub: Bytes, incomingX25519Pub: Bytes, deviceIdHex: string): Bytes[] {
  if (adminX25519Pub.length !== 32 || incomingX25519Pub.length !== 32) throw new DevicePairingError("bad-hello-key");
  if (!/^[0-9a-f]{32}$/.test(deviceIdHex)) throw new DevicePairingError("bad-device-id");
  return [adminX25519Pub, incomingX25519Pub, utf8(deviceIdHex)];
}

export interface PairingBundleSealArgs {
  kemPub: Bytes;
  adminX25519Pub: Bytes;
  incomingX25519Pub: Bytes;
  deviceIdHex: string;
  bundle: Bytes;
  issuedAt: number;
  /** Vectors only: the X-Wing encapsulation randomness. */
  eseed?: Bytes;
}

/** Admin side: the inner hybrid seal of the bundle (the relay wraps it under kEnc). */
export function sealPairingBundle(a: PairingBundleSealArgs): Bytes {
  const opts = { purpose: TAG_DEVICE_PAIRING_BUNDLE_V2, senderKeyId: sha256(a.adminX25519Pub), issuedAt: a.issuedAt };
  const ctx = context(a.adminX25519Pub, a.incomingX25519Pub, a.deviceIdHex);
  return a.eseed
    ? hybridSealWithRandomness(a.kemPub, opts, ctx, a.bundle, a.eseed)
    : hybridSeal(a.kemPub, opts, ctx, a.bundle);
}

/** Incoming side: opens the inner seal with the X-Wing seed it made for this pairing. */
export function openPairingBundle(a: {
  kemSeed: Bytes;
  adminX25519Pub: Bytes;
  incomingX25519Pub: Bytes;
  deviceIdHex: string;
  sealed: Bytes;
}): Bytes {
  return hybridOpen(a.kemSeed, TAG_DEVICE_PAIRING_BUNDLE_V2, context(a.adminX25519Pub, a.incomingX25519Pub, a.deviceIdHex), a.sealed).plaintext;
}
