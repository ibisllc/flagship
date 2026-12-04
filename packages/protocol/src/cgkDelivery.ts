/**
 * Sealed CGK-delivery envelope (docs/multi-pod-liveness-session-leadership.md,
 * Phase 6) — the EXACT twin of the SWK delivery (swkDelivery.ts), only the
 * payload + tag differ.
 *
 * The secret-free recipe carries NO Cloud Gossip Key (CGK). A box boots, runs
 * gossip ONLY if it has a CGK (else gossip stays disabled — no brick), so per-
 * service leadership is dark on a real box until the CGK arrives. This module is
 * the cryptographic envelope for that post-boot hand-off: the owner's phone seals
 * the 32-byte CGK to the box's receive key (X-Wing, pq-suites.md §23) and
 * IRK-signs the wrapper, then deposits it into the `.com` content-blind `cgk-deposit`
 * lane. `.com` and any relay see ciphertext only (I1/I3) — the CGK is a SECRET (it
 * authenticates + transports the gossip frame between siblings), so it is SEALED
 * to the box's receive key exactly like the SWK.
 *
 * Wire shape (the deposited carrier, UTF-8 JSON):
 *
 *   {
 *     "serverDomain": "<box FQDN>",
 *     "sealed":       "<hex of the hybrid seal (flagship/cgk-delivery/v2) to the box's receive key>",
 *     "issuedAt":     <ms epoch>,
 *     "signature":    "<hex Ed25519 over the canonical bytes, by the owner IRK>"
 *   }
 *
 * Canonical bytes signed by the owner IRK (so a relay/`.com` cannot substitute a
 * different box's blob or re-target the delivery, and the box knows it's from the
 * owner):
 *
 *   flagship/cgk-delivery/v2|<serverDomain>|<hex(sealed)>|<issuedAt>
 *
 * `build` is the phone side (signs with the IRK + seals to the box's X-Wing receive key,
 * verified under its STK binding). `openAndVerify` is the box side (keyd): verify the IRK
 * signature under the config-pinned owner IRK, THEN open with the receive-key seed → the 32-byte CGK. Verify is NEVER-THROWING (returns null on any
 * bad input) — matching the repo's other verify helpers and swkDelivery exactly.
 */
import { ed } from "./edSync.js";
import { hex, legacyFieldGuard } from "./canonicalBase.js";
import { PURPOSE_CGK_DELIVERY_V2, openAtBox, sealToBox } from "./boxKem.js";
import type { Bytes, Keypair } from "./types.js";

const TAG_CGK_DELIVERY = PURPOSE_CGK_DELIVERY_V2;

/** The signed (but not yet hex-serialized) envelope. */
export interface CgkDelivery {
  /** Box FQDN the CGK is for (binds the delivery to one box). */
  serverDomain: string;
  /**
   * The CGK hybrid-sealed (X-Wing, `boxKem.ts` `sealToBox`) to the box's receive key. Hex on the wire.
   */
  sealed: Bytes;
  /** ms since epoch when the phone minted this delivery. */
  issuedAt: number;
}

function canonicalCgkDelivery(d: CgkDelivery): Bytes {
  legacyFieldGuard("serverDomain", d.serverDomain);
  return new TextEncoder().encode(
    [TAG_CGK_DELIVERY, d.serverDomain, hex(d.sealed), d.issuedAt].join("|"),
  );
}

/** Sign an already-sealed CGK delivery with the owner IRK. */
export function signCgkDelivery(d: CgkDelivery, irk: Keypair): Bytes {
  return ed.sign(canonicalCgkDelivery(d), irk.privateKey);
}

/** Never-throwing verify of the owner-IRK signature over the delivery. */
export function verifyCgkDelivery(d: CgkDelivery, sig: Bytes, irkPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalCgkDelivery(d), irkPub);
  } catch {
    return false;
  }
}

/**
 * PHONE side. Seal the 32-byte CGK to the box's receive key (X-Wing, `boxKem.ts`; the caller
 * verified it under the box's STK binding) and IRK-sign the wrapper binding
 * `(serverDomain, sealed, issuedAt)`. Returns the signed envelope + its signature; the caller
 * hex-serializes them into the deposit carrier (`cgkDeliveryToCarrierHex`).
 */
export function buildCgkDelivery(args: {
  serverDomain: string;
  /** The raw 32-byte CGK. */
  cgk: Bytes;
  /** The box's verified X-Wing receive key (1216 bytes). */
  boxKemPub: Bytes;
  /** The owner's IRK keypair (signs the wrapper). */
  irk: Keypair;
  issuedAt: number;
  /** Vectors only: the X-Wing encapsulation randomness. */
  eseed?: Bytes;
}): { delivery: CgkDelivery; signature: Bytes } {
  if (args.cgk.length !== 32) {
    throw new Error("CGK must be 32 bytes");
  }
  const serverDomain = args.serverDomain.toLowerCase();
  const sealed = sealToBox({
    boxKemPub: args.boxKemPub,
    purpose: PURPOSE_CGK_DELIVERY_V2,
    serverDomain,
    plaintext: args.cgk,
    issuedAt: args.issuedAt,
    ...(args.eseed ? { eseed: args.eseed } : {}),
  });
  const delivery: CgkDelivery = { serverDomain, sealed, issuedAt: args.issuedAt };
  const signature = signCgkDelivery(delivery, args.irk);
  return { delivery, signature };
}

/**
 * BOX side (keyd, or a test holding the receive key). Verify the owner-IRK signature under the
 * config-pinned owner IRK and only then open the seal with the box's X-Wing seed. Returns the
 * 32-byte CGK, or `null` on ANY defect (bad signature, wrong box, a v1 X25519 seal, unseal
 * failure, wrong size). NEVER throws.
 */
export function openAndVerifyCgkDelivery(args: {
  delivery: CgkDelivery;
  signature: Bytes;
  /** The config-pinned owner IRK pubkey — the only trust anchor. */
  ownerIrkPub: Bytes;
  /** The box's X-Wing receive-key seed (keyd's `identity-kem.key`). */
  boxKemSeed: Bytes;
  /** Expected box FQDN — the delivery must name THIS box. */
  serverDomain: string;
}): Bytes | null {
  try {
    const domain = args.serverDomain.toLowerCase();
    if (args.delivery.serverDomain.toLowerCase() !== domain) return null;
    if (!verifyCgkDelivery(args.delivery, args.signature, args.ownerIrkPub)) return null;
    const key = openAtBox({ kemSeed: args.boxKemSeed, purpose: PURPOSE_CGK_DELIVERY_V2, serverDomain: domain, sealed: args.delivery.sealed });
    if (key.length !== 32) return null;
    return key;
  } catch {
    return null;
  }
}

// ──────────────────────────────────────────────────────────────────────
// Carrier (de)serialization — the hex-JSON form deposited on `.com` (the
// `secret_mailbox` `purpose:"cgk"` lane's `sealedHex`). The carrier is itself
// hex-encoded UTF-8 JSON so the existing deposit lane (a single hex column)
// transports it unchanged, exactly like the SWK/self-delete/entitlement carriers.
// ──────────────────────────────────────────────────────────────────────

const HEX = /^[0-9a-f]*$/;

function bytesToHex(b: Bytes): string {
  return hex(b);
}

function hexToBytes(h: string): Bytes {
  if (h.length % 2 !== 0) throw new Error("hex must have even length");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Phone side: turn a built delivery + signature into the hex carrier the deposit
 * lane stores (the `sealedHex` of the `purpose:"cgk"` row).
 */
export function cgkDeliveryToCarrierHex(delivery: CgkDelivery, signature: Bytes): string {
  const json = JSON.stringify({
    serverDomain: delivery.serverDomain,
    sealed: bytesToHex(delivery.sealed),
    issuedAt: delivery.issuedAt,
    signature: bytesToHex(signature),
  });
  return bytesToHex(new TextEncoder().encode(json));
}

/**
 * Box side: parse the deposited carrier hex back into the delivery + signature.
 * Returns null on ANY defect (not hex / not UTF-8 / not JSON / missing or
 * mis-typed fields) — never throws. The caller then runs `openAndVerifyCgkDelivery`.
 */
export function carrierHexToCgkDelivery(
  carrierHex: string,
): { delivery: CgkDelivery; signature: Bytes } | null {
  try {
    const h = carrierHex.toLowerCase();
    if (!HEX.test(h) || h.length === 0 || h.length % 2 !== 0) return null;
    let json: string;
    try {
      json = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(h));
    } catch {
      return null;
    }
    const p = JSON.parse(json) as {
      serverDomain?: unknown;
      sealed?: unknown;
      issuedAt?: unknown;
      signature?: unknown;
    };
    if (
      typeof p.serverDomain !== "string" ||
      typeof p.sealed !== "string" ||
      typeof p.issuedAt !== "number" ||
      typeof p.signature !== "string" ||
      !HEX.test(p.sealed.toLowerCase()) ||
      !HEX.test(p.signature.toLowerCase()) ||
      p.sealed.length % 2 !== 0 ||
      p.signature.length % 2 !== 0
    ) {
      return null;
    }
    return {
      delivery: {
        serverDomain: p.serverDomain,
        sealed: hexToBytes(p.sealed.toLowerCase()),
        issuedAt: p.issuedAt,
      },
      signature: hexToBytes(p.signature.toLowerCase()),
    };
  } catch {
    return null;
  }
}
