import { describe, expect, it } from "vitest";
import {
  buildSwkDelivery,
  carrierHexToSwkDelivery,
  openAndVerifySwkDelivery,
  signSwkDelivery,
  swkDeliveryToCarrierHex,
  verifySwkDelivery,
  type SwkDelivery,
} from "../src/swkDelivery.js";
import { deriveIRK, deriveSWK } from "../src/keys.js";
import { ed } from "../src/edSync.js";
import { hex } from "../src/canonicalBase.js";
import { hybridSealKeygen } from "../src/pqHybrid.js";
import { boxKemKeyIdHex } from "../src/boxKem.js";

// Fixed seeds → cross-platform vector. The owner IRK is derived from a pinned
// UMK; the box identity is a pinned Ed25519 seed; the SWK is deriveSWK over the
// same pinned UMK + a fixed serverId. Swift/Kotlin twins reproduce these.
const UMK = { seed: new Uint8Array(32).fill(7) };
const BOX_KEM_SEED = new Uint8Array(32).fill(9);
const SERVER_DOMAIN = "kitchen.alice.flagship.services";
const SERVER_ID = "srv-vector-1";
const ISSUED_AT = 1_750_000_000_000;

const irk = deriveIRK(UMK);
const swk = deriveSWK(UMK, SERVER_ID);
const boxKemPub = hybridSealKeygen(BOX_KEM_SEED).publicKey;

describe("SWK-delivery envelope", () => {
  it("round-trips: phone seals + signs, box verifies + unseals the exact SWK", () => {
    const { delivery, signature } = buildSwkDelivery({
      serverDomain: SERVER_DOMAIN,
      swk,
      boxKemPub,
      irk,
      issuedAt: ISSUED_AT,
    });
    const carrier = swkDeliveryToCarrierHex(delivery, signature);
    const parsed = carrierHexToSwkDelivery(carrier);
    expect(parsed).not.toBeNull();
    const opened = openAndVerifySwkDelivery({
      delivery: parsed!.delivery,
      signature: parsed!.signature,
      ownerIrkPub: irk.publicKey,
      boxKemSeed: BOX_KEM_SEED,
      serverDomain: SERVER_DOMAIN,
    });
    expect(opened).not.toBeNull();
    expect(hex(opened!)).toEqual(hex(swk));
  });

  it("PINNED VECTOR: canonical bytes + signature over a fixed sealed blob", () => {
    // A FIXED sealed-blob constant (NOT the random-ephemeral seal output) so the
    // signing + canonical layer is byte-reproducible across platforms. The seal
    // itself uses a random ephemeral key (tested in the round-trip above); this
    // vector pins the IRK signature contract the native twins must match.
    const fixedSealed = new Uint8Array(44 + 32).map((_, i) => (i * 7 + 3) & 0xff);
    const delivery: SwkDelivery = {
      serverDomain: SERVER_DOMAIN,
      sealed: fixedSealed,
      issuedAt: ISSUED_AT,
    };
    const sig = signSwkDelivery(delivery, irk);

    // Pinned IRK pubkey (derived from UMK fill(7)).
    expect(hex(irk.publicKey)).toEqual(PINNED_IRK_PUB);
    // Pinned box receive-key id (X-Wing of seed fill(9)).
    expect(boxKemKeyIdHex(boxKemPub)).toEqual(PINNED_BOX_KEM_KEY_ID);
    // Pinned signature over the canonical bytes of the fixed-sealed delivery.
    expect(hex(sig)).toEqual(PINNED_SIGNATURE);
    expect(verifySwkDelivery(delivery, sig, irk.publicKey)).toBe(true);
  });

  it("rejects a forged signature (wrong owner IRK)", () => {
    const { delivery, signature } = buildSwkDelivery({
      serverDomain: SERVER_DOMAIN,
      swk,
      boxKemPub,
      irk,
      issuedAt: ISSUED_AT,
    });
    const wrongIrk = deriveIRK({ seed: new Uint8Array(32).fill(42) });
    const opened = openAndVerifySwkDelivery({
      delivery,
      signature,
      ownerIrkPub: wrongIrk.publicKey,
      boxKemSeed: BOX_KEM_SEED,
      serverDomain: SERVER_DOMAIN,
    });
    expect(opened).toBeNull();
  });

  it("rejects unseal by the wrong box identity", () => {
    const { delivery, signature } = buildSwkDelivery({
      serverDomain: SERVER_DOMAIN,
      swk,
      boxKemPub,
      irk,
      issuedAt: ISSUED_AT,
    });
    const wrongBoxSeed = new Uint8Array(32).fill(13);
    const opened = openAndVerifySwkDelivery({
      delivery,
      signature,
      ownerIrkPub: irk.publicKey,
      boxKemSeed: wrongBoxSeed,
      serverDomain: SERVER_DOMAIN,
    });
    expect(opened).toBeNull();
  });

  it("rejects a delivery naming a different box (substitution)", () => {
    const { delivery, signature } = buildSwkDelivery({
      serverDomain: SERVER_DOMAIN,
      swk,
      boxKemPub,
      irk,
      issuedAt: ISSUED_AT,
    });
    const opened = openAndVerifySwkDelivery({
      delivery,
      signature,
      ownerIrkPub: irk.publicKey,
      boxKemSeed: BOX_KEM_SEED,
      serverDomain: "evil.bob.flagship.services",
    });
    expect(opened).toBeNull();
  });

  it("rejects a tampered sealed blob (signature no longer verifies)", () => {
    const { delivery, signature } = buildSwkDelivery({
      serverDomain: SERVER_DOMAIN,
      swk,
      boxKemPub,
      irk,
      issuedAt: ISSUED_AT,
    });
    const tampered: SwkDelivery = { ...delivery, sealed: delivery.sealed.slice() };
    tampered.sealed[0] ^= 0xff;
    expect(
      openAndVerifySwkDelivery({
        delivery: tampered,
        signature,
        ownerIrkPub: irk.publicKey,
        boxKemSeed: BOX_KEM_SEED,
        serverDomain: SERVER_DOMAIN,
      }),
    ).toBeNull();
  });

  it("carrier parse returns null on junk (never throws)", () => {
    expect(carrierHexToSwkDelivery("")).toBeNull();
    expect(carrierHexToSwkDelivery("zz")).toBeNull();
    expect(carrierHexToSwkDelivery("abc")).toBeNull(); // odd length
    expect(carrierHexToSwkDelivery(hex(new TextEncoder().encode("not json")))).toBeNull();
    expect(
      carrierHexToSwkDelivery(hex(new TextEncoder().encode(JSON.stringify({ serverDomain: 1 })))),
    ).toBeNull();
  });
});

// Pinned cross-platform vector constants (captured from this implementation;
// the Swift/Kotlin twins must reproduce these byte-for-byte).
//   UMK seed = 32×0x07 → deriveIRK
//   box receive-key seed = 32×0x09 → X-Wing key id
//   fixed sealed blob = (i*7+3)&0xff over 76 bytes
//   serverDomain = "kitchen.alice.flagship.services", issuedAt = 1750000000000
const PINNED_IRK_PUB =
  "3e4a50e7afdfae54c86e1ccd70a8691d48155e9613cbdbf4d17bad5b6ba68045";
const PINNED_BOX_KEM_KEY_ID = "785982e53b76f02694383d2dde7e144988654fe28b276ac29301e73f0feba949";
const PINNED_SIGNATURE =
  "b97674cc08fb3cb33379eec308640c121324a8112536114f0076def32830142c" +
  "39a0d2e233c07b1417cc1d4c288645bd2f07c972878cfcf63d7bed39627cf804";
