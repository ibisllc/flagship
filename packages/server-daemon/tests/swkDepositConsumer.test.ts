/**
 * Box-side secret-free-recipe SWK delivery consumer
 * (docs/recipe-delivery-and-remote-install.md).
 *
 * While the box has NO SWK it polls the `.com` swk lane; when the owner's phone
 * has deposited an IRK-signed delivery sealing the SWK to THIS box's identity,
 * the daemon verifies under the config-pinned owner IRK, unseals with the box
 * identity key, persists swk.hex, writes an audit marker, and restarts. Tests:
 *   - happy path: verified delivery → persist runs once + marker written + restart fired;
 *   - recovery: an orphan marker never blocks a replacement deposit while the
 *     SWK file is still absent;
 *   - 404 (no deposit) → keep polling, no persist;
 *   - rejection WITHOUT persisting for a forged sig, a wrong-box delivery, and junk;
 *   - swkHex-present path: the consumer is gated off entirely (proven via the helper).
 */

import { kemOpenerFor } from "./helpers/keyCustody.js";
import { hybridSealKeygen } from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import {
  buildSwkDelivery,
  deriveServiceSecret,
  ed,
  swkDeliveryToCarrierHex,
  type Keypair,
} from "@flagship/protocol";
import { KeydCustodian } from "../src/keydCustodian.js";
import { startKeydWorker } from "./helpers/keydWorker.js";
import {
  ADOPTED,
  claimSwkDeposit,
  decodeAndVerifySwkCarrier,
  type SwkClaimMarkerStore,
} from "../src/swkDepositConsumer.js";

const DOMAIN = "home.alice.flagship.services";

function makeKey(seed: number): Keypair {
  const priv = new Uint8Array(32).fill(seed);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Build the deposited SWK-delivery carrier hex, sealed for `boxKey`. */
function carrier(opts: {
  irk: Keypair;
  boxKey: Keypair;
  swk: Uint8Array;
  domain?: string;
}): string {
  const { delivery, signature } = buildSwkDelivery({
    serverDomain: opts.domain ?? DOMAIN,
    swk: opts.swk,
    boxKemPub: hybridSealKeygen(opts.boxKey.privateKey).publicKey,
    irk: opts.irk,
    issuedAt: 1_000,
  });
  return swkDeliveryToCarrierHex(delivery, signature);
}

/** A fetch returning a 200 swk-deposit reply with `sealedHex`, or 404. */
function fetchReturning(sealedHex: string | null): typeof fetch {
  return (async () => {
    if (sealedHex === null) return new Response("not found", { status: 404 });
    return new Response(JSON.stringify({ serverDomain: DOMAIN, sealed: sealedHex }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;
}

function inMemMarker(): SwkClaimMarkerStore & { marked: boolean } {
  const m = {
    marked: false,
    async has() {
      return m.marked;
    },
    async mark() {
      m.marked = true;
    },
  };
  return m;
}

function harness(overrides?: { fetchImpl?: typeof fetch; markerStore?: SwkClaimMarkerStore }) {
  const persisted: string[] = [];
  let restarted = 0;
  const markerStore = overrides?.markerStore ?? inMemMarker();
  return {
    persisted,
    get restarted() {
      return restarted;
    },
    markerStore,
    opts: (irk: Keypair, boxKey: Keypair) => ({
      serverDomain: DOMAIN,
      ownerIrkPub: irk.publicKey,
      openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
      controlPlaneBaseUrl: "https://flagshipserver.com",
      persistSwk: async (h: string) => {
        persisted.push(h);
      },
      restart: () => {
        restarted += 1;
      },
      markerStore,
      fetchImpl: overrides?.fetchImpl,
      onLog: () => {},
    }),
  };
}

const SWK = new Uint8Array(32).fill(0xab);

describe("decodeAndVerifySwkCarrier", () => {
  it("returns the SWK hex for a good carrier", () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const out = decodeAndVerifySwkCarrier({
      sealedHex: carrier({ irk, boxKey, swk: SWK }),
      ownerIrkPub: irk.publicKey,
      openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
      serverDomain: DOMAIN,
    });
    expect(out).toBe(hex(SWK));
  });

  it("returns null on a wrong-owner signature", () => {
    const irk = makeKey(1);
    const wrong = makeKey(2);
    const boxKey = makeKey(9);
    expect(
      decodeAndVerifySwkCarrier({
        sealedHex: carrier({ irk, boxKey, swk: SWK }),
        ownerIrkPub: wrong.publicKey,
        openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBeNull();
  });

  it("returns null when unsealed by the wrong box identity", () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const otherBox = makeKey(13);
    expect(
      decodeAndVerifySwkCarrier({
        sealedHex: carrier({ irk, boxKey, swk: SWK }),
        ownerIrkPub: irk.publicKey,
        openToBox: kemOpenerFor(otherBox.privateKey, "flagship/swk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBeNull();
  });

  it("returns null on a delivery naming a different box", () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    expect(
      decodeAndVerifySwkCarrier({
        sealedHex: carrier({ irk, boxKey, swk: SWK, domain: "evil.bob.flagship.services" }),
        ownerIrkPub: irk.publicKey,
        openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBeNull();
  });

  it("returns null on a junk carrier (never throws)", () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    for (const junk of ["", "zz", "abc", hex(new TextEncoder().encode("not json"))]) {
      expect(
        decodeAndVerifySwkCarrier({
          sealedHex: junk,
          ownerIrkPub: irk.publicKey,
          openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
          serverDomain: DOMAIN,
        }),
      ).toBeNull();
    }
  });
});

describe("claimSwkDeposit", () => {
  it("happy path: verified delivery → persist + mark + restart, once", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey, swk: SWK })) });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: true, swkHex: hex(SWK) });
    expect(h.persisted).toEqual([hex(SWK)]);
    expect(h.restarted).toBe(1);
    expect((h.markerStore as SwkClaimMarkerStore & { marked: boolean }).marked).toBe(true);
  });

  it("no deposit (404) → keep polling, no persist/restart", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(null) });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "no-deposit" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("an orphan marker does not block a replacement deposit while SWK is absent", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const marker = inMemMarker();
    marker.marked = true;
    const h = harness({
      fetchImpl: fetchReturning(carrier({ irk, boxKey, swk: SWK })),
      markerStore: marker,
    });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: true, swkHex: hex(SWK) });
    expect(h.persisted).toEqual([hex(SWK)]);
    expect(h.restarted).toBe(1);
  });

  it("forged signature → rejected WITHOUT persisting", async () => {
    const irk = makeKey(1);
    const wrong = makeKey(2);
    const boxKey = makeKey(9);
    // The delivery is signed by `wrong`, but we verify under `irk`.
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk: wrong, boxKey, swk: SWK })) });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "rejected" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("wrong-box delivery → rejected WITHOUT persisting", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const otherBox = makeKey(13);
    // Sealed for `otherBox`, but we hold `boxKey` — the unseal fails.
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey: otherBox, swk: SWK })) });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "rejected" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("junk carrier → rejected WITHOUT persisting", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(hex(new TextEncoder().encode("garbage"))) });
    const out = await claimSwkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "rejected" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("a persist failure does NOT mark or restart (so a redeposit can recover)", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const marker = inMemMarker();
    let restarted = 0;
    const out = await claimSwkDeposit({
      serverDomain: DOMAIN,
      ownerIrkPub: irk.publicKey,
      openToBox: kemOpenerFor(boxKey.privateKey, "flagship/swk-delivery/v2", DOMAIN),
      controlPlaneBaseUrl: "https://flagshipserver.com",
      persistSwk: async () => {
        throw new Error("disk full");
      },
      restart: () => {
        restarted += 1;
      },
      markerStore: marker,
      fetchImpl: fetchReturning(carrier({ irk, boxKey, swk: SWK })),
      onLog: () => {},
    });
    expect(out).toEqual({ claimed: false, reason: "error" });
    expect(marker.marked).toBe(false);
    expect(restarted).toBe(0);
  });
});

describe("claimSwkDeposit under flagship-keyd", () => {
  it("hands keyd the verified sealed key; the plaintext never reaches the daemon", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const keyd = await startKeydWorker({ seed: boxKey.privateKey, owner: { irkPubHex: Buffer.from(irk.publicKey).toString("hex"), serverFqdn: DOMAIN } });
    const remote = new KeydCustodian({ socketPath: keyd.sock, component: "test" });
    try {
      const h = harness({ fetchImpl: fetchReturning(carrier({ irk: makeKey(2), boxKey, swk: SWK })) });
      const adopt = (sealed: Uint8Array, proof: { serverDomain: string; issuedAt: number; signature: Uint8Array }) => remote.provisionSwkSealed(sealed, proof);
      const refuse = () => {
        throw new Error("the daemon must not unseal");
      };
      // A delivery the owner did not sign never reaches keyd.
      expect(await claimSwkDeposit({ ...h.opts(irk, boxKey), openToBox: refuse, adoptSealed: adopt })).toEqual({ claimed: false, reason: "rejected" });
      expect(remote.hasSwk).toBe(false);
      const good = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey, swk: SWK })) });
      expect(await claimSwkDeposit({ ...good.opts(irk, boxKey), openToBox: refuse, adoptSealed: adopt })).toEqual({ claimed: true, swkHex: ADOPTED });
      expect(good.persisted).toEqual([]);
      expect(good.restarted).toBe(1);
      expect(remote.deriveServiceSecret("alice--chess")).toEqual(deriveServiceSecret(SWK, "alice--chess"));
      // keyd will not hand the delivered key back as plaintext.
      expect(() => remote.unsealToBox(new Uint8Array(64))).toThrow(/opens sealed keys itself/);
    } finally {
      remote.close();
      await keyd.stop();
    }
  });
});
