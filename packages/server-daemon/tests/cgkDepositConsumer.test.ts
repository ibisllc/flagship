/**
 * Box-side post-boot CGK delivery consumer (Phase 6).
 *
 * While the box has NO CGK it polls the `.com` cgk lane; when the owner's phone
 * has deposited an IRK-signed delivery sealing the CGK to THIS box's identity, the
 * daemon verifies under the config-pinned owner IRK, unseals with the box identity
 * key, persists cgk.hex, marks idempotency, and restarts so gossip wires next boot.
 * The EXACT twin of the SWK consumer test — only the payload + lane differ.
 */

import { hkdfSync } from "node:crypto";
import { kemOpenerFor } from "./helpers/keyCustody.js";
import { hybridSealKeygen } from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import {
  buildCgkDelivery,
  ed,
  cgkDeliveryToCarrierHex,
  type Keypair,
} from "@flagship/protocol";
import { KeydCustodian } from "../src/keydCustodian.js";
import { startKeydWorker } from "./helpers/keydWorker.js";
import {
  ADOPTED,
  claimCgkDeposit,
  decodeAndVerifyCgkCarrier,
  type CgkClaimMarkerStore,
} from "../src/cgkDepositConsumer.js";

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

function carrier(opts: { irk: Keypair; boxKey: Keypair; cgk: Uint8Array; domain?: string }): string {
  const { delivery, signature } = buildCgkDelivery({
    serverDomain: opts.domain ?? DOMAIN,
    cgk: opts.cgk,
    boxKemPub: hybridSealKeygen(opts.boxKey.privateKey).publicKey,
    irk: opts.irk,
    issuedAt: 1_000,
  });
  return cgkDeliveryToCarrierHex(delivery, signature);
}

function fetchReturning(sealedHex: string | null): typeof fetch {
  return (async () => {
    if (sealedHex === null) return new Response("not found", { status: 404 });
    return new Response(JSON.stringify({ serverDomain: DOMAIN, sealed: sealedHex }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;
}

function inMemMarker(): CgkClaimMarkerStore & { marked: boolean } {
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

function harness(overrides?: { fetchImpl?: typeof fetch; markerStore?: CgkClaimMarkerStore }) {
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
      openToBox: kemOpenerFor(boxKey.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
      controlPlaneBaseUrl: "https://flagshipserver.com",
      persistCgk: async (h: string) => {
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

const CGK = new Uint8Array(32).fill(0xcd);
const INFO = new TextEncoder().encode("flagship/app-copy-env/v1|alice--chess");

describe("decodeAndVerifyCgkCarrier", () => {
  it("returns the CGK hex for a good carrier", () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    expect(
      decodeAndVerifyCgkCarrier({
        sealedHex: carrier({ irk, boxKey, cgk: CGK }),
        ownerIrkPub: irk.publicKey,
        openToBox: kemOpenerFor(boxKey.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBe(hex(CGK));
  });

  it("returns null on a wrong-owner signature / wrong box / junk", () => {
    const irk = makeKey(1);
    const wrong = makeKey(2);
    const boxKey = makeKey(9);
    const otherBox = makeKey(13);
    expect(
      decodeAndVerifyCgkCarrier({
        sealedHex: carrier({ irk, boxKey, cgk: CGK }),
        ownerIrkPub: wrong.publicKey,
        openToBox: kemOpenerFor(boxKey.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBeNull();
    expect(
      decodeAndVerifyCgkCarrier({
        sealedHex: carrier({ irk, boxKey, cgk: CGK }),
        ownerIrkPub: irk.publicKey,
        openToBox: kemOpenerFor(otherBox.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
        serverDomain: DOMAIN,
      }),
    ).toBeNull();
    for (const junk of ["", "zz", "abc", hex(new TextEncoder().encode("not json"))]) {
      expect(
        decodeAndVerifyCgkCarrier({
          sealedHex: junk,
          ownerIrkPub: irk.publicKey,
          openToBox: kemOpenerFor(boxKey.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
          serverDomain: DOMAIN,
        }),
      ).toBeNull();
    }
  });
});

describe("claimCgkDeposit", () => {
  it("happy path: verified delivery → persist + mark + restart, once", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey, cgk: CGK })) });
    const out = await claimCgkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: true, cgkHex: hex(CGK) });
    expect(h.persisted).toEqual([hex(CGK)]);
    expect(h.restarted).toBe(1);
    expect((h.markerStore as CgkClaimMarkerStore & { marked: boolean }).marked).toBe(true);
  });

  it("no deposit (404) → keep polling, no persist/restart", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(null) });
    const out = await claimCgkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "no-deposit" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("idempotent: a re-poll after the marker is present never re-claims", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const marker = inMemMarker();
    marker.marked = true;
    const h = harness({
      fetchImpl: fetchReturning(carrier({ irk, boxKey, cgk: CGK })),
      markerStore: marker,
    });
    const out = await claimCgkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "already-claimed" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("forged signature → rejected WITHOUT persisting", async () => {
    const irk = makeKey(1);
    const wrong = makeKey(2);
    const boxKey = makeKey(9);
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk: wrong, boxKey, cgk: CGK })) });
    const out = await claimCgkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "rejected" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("wrong-box delivery → rejected WITHOUT persisting", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const otherBox = makeKey(13);
    const h = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey: otherBox, cgk: CGK })) });
    const out = await claimCgkDeposit(h.opts(irk, boxKey));
    expect(out).toEqual({ claimed: false, reason: "rejected" });
    expect(h.persisted).toEqual([]);
    expect(h.restarted).toBe(0);
  });

  it("a persist failure does NOT mark or restart (so a redeposit can recover)", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const marker = inMemMarker();
    let restarted = 0;
    const out = await claimCgkDeposit({
      serverDomain: DOMAIN,
      ownerIrkPub: irk.publicKey,
      openToBox: kemOpenerFor(boxKey.privateKey, "flagship/cgk-delivery/v2", DOMAIN),
      controlPlaneBaseUrl: "https://flagshipserver.com",
      persistCgk: async () => {
        throw new Error("disk full");
      },
      restart: () => {
        restarted += 1;
      },
      markerStore: marker,
      fetchImpl: fetchReturning(carrier({ irk, boxKey, cgk: CGK })),
      onLog: () => {},
    });
    expect(out).toEqual({ claimed: false, reason: "error" });
    expect(marker.marked).toBe(false);
    expect(restarted).toBe(0);
  });
});

describe("claimCgkDeposit under flagship-keyd", () => {
  it("hands keyd the verified sealed key; the plaintext never reaches the daemon", async () => {
    const irk = makeKey(1);
    const boxKey = makeKey(9);
    const keyd = await startKeydWorker({ seed: boxKey.privateKey, owner: { irkPubHex: Buffer.from(irk.publicKey).toString("hex"), serverFqdn: DOMAIN } });
    const remote = new KeydCustodian({ socketPath: keyd.sock, component: "test" });
    try {
      const h = harness({ fetchImpl: fetchReturning(carrier({ irk: makeKey(2), boxKey, cgk: CGK })) });
      const adopt = (sealed: Uint8Array, proof: { serverDomain: string; issuedAt: number; signature: Uint8Array }) => remote.provisionCgkSealed(sealed, proof);
      const refuse = () => {
        throw new Error("the daemon must not unseal");
      };
      // A delivery the owner did not sign never reaches keyd.
      expect(await claimCgkDeposit({ ...h.opts(irk, boxKey), openToBox: refuse, adoptSealed: adopt })).toEqual({ claimed: false, reason: "rejected" });
      expect(remote.hasCgk).toBe(false);
      const good = harness({ fetchImpl: fetchReturning(carrier({ irk, boxKey, cgk: CGK })) });
      expect(await claimCgkDeposit({ ...good.opts(irk, boxKey), openToBox: refuse, adoptSealed: adopt })).toEqual({ claimed: true, cgkHex: ADOPTED });
      expect(good.persisted).toEqual([]);
      expect(good.restarted).toBe(1);
      expect(remote.deriveAppCopyEnvKey(INFO)).toEqual(new Uint8Array(hkdfSync("sha256", CGK, new Uint8Array(0), INFO, 32)));
      // keyd will not hand the delivered key back as plaintext.
      expect(() => remote.unsealToBox(new Uint8Array(64))).toThrow(/opens sealed keys itself/);
    } finally {
      remote.close();
      await keyd.stop();
    }
  });
});
