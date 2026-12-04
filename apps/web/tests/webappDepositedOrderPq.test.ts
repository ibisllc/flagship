// Orders the browser deposits on .com for a server (decommission, migration; lib/adminSigning.js
// signDepositedOrder): the admin root's hybrid half rides along when the browser holds one, and an admin by
// grant (no quantum-safe key of its own in a browser) is told why before a strict server would refuse it.
import { beforeEach, describe, expect, it } from "vitest";
import { makeLocalStorage } from "./support/idbShim";

/* eslint-disable @typescript-eslint/no-explicit-any */
let as: any;
const BYTES = new TextEncoder().encode("flagship/server-decommission/v1|home.alice.flagship.services|x");
const classical = async () => new Uint8Array(64).fill(1);

beforeEach(async () => {
  (globalThis as any).localStorage = makeLocalStorage();
  as = await import("../public/webapp/lib/adminSigning.js");
});

describe("deposited orders from the browser", () => {
  it("refuses, with the sentence, an admin by grant's order for a strict server", async () => {
    const p = as.signDepositedOrder(
      { umk: new Uint8Array(32), bytes: BYTES, signWithIrk: classical, username: "alice", serverDomain: "home.alice.flagship.services" },
      { session: {}, isAdminByGrant: () => true, serverIsStrict: async () => true },
    );
    await expect(p).rejects.toMatchObject({ code: "strict-needs-pq", userMessage: as.STRICT_NEEDS_PQ_SENTENCE() });
  });

  it("signs classically for a server that is not strict, and for a device that is no admin by grant", async () => {
    for (const deps of [
      { session: {}, isAdminByGrant: () => true, serverIsStrict: async () => false },
      { session: {}, isAdminByGrant: () => false, serverIsStrict: async () => true },
    ]) {
      const r = await as.signDepositedOrder({ umk: new Uint8Array(32), bytes: BYTES, signWithIrk: classical, username: "alice", serverDomain: "h" }, deps);
      expect(r).toEqual({ signature: new Uint8Array(64).fill(1), pqSignature: null });
    }
  });

  it("every server is strict from genesis (B-1): no answer from .com, a compatibility head or none at all reads strict", async () => {
    expect(await as.serverIsStrict("alice", "h")).toBe(true);
    expect(await as.serverIsStrict("alice", "other.alice.flagship.services")).toBe(true);
  });
});
