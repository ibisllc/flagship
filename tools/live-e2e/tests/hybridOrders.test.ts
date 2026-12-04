// The gym's hybrid order halves (lib/hybridOrders.ts): boxes are strict from their first boot (0.5 PQ gate B-1), so
// every deposit and server order the gym sends carries the admin root's hybrid half under the key `.com` holds.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { canonicalServerDecommission, canonicalServerOrder, hybridSigKeygen, hybridVerify, messagePurpose, verifyServerOrder } from "@flagship/protocol";

const KEK = "42".repeat(32);
let lib: typeof import("../lib/hybridOrders.js");
let fleet: typeof import("../lib/fleet.js");
let cp: typeof import("@flagship/control-plane");

beforeAll(async () => {
  vi.stubEnv("GYM_DEMO_IRK_KEK", KEK);
  vi.resetModules();
  lib = await import("../lib/hybridOrders.js");
  fleet = await import("../lib/fleet.js");
  cp = await import("@flagship/control-plane");
});
afterAll(() => vi.unstubAllEnvs());

describe("the gym's hybrid order halves (B-1)", () => {
  it("a demo account signs with the admin root's derived ML-DSA half, the one demo provisioning bound", async () => {
    const A = new fleet.Account("hybrid-demo");
    const order = { podCanonical: "home.hybrid-demo.gym.flagship.services", retiredStkPubHex: "ab".repeat(32), finalBackup: false, diskDisposition: "wipe-now" as const, backupEpoch: 0, nonce: "cd".repeat(32), issuedAt: 1 };
    const canonical = canonicalServerDecommission(order);
    const { pqSignature } = await lib.depositPq(A, canonical);
    const pub = hybridSigKeygen(A.keys.adminRoot.privateKey, cp.deriveDemoAdminRootMldsaSeed(Buffer.from(KEK, "hex"), "hybrid-demo")).publicKey;
    expect(pqSignature.suite).toBe("hybrid-ed25519-mldsa65/v1");
    expect(() => hybridVerify(pub, messagePurpose(canonical), canonical, Buffer.from(pqSignature.signature, "hex"))).not.toThrow();
  });

  it("a server order is signed both ways and names each server's PQ key id ('-' when .com has none)", async () => {
    const A = new fleet.Account("hybrid-order");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 404 }));
    try {
      const draft = { user: A.username, stks: ["11".repeat(32)], issuedAt: 5, nonce: "ee".repeat(32) };
      const body = await lib.hybridServerOrder(A, draft, [{ fqdn: "home.hybrid-order.gym.flagship.services", stk: "11".repeat(32) }]);
      expect(body.order.pqKeyIds).toEqual(["-"]);
      expect(verifyServerOrder(body.order, body.signature, A.keys.adminRoot.publicKey)).toBe(true);
      const canonical = canonicalServerOrder(body.order);
      const pub = hybridSigKeygen(A.keys.adminRoot.privateKey, cp.deriveDemoAdminRootMldsaSeed(Buffer.from(KEK, "hex"), A.username)).publicKey;
      expect(() => hybridVerify(pub, messagePurpose(canonical), canonical, Buffer.from(body.pqSignature.signature, "hex"))).not.toThrow();
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
