// The owner's opt-in for showing strangers a direct path on the webapp (docs/overlay-network.md §10):
// the order against the shared vectors, and the server page's section (admin vs other devices)
// with its submit function against a fake box.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { verifyOverlayStrangerOrder } from "@flagship/protocol";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/overlay/punch.json"), "utf8"));
const fromHex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const SEED = new Uint8Array(32).fill(0x55);
const adminSign = async (_umk: Uint8Array, bytes: Uint8Array) => ed25519.sign(bytes, SEED);
const ADMIN = { umk: new Uint8Array(1), adminRootSeed: SEED, username: "plucky-avocet" };
const FQDN = "home.plucky-avocet.flagship.services";

async function load(rel: string) {
  return import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", rel)).href);
}

describe("overlay-stranger-direct/v1 (shared vectors)", () => {
  it("writes the canonical bytes and signs them", async () => {
    const L = await load("lib/overlayStranger.js");
    for (const s of V.strangerOrder.orders) {
      expect(new TextDecoder().decode(L.canonicalOverlayStrangerOrder(s.order))).toBe(s.canonical);
      const signed = await L.signOverlayStrangerOrder(s.order, { umk: new Uint8Array(1), sign: adminSign });
      expect(signed.signatureHex).toBe(s.signatureHex);
    }
  });
});

describe("the server page's Direct paths for strangers", () => {
  it("is shown only when the box serves it, with the warning on every device", async () => {
    const M = await load("views/overlay-stranger.js");
    expect(M.strangerDirectSlotHtml({ serverFqdn: FQDN })).toBe("");
    const admin = M.strangerDirectHtml({ on: false, issuedAt: null }, { canManage: true });
    expect(admin).toContain('id="sd-stranger-toggle"');
    expect(admin).toContain("network address");
    const other = M.strangerDirectHtml({ on: true, issuedAt: 1 }, { canManage: false });
    expect(other).not.toContain("sd-stranger-toggle");
    expect(other).toContain('id="sd-stranger-admin-only"');
  });

  it("signs one order behind a fresh unlock with the address warning, and sends it to the box", async () => {
    const M = await load("views/overlay-stranger.js");
    let asked: { title: string; message: string } | null = null;
    let sent: { path: string; body: { order: { serverDomain: string; enabled: boolean; issuedAt: number }; signatureHex: string } } | null = null;
    const r = await M.submitStrangerDirect(
      { fqdn: FQDN, enabled: true },
      {
        session: ADMIN,
        sign: adminSign,
        now: () => 1_800_000_000_000,
        freshUnlock: async (t: { title: string; message: string }) => ((asked = t), { ok: true }),
        fetchJson: async (path: string, init: { body: string }) => ((sent = { path, body: JSON.parse(init.body) }), { ok: true, strangerDirect: { on: true, issuedAt: 1_800_000_000_000 } }),
      },
    );
    expect(r).toEqual({ ok: true, view: { on: true, issuedAt: 1_800_000_000_000 } });
    expect(asked!.message).toContain("network address");
    expect(sent!.path).toBe("/api/screens/overlay/stranger-direct");
    expect(sent!.body.order).toEqual({ serverDomain: FQDN, enabled: true, issuedAt: 1_800_000_000_000 });
    expect(verifyOverlayStrangerOrder(sent!.body.order, fromHex(sent!.body.signatureHex), ed25519.getPublicKey(SEED))).toBe(true);
  });

  it("refuses a device that isn't an admin, and sends nothing when the unlock is cancelled", async () => {
    const M = await load("views/overlay-stranger.js");
    const never = async () => {
      throw new Error("must not send");
    };
    const notAdmin = await M.submitStrangerDirect({ fqdn: FQDN, enabled: true }, { session: { umk: new Uint8Array(1), adminRootSeed: null }, fetchJson: never });
    expect(notAdmin.ok).toBe(false);
    const cancelled = await M.submitStrangerDirect({ fqdn: FQDN, enabled: true }, { session: ADMIN, freshUnlock: async () => ({ ok: false, cancelled: true }), fetchJson: never });
    expect(cancelled).toMatchObject({ ok: false, cancelled: true });
  });
});
