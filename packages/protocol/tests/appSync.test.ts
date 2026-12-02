import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { appSyncOrderCanonicalBytes, ed, parseAppSyncOrder, signAppSyncOrder, verifyAppSyncOrder, type AppSyncOrder } from "../src/index.js";

const V = JSON.parse(readFileSync(new URL("../test-vectors/app-sync/vectors.json", import.meta.url), "utf8")) as {
  seedHex: string;
  publicKeyHex: string;
  vectors: Array<{ order: AppSyncOrder; canonicalUtf8: string; signatureHex: string }>;
  refused: Array<{ why: string; order: AppSyncOrder }>;
};
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));

describe("app-sync order (docs/app-sync-and-failover.md)", () => {
  it("matches the vectors' bytes and signatures", () => {
    expect(Buffer.from(ed.getPublicKey(hex(V.seedHex))).toString("hex")).toBe(V.publicKeyHex);
    for (const v of V.vectors) {
      expect(new TextDecoder().decode(appSyncOrderCanonicalBytes(v.order))).toBe(v.canonicalUtf8);
      expect(verifyAppSyncOrder(v.order, hex(v.signatureHex), hex(V.publicKeyHex))).toBe(true);
      expect(verifyAppSyncOrder({ ...v.order, enabled: !v.order.enabled }, hex(v.signatureHex), hex(V.publicKeyHex))).toBe(false);
      expect(parseAppSyncOrder(JSON.parse(JSON.stringify(v.order)))).toEqual(v.order);
    }
  });
  it("refuses a malformed order", () => {
    for (const r of V.refused) {
      expect(() => appSyncOrderCanonicalBytes(r.order), r.why).toThrow();
      expect(parseAppSyncOrder(r.order), r.why).toBeNull();
    }
  });
  it("signs with the owner's key", () => {
    const seed = new Uint8Array(32).fill(1);
    const o = V.vectors[0]!.order;
    const sig = signAppSyncOrder(o, { privateKey: seed, publicKey: ed.getPublicKey(seed) });
    expect(verifyAppSyncOrder(o, sig, ed.getPublicKey(seed))).toBe(true);
  });
});
