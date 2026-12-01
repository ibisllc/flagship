import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalMarketplaceInstall, ed, verifyMarketplaceInstall, type MarketplaceInstallOrder } from "../src/index.js";

const V = JSON.parse(
  readFileSync(new URL("../test-vectors/marketplace-install/vectors.json", import.meta.url), "utf8"),
) as {
  seedHex: string;
  publicKeyHex: string;
  vectors: Array<{ order: MarketplaceInstallOrder; canonicalUtf8: string; signatureHex: string }>;
  refused: Array<{ why: string; order: MarketplaceInstallOrder }>;
};
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));

describe("marketplace-install vectors (docs/marketplace.md)", () => {
  it("the seed is the published key", () => {
    expect(Buffer.from(ed.getPublicKey(hex(V.seedHex))).toString("hex")).toBe(V.publicKeyHex);
  });
  it("canonical bytes and signatures match", () => {
    for (const v of V.vectors) {
      expect(new TextDecoder().decode(canonicalMarketplaceInstall(v.order))).toBe(v.canonicalUtf8);
      expect(verifyMarketplaceInstall(v.order, hex(v.signatureHex), hex(V.publicKeyHex))).toBe(true);
      expect(verifyMarketplaceInstall({ ...v.order, slug: `${v.order.slug}x` }, hex(v.signatureHex), hex(V.publicKeyHex))).toBe(false);
    }
  });
  it("refuses a bad field", () => {
    for (const r of V.refused) expect(() => canonicalMarketplaceInstall(r.order), r.why).toThrow();
  });
});
