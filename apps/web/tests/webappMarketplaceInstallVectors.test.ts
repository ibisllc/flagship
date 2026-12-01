import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalMarketplaceInstall } from "../public/webapp/lib/installService.js";

// The webapp's owner install order matches packages/protocol/test-vectors/marketplace-install (docs/marketplace.md).
const V = JSON.parse(
  readFileSync(new URL("../../../packages/protocol/test-vectors/marketplace-install/vectors.json", import.meta.url), "utf8"),
);

describe("webapp marketplace install order", () => {
  it("builds the pinned canonical bytes and refuses a bad field", () => {
    for (const v of V.vectors) {
      expect(new TextDecoder().decode(canonicalMarketplaceInstall(v.order))).toBe(v.canonicalUtf8);
    }
    for (const r of V.refused) expect(() => canonicalMarketplaceInstall(r.order), r.why).toThrow();
  });
});
