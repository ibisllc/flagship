import { describe, expect, it } from "vitest";
import { parseManifest } from "../src/index.js";

const base = { schema_version: 1, name: "notes", version: "1.0.0", runtime: { base: "node-24", port: 3000 } };
describe("manifest data.sync (docs/app-sync-and-failover.md)", () => {
  it("takes standby and none, refuses anything else", () => {
    const ok = parseManifest({ ...base, data: { stores: { postgres: true }, sync: "standby" } });
    expect(ok.ok && ok.manifest.data?.sync).toBe("standby");
    const none = parseManifest({ ...base, data: { sync: "none" } });
    expect(none.ok && none.manifest.data?.sync).toBeUndefined();
    expect(parseManifest({ ...base, data: { sync: "always" } }).ok).toBe(false);
  });
});
