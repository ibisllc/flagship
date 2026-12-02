import { describe, expect, it } from "vitest";
import { parseManifest } from "../src/index.js";

const base = { schema_version: 1, name: "notes", version: "1.0.0", runtime: { base: "node-24", port: 3000 } };
describe("manifest data.sync (docs/app-sync-and-failover.md)", () => {
  it("is a plain switch: true or false, nothing else", () => {
    const on = parseManifest({ ...base, data: { stores: { postgres: true }, sync: true } });
    expect(on.ok && on.manifest.data?.sync).toBe(true);
    const off = parseManifest({ ...base, data: { sync: false } });
    expect(off.ok && off.manifest.data?.sync).toBe(false);
    expect(parseManifest({ ...base, data: { sync: "standby" } }).ok).toBe(false);
  });
});
