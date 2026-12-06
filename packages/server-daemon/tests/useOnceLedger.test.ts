import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DbWriteLedger } from "../src/dataLayer/useOnceLedger.js";

describe("copy replay ledger", () => {
  it("retains a claim across restarts and refuses malformed state", async () => {
    const dir = await mkdtemp(join(tmpdir(), "copy-ledger-"));
    try {
      const path = join(dir, "ledger.json");
      expect(await new DbWriteLedger(path).claim("order")).toBe(true);
      expect(await new DbWriteLedger(path).claim("order")).toBe(false);
      for (const invalid of ["{", "{}", '{"used":{"order":"bad"}}']) {
        await writeFile(path, invalid);
        await expect(new DbWriteLedger(path).claim("order")).rejects.toThrow();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
