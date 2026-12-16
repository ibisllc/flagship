/** The browser's recipe producer matches the vectors the phones use (pq-suites.md §31.9). */
import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import { setMldsaWasmBytesForTests } from "../public/recovery/lib/mldsaWasm.js";
import { installBlobDigest, signRecipeDelegation } from "../public/recovery/rsSurface.js";

const v = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/recipe-producer/vectors.json", import.meta.url), "utf8"));

describe("recipe producer vectors", () => {
  beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(new URL("../public/webapp/vendor/mldsa-wasm/mldsa65.wasm", import.meta.url)))));

  it("digests each install blob", () => {
    for (const { blob, digest } of v.blobs) expect(installBlobDigest(blob)).toBe(digest);
  });

  it("signs the account key's delegation", async () => {
    const { sig, ...expected } = v.delegation;
    const made = await signRecipeDelegation({
      head: { body: { accountId: expected.accountId, umkProofKey: { id: v.accountKey.id } } },
      umk: Uint8Array.from(Buffer.from(v.umkHex, "hex")),
      ks: { credId: v.credId, recordHash: v.recordHash },
      now: v.now,
    });
    const { sig: madeSig, ...body } = made;
    expect(body).toEqual(expected);
    expect(madeSig.ed).toBe(sig.ed);
  });
});
