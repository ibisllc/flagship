import {readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";
// @ts-expect-error served webapp module
import {deriveVaultOwnerV3} from "../public/webapp/lib/vaultOwnerV3.js";
const vectors = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/vault-owner-v3/vectors.json", import.meta.url), "utf8")) as {cases: Array<{name: string; umkSeedHex: string; vaultId: string; generation: number; publicKeyHex: string; secretKeyHex: string}>};
describe("browser per-Vault owner v3 derivation", () => {
  it.each(vectors.cases)("matches shared independent HKDF and hybrid key vector: $name", async v => {
    const master = Uint8Array.from(Buffer.from(v.umkSeedHex, "hex"));
    const key = await deriveVaultOwnerV3(master, v.vaultId, v.generation);
    expect(Buffer.from(key.publicKey).toString("hex")).toBe(v.publicKeyHex);
    expect(Buffer.from(key.secretKey).toString("hex")).toBe(v.secretKeyHex);
    expect(Buffer.from(master).toString("hex")).toBe(v.umkSeedHex);
    key.secretKey.fill(0);
  });
  it("refuses ambiguous derivation inputs instead of falling back to legacy keys", async () => {
    for (const [seed, vaultId, generation] of [[new Uint8Array(31), "a1".repeat(16), 0], [new Uint8Array(32), "AA".repeat(16), 0],
      [new Uint8Array(32), "a1".repeat(16), Number.MAX_SAFE_INTEGER + 1], [new Uint8Array(32), "a1".repeat(16), -1]]) {
      await expect(deriveVaultOwnerV3(seed, vaultId, generation)).rejects.toThrow("bad-owner-derivation-input");
    }
  });
});
