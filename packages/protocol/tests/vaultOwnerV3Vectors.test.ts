import {readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";
import {deriveVaultOwnerHybridKeyV3} from "../src/vault.js";
const vectors = JSON.parse(readFileSync(new URL("../test-vectors/vault-owner-v3/vectors.json", import.meta.url), "utf8")) as {cases: Array<{name: string; umkSeedHex: string; vaultId: string; generation: number; edSeedHex: string; mlDsaSeedHex: string; secretKeyHex: string; publicKeyHex: string}>};
describe("per-Vault owner v3 shared derivation vectors", () => {
  it.each(vectors.cases)("matches independently calculated HKDF components: $name", v => {
    const seed = Uint8Array.from(Buffer.from(v.umkSeedHex, "hex"));
    const key = deriveVaultOwnerHybridKeyV3({seed}, v.vaultId, v.generation);
    expect(Buffer.from(key.secretKey).toString("hex")).toBe(v.edSeedHex + v.mlDsaSeedHex);
    expect(Buffer.from(key.publicKey).toString("hex")).toBe(v.publicKeyHex);
    expect(Buffer.from(seed).toString("hex")).toBe(v.umkSeedHex);
    key.secretKey.fill(0);
  });
});
