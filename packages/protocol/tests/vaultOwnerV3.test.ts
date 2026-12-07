import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import { deriveVaultOwnerHybridKeyV3 } from "../src/vault.js";

const umk = { seed: new Uint8Array(32).fill(42) };
const id = "00112233445566778899aabbccddeeff";
const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");

describe("Vault owner derivation v3", () => {
  it("matches the fixed synthetic derivation vector", () => {
    const key = deriveVaultOwnerHybridKeyV3(umk, id, 0);
    expect(hex(key.secretKey)).toBe("03b23ac32ce62df0507bb520a023dd954a741ad76c726c93e42ebad21fd3ff671b7ca7a7bfbe1708ea5c43eb25546f9c887db8da6509b2492652242e109b9884");
    expect(hex(sha256(key.publicKey))).toBe("b2830383dd929428e6ef7e1e386a7670898d3d8b7fd8f8e3d67016b9c045eaa9");
  });

  it("separates Vaults, generations, and master keys", () => {
    const key = deriveVaultOwnerHybridKeyV3(umk, id, 0);
    for (const other of [
      deriveVaultOwnerHybridKeyV3(umk, "10112233445566778899aabbccddeeff", 0),
      deriveVaultOwnerHybridKeyV3(umk, id, 1),
      deriveVaultOwnerHybridKeyV3({ seed: new Uint8Array(32).fill(43) }, id, 0),
    ]) expect(hex(other.publicKey)).not.toBe(hex(key.publicKey));
    expect(hex(key.secretKey.subarray(0, 32))).not.toBe(hex(key.secretKey.subarray(32)));
  });

  it("rejects noncanonical identifiers, generations, and master keys", () => {
    for (const badId of ["", id.toUpperCase(), id + "00", "z".repeat(32)]) {
      expect(() => deriveVaultOwnerHybridKeyV3(umk, badId, 0)).toThrow();
    }
    for (const generation of [-1, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => deriveVaultOwnerHybridKeyV3(umk, id, generation)).toThrow();
    }
    expect(() => deriveVaultOwnerHybridKeyV3({ seed: new Uint8Array(31) }, id, 0)).toThrow();
  });
});
