import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  accountIrkHybridKey,
  deriveAccountIrkMldsaSeed,
  deriveIrkSeedInScheme,
  ed,
  mldsa65PublicKey,
  signAccountIrkBinding,
  verifyPqKeyBinding,
} from "../src/index.js";

// packages/protocol/test-vectors/account-irk-pq/vectors.json (pq-suites.md §25).
const ROOT = resolve(import.meta.dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/account-irk-pq/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");

describe("account key ML-DSA half (Q-B1-1 (c))", () => {
  it("vectors are fresh", () => {
    execFileSync("npx", ["tsx", resolve(ROOT, "tools/account-irk-pq-vectors.ts"), "--check"], { cwd: ROOT });
  });

  it("derives the vectors' seeds and keys", () => {
    for (const c of V.derivation) {
      expect(hex(deriveAccountIrkMldsaSeed(b(c.irkSeedHex)))).toBe(c.mldsaSeedHex);
      expect(hex(mldsa65PublicKey(b(c.mldsaSeedHex)))).toBe(c.mldsaPubHex);
      expect(hex(accountIrkHybridKey(b(c.irkSeedHex)).publicKey)).toBe(c.irkPubHex + c.mldsaPubHex);
    }
    for (const c of V.chain.cases) {
      const irk = deriveIrkSeedInScheme(b(V.chain.umkHex), c.scheme, c.version);
      expect(hex(irk)).toBe(c.irkSeedHex);
      expect(hex(deriveAccountIrkMldsaSeed(irk))).toBe(c.mldsaSeedHex);
    }
  });

  it("gives each IRK its own ML-DSA key (a new IRK version or account root changes it)", () => {
    const umk = b(V.chain.umkHex);
    const v1 = deriveAccountIrkMldsaSeed(deriveIrkSeedInScheme(umk, "web", 1));
    const v2 = deriveAccountIrkMldsaSeed(deriveIrkSeedInScheme(umk, "web", 2));
    expect(hex(v1)).not.toBe(hex(v2));
    expect(() => deriveAccountIrkMldsaSeed(new Uint8Array(31))).toThrow();
  });

  it("signs a binding that verifies under the IRK, byte for byte with the vector", () => {
    const w = signAccountIrkBinding({ username: V.binding.username, irkSeed: b(V.binding.irkSeedHex), issuedAt: V.binding.issuedAt, deterministic: true });
    expect(w).toEqual(V.binding.wire);
    const pub = hex(ed.getPublicKey(b(V.binding.irkSeedHex)));
    expect(verifyPqKeyBinding(w, { role: "account-irk", subjectId: "alice", ed25519PubHex: pub, now: V.binding.issuedAt }).mldsaPubHex).toBe(V.derivation[0].mldsaPubHex);
  });
});
