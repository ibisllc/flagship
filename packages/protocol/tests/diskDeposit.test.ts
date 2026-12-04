import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  accountKemKeyIdHex,
  buildDiskDepositMigration,
  canonicalAccountKemBinding,
  canonicalLuksDepositHybrid,
  checkHybridDeposit,
  deriveAccountKemSeed,
  ed,
  isHybridDeposit,
  openDiskDeposit,
  sealDiskDeposit,
  verifyAccountKemBinding,
  verifyLuksDepositHybrid,
} from "../src/index.js";

// packages/protocol/test-vectors/disk-deposit/vectors.json (pq-suites.md §24).
const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/disk-deposit/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");

describe("disk deposit (diskDeposit.ts)", () => {
  it("the file is what the generator writes", () => {
    execFileSync("npx", ["tsx", resolve(ROOT, "tools/disk-deposit-vectors.ts"), "--check"], { cwd: ROOT });
  });

  it("derives the account receive key and verifies its IRK binding", () => {
    expect(hex(deriveAccountKemSeed(b(V.umkHex)))).toBe(V.accountKem.seedHex);
    expect(accountKemKeyIdHex(b(V.accountKem.pubHex))).toBe(V.accountKem.keyIdHex);
    expect(new TextDecoder().decode(canonicalAccountKemBinding(V.binding.wire))).toBe(V.binding.canonical);
    expect(hex(verifyAccountKemBinding(V.binding.wire, { username: V.username, irkPubHex: V.irkPubHex }))).toBe(V.accountKem.pubHex);
    for (const r of V.bindingRefusals) {
      expect(() => verifyAccountKemBinding(r.wire ?? V.binding.wire, { username: r.username ?? V.username, irkPubHex: r.irkPubHex ?? V.irkPubHex }), r.name).toThrow(r.code);
    }
  });

  it("seals the deposit byte for byte, opens it, and refuses the refusals", () => {
    const d = V.deposit;
    const sealed = sealDiskDeposit({ accountKemPub: b(V.accountKem.pubHex), serverDomain: V.serverDomain, diskKey: b(d.diskKeyHex), issuedAt: d.issuedAt, eseed: b(d.eseedHex) });
    expect(hex(sealed)).toBe(d.sealedHex);
    expect(isHybridDeposit(sealed)).toBe(true);
    checkHybridDeposit(sealed);
    expect(hex(openDiskDeposit({ umkSeed: b(V.umkHex), serverDomain: V.serverDomain, sealed }))).toBe(d.diskKeyHex);
    for (const r of V.depositRefusals) expect(() => checkHybridDeposit(b(r.sealedHex)), r.name).toThrow(r.code);
    for (const r of V.openRefusals) {
      expect(() => openDiskDeposit({ umkSeed: b(r.umkHex ?? V.umkHex), serverDomain: r.serverDomain ?? V.serverDomain, sealed }), r.name).toThrow(r.code);
    }
    expect(isHybridDeposit(b(V.migration.classicalHex))).toBe(false);
  });

  it("migrates the classical copy under the IRK's consent", () => {
    const m = V.migration;
    expect(new TextDecoder().decode(canonicalLuksDepositHybrid(m.statement))).toBe(m.canonical);
    expect(verifyLuksDepositHybrid(m.statement, m.signatureHex, V.irkPubHex)).toBe(true);
    const built = buildDiskDepositMigration({
      serverDomain: V.serverDomain, diskKey: b(V.deposit.diskKeyHex), classicalSealed: b(m.classicalHex), umkSeed: b(V.umkHex), issuedAt: 9,
      irkSign: (msg) => ed.sign(msg, b(V.irkSeedHex)),
    });
    expect(built.migration.replacesDigestHex).toBe(m.statement.replacesDigestHex);
    expect(verifyLuksDepositHybrid(built.migration, built.signatureHex, V.irkPubHex)).toBe(true);
    expect(hex(openDiskDeposit({ umkSeed: b(V.umkHex), serverDomain: V.serverDomain, sealed: b(built.sealedKey) }))).toBe(V.deposit.diskKeyHex);
  });
});
