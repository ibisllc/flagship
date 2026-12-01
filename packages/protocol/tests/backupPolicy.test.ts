import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  backupPolicyCanonicalBytes,
  backupPolicyOrderFor,
  parseBackupPolicy,
  signBackupPolicy,
  verifyBackupPolicy,
  type BackupPolicyOrder,
} from "../src/backupPolicy.js";
import { hex } from "../src/canonicalBase.js";
import { deriveIRK } from "../src/keys.js";

const V = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../test-vectors/backup-policy/vectors.json"), "utf8"),
) as { umkSeedHex: string; pub: string; cases: Array<BackupPolicyOrder & { canonical: string; signature: string }>; invalid: BackupPolicyOrder[];
  casesV2: Array<BackupPolicyOrder & { canonical: string; signature: string }>;
  invalidV2: BackupPolicyOrder[];
};
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const irk = deriveIRK({ seed: fromHex(V.umkSeedHex) });

describe("backup-policy vectors (test-vectors/backup-policy/vectors.json)", () => {
  it("signs with the IRK derived from the fixture seed", () => {
    expect(hex(irk.publicKey)).toBe(V.pub);
  });
  it.each(V.cases.map((c, i) => [i, c] as const))("case #%i", (_i, c) => {
    const o = { serverDomain: c.serverDomain, policy: c.policy, phoneReserveBytes: c.phoneReserveBytes, issuedAt: c.issuedAt };
    expect(new TextDecoder().decode(backupPolicyCanonicalBytes(o))).toBe(c.canonical);
    expect(hex(signBackupPolicy(o, irk))).toBe(c.signature);
    expect(verifyBackupPolicy(o, fromHex(c.signature), irk.publicKey)).toBe(true);
    expect(verifyBackupPolicy({ ...o, issuedAt: o.issuedAt + 1 }, fromHex(c.signature), irk.publicKey)).toBe(false);
    expect(parseBackupPolicy(o)).toEqual(o);
  });
  it.each(V.invalid.map((c, i) => [i, c] as const))("refuses invalid #%i", (_i, c) => {
    expect(parseBackupPolicy(c)).toBeNull();
    expect(() => backupPolicyCanonicalBytes(c)).toThrow();
  });
});

describe("backup-policy v2 vectors", () => {
  it.each(V.casesV2.map((c, i) => [i, c] as const))("case #%i", (_i, c) => {
    const o: BackupPolicyOrder = { serverDomain: c.serverDomain, policy: c.policy, phoneReserveBytes: c.phoneReserveBytes, issuedAt: c.issuedAt, v: 2, vault: c.vault! };
    expect(new TextDecoder().decode(backupPolicyCanonicalBytes(o))).toBe(c.canonical);
    expect(hex(signBackupPolicy(o, irk))).toBe(c.signature);
    expect(verifyBackupPolicy(o, fromHex(c.signature), irk.publicKey)).toBe(true);
    expect(verifyBackupPolicy({ ...o, vault: !o.vault }, fromHex(c.signature), irk.publicKey)).toBe(false);
    expect(parseBackupPolicy(o)).toEqual(o);
  });
  it.each(V.invalidV2.map((c, i) => [i, c] as const))("refuses invalid #%i", (_i, c) => {
    expect(parseBackupPolicy(c)).toBeNull();
  });
  it("signs v1 when v1 can say it", () => {
    const base = { serverDomain: "a.b.flagship.services", phoneReserveBytes: 0, issuedAt: 5 };
    expect(backupPolicyOrderFor({ ...base, policy: "peer", vault: false })).toEqual({ ...base, policy: "peer" });
    expect(backupPolicyOrderFor({ ...base, policy: "peer", vault: true })).toEqual({ ...base, policy: "peer", v: 2, vault: true });
    expect(backupPolicyOrderFor({ ...base, policy: "cluster", vault: false })).toEqual({ ...base, policy: "cluster", v: 2, vault: false });
  });
});
