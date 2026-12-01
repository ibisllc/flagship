// Cluster backup and Flagship Vault in the webapp (docs/plans-and-backup-offer.md §10): the v2 policy order and the
// vault's ids, keys and signed bytes against the shared vectors, and the status lines.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
// @ts-expect-error JS module
import * as policy from "../public/webapp/lib/backupPolicy.js";
// @ts-expect-error JS module
import * as vault from "../public/webapp/lib/vault.js";
// @ts-expect-error JS module
import { signWithIrk } from "../public/webapp/keystore.js";
// @ts-expect-error JS module
import { DEFAULT_PAYMENTS_CONFIG, vaultUnitsPerMonth } from "../public/webapp/lib/vouchers.js";

const here = dirname(fileURLToPath(import.meta.url));
const read = (path: string) => JSON.parse(readFileSync(join(here, "../../..", path), "utf8"));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const P = read("packages/protocol/test-vectors/backup-policy/vectors.json") as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V = read("packages/protocol/test-vectors/vault/vectors.json") as any;
const seed = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const td = new TextDecoder();

describe("backup-policy v2 in the webapp", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  it.each(P.casesV2.map((c: any, i: number) => [i, c] as const))("case #%i", async (_i, c: any) => {
    const o = { serverDomain: c.serverDomain, policy: c.policy, phoneReserveBytes: c.phoneReserveBytes, issuedAt: c.issuedAt, v: 2, vault: c.vault };
    expect(td.decode(policy.backupPolicyCanonicalBytes(o))).toBe(c.canonical);
    expect(hex(await signWithIrk(seed(P.umkSeedHex), policy.backupPolicyCanonicalBytes(o)))).toBe(c.signature);
  });
  it("signs v1 when v1 can say it", () => {
    expect(policy.policyOrder({ serverDomain: "a.b", policy: "none", issuedAt: 1 })).toEqual({ serverDomain: "a.b", policy: "none", phoneReserveBytes: 0, issuedAt: 1 });
    expect(policy.policyOrder({ serverDomain: "a.b", policy: "cluster", issuedAt: 1 })).toMatchObject({ v: 2, vault: false });
    expect(policy.policyOrder({ serverDomain: "a.b", policy: "none", vault: true, issuedAt: 1 })).toMatchObject({ v: 2, vault: true });
    expect(() => policy.backupPolicyCanonicalBytes({ serverDomain: "a.b", policy: "cluster", phoneReserveBytes: 0, issuedAt: 1 })).toThrow();
  });
  it("words cluster and vault status", () => {
    expect(policy.clusterLines({ state: "ok", holder: "home2.harry.flagship.services", held: [{ bytes: 1024 ** 3 }] })).toEqual([
      "Protected",
      "Copy kept on home2",
      "Keeps a copy of 1 other server (1.0 GB)",
    ]);
    expect(policy.vaultLines({ state: "full", remote: { capacityBytes: 50 * 1024 ** 3, usedBytes: 0, state: "active" } })[0]).toMatch(/vault is full/);
  });
});

describe("vault in the webapp (shared vectors)", () => {
  it("derives the vault id, owner key and slots", async () => {
    const k = await vault.vaultKeys(seed(V.umkSeedHex), V.slots[0].serverDomain);
    expect(k.vaultId).toBe(V.vaultId);
    expect(k.ownerPub).toBe(V.ownerPub);
    expect(k.slot).toBe(V.slots[0].slot);
    expect(await vault.vaultSlot(seed(V.umkSeedHex), V.slots[1].serverDomain)).toBe(V.slots[1].slot);
  });
  it("builds the signed bytes", () => {
    expect(td.decode(vault.vaultOpenCanonical(V.open))).toBe(V.open.canonical);
    expect(td.decode(vault.vaultWriterCanonical(V.writer))).toBe(V.writer.canonical);
    for (const r of V.requests) expect(td.decode(vault.vaultRequestCanonical(r))).toBe(r.canonical);
    expect(vault.vaultPartsDigest(V.partsDigest.etags)).toBe(V.partsDigest.digest);
  });
  it("signs owner requests as the vectors do", async () => {
    const k = await vault.vaultKeys(seed(V.umkSeedHex));
    let sent: any = null;
    const owner = V.requests.find((r: any) => r.by === "owner" && r.op === "list");
    await vault.ownerRequest(k, "list", {}, {
      now: () => owner.issuedAt,
      apex: "https://x",
      fetch: async (_u: string, init: any) => {
        sent = JSON.parse(init.body);
        return new Response(JSON.stringify({ objects: [] }));
      },
    });
    expect(sent.signature).toBe(owner.signature);
  });
  it("prices blocks like the protocol", () => {
    for (const p of V.pricing) expect(vaultUnitsPerMonth(DEFAULT_PAYMENTS_CONFIG, p.blocks)).toBe(p.unitsPerMonth);
  });
});
