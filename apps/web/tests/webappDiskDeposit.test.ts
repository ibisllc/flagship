/** The webapp's port of the disk deposit (lib/diskDeposit.js) against packages/protocol/test-vectors/disk-deposit. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { openSealedFromEd25519Recipient, verifyLuksDepositHybrid } from "@flagship/protocol";
import {
  accountKemKeyIdHex,
  accountKemPublicKey,
  canonicalAccountKemBinding,
  deriveAccountKemSeed,
  ensureAccountKem,
  isHybridDeposit,
  migrateClassicalCopy,
  openDiskDeposit,
  openDiskKeyCopy,
  sealDiskDeposit,
  signAccountKemBinding,
} from "../public/webapp/lib/diskDeposit.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/disk-deposit/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const irkSign = async (m: Uint8Array) => ed25519.sign(m, b(V.irkSeedHex));

describe("webapp disk deposit vectors", () => {
  it("derives the account receive key and signs its binding byte for byte", async () => {
    expect(hex(await deriveAccountKemSeed(b(V.umkHex)))).toBe(V.accountKem.seedHex);
    expect(hex(await accountKemPublicKey(b(V.umkHex)))).toBe(V.accountKem.pubHex);
    expect(accountKemKeyIdHex(b(V.accountKem.pubHex))).toBe(V.accountKem.keyIdHex);
    expect(new TextDecoder().decode(canonicalAccountKemBinding(V.binding.wire))).toBe(V.binding.canonical);
    const wire = await signAccountKemBinding({ username: V.username, umkSeed: b(V.umkHex), irkPubHex: V.irkPubHex, issuedAt: V.binding.wire.issuedAt, irkSign });
    expect(wire).toEqual(V.binding.wire);
  });

  it("seals and opens the deposit, and opens a classical copy only through the migration read", async () => {
    const d = V.deposit;
    const sealed = sealDiskDeposit({ accountKemPub: b(V.accountKem.pubHex), serverDomain: V.serverDomain, diskKey: b(d.diskKeyHex), issuedAt: d.issuedAt, eseed: b(d.eseedHex) });
    expect(hex(sealed)).toBe(d.sealedHex);
    expect(hex(await openDiskDeposit({ umkSeed: b(V.umkHex), serverDomain: V.serverDomain, sealed }))).toBe(d.diskKeyHex);
    expect(isHybridDeposit(b(V.migration.classicalHex))).toBe(false);
    const hybrid = await openDiskKeyCopy({ serverDomain: V.serverDomain, sealed, umkSeeds: [new Uint8Array(32), b(V.umkHex)] });
    expect(hybrid.classical).toBe(false);
    await expect(openDiskKeyCopy({ serverDomain: V.serverDomain, sealed: b(V.migration.classicalHex), umkSeeds: [b(V.umkHex)] })).rejects.toThrow();
    const classical = await openDiskKeyCopy({
      serverDomain: V.serverDomain, sealed: b(V.migration.classicalHex), umkSeeds: [b(V.umkHex)],
      openClassical: async (blob: Uint8Array) => openSealedFromEd25519Recipient(blob, b(V.irkSeedHex)),
    });
    expect(classical.classical).toBe(true);
    expect(hex(classical.diskKey)).toBe(d.diskKeyHex);
  });

  it("moves a classical copy under the account key's consent, and publishes the receive key once", async () => {
    let posted: { migration: { replacesDigestHex: string }; signatureHex: string; sealedKey: string } | null = null;
    const f = (async (_url: string, init?: RequestInit) => {
      posted = JSON.parse(String(init!.body));
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;
    expect(await migrateClassicalCopy({
      serverDomain: V.serverDomain, diskKey: b(V.deposit.diskKeyHex), classicalSealed: b(V.migration.classicalHex), umkSeed: b(V.umkHex),
      irkSign, comBase: "https://com", fetch: f,
    })).toBe(true);
    expect(posted!.migration.replacesDigestHex).toBe(V.migration.statement.replacesDigestHex);
    expect(verifyLuksDepositHybrid(posted!.migration as never, posted!.signatureHex, V.irkPubHex)).toBe(true);
    expect(hex(await openDiskDeposit({ umkSeed: b(V.umkHex), serverDomain: V.serverDomain, sealed: b(posted!.sealedKey) }))).toBe(V.deposit.diskKeyHex);

    const calls: string[] = [];
    let stored: unknown = null;
    const com = (async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (init?.method === "PUT") {
        stored = JSON.parse(String(init.body));
        return new Response("{}", { status: 200 });
      }
      return stored ? new Response(JSON.stringify(stored), { status: 200 }) : new Response("{}", { status: 404 });
    }) as unknown as typeof fetch;
    const args = { username: V.username, umkSeed: b(V.umkHex), irkPubHex: V.irkPubHex, irkSign, comBase: "https://com", fetch: com };
    expect(await ensureAccountKem(args)).toBe("published");
    expect(await ensureAccountKem(args)).toBe("ok");
    expect(calls.filter((c) => c.startsWith("PUT"))).toHaveLength(1);
  });
});
