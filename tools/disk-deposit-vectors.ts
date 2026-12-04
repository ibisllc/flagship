#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the disk deposit (packages/protocol/src/diskDeposit.ts, pq-suites.md §24, 0.5 gate B-12):
 * the account receive key derived from the account root, its IRK binding, the hybrid deposit, the migration of a
 * classical copy, and the refusals. The TypeScript port GENERATES them (fixed seeds and X-Wing randomness);
 * the installer helper, `.com`, the box, the webapp, Swift and Kotlin check them.
 *
 * Run:          npx tsx tools/disk-deposit-vectors.ts
 * CI freshness: npx tsx tools/disk-deposit-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { sha256 } from "@noble/hashes/sha256";
import {
  PURPOSE_LUKS_DEPOSIT_V2,
  accountKemKeyIdHex,
  accountKemPublicKey,
  canonicalAccountKemBinding,
  canonicalLuksDepositHybrid,
  checkHybridDeposit,
  deriveAccountKemSeed,
  openDiskDeposit,
  sealDiskDeposit,
  signAccountKemBinding,
  verifyAccountKemBinding,
  verifyLuksDepositHybrid,
} from "../packages/protocol/src/diskDeposit.js";
import { ed } from "../packages/protocol/src/edSync.js";
import { sealForRecipientWithRandomness } from "../packages/protocol/src/encryption.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hybridSealWithRandomness } from "../packages/protocol/src/pqHybrid.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/disk-deposit/vectors.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fill = (v: number, n = 32): Uint8Array => new Uint8Array(n).fill(v);
const eseed = (v: number): Uint8Array => Uint8Array.from({ length: 64 }, (_, i) => (v + i * 11) & 0xff);

const USER = "alice";
const DOMAIN = "home.alice.flagship.services";
const NOW = 1_764_806_400_000;
const umk = fill(0x51);
const irkSeed = fill(0x52);
const irkPubHex = hex(ed.getPublicKey(irkSeed));
const diskKey = fill(0x53, 64);

const binding = signAccountKemBinding({ username: USER, umkSeed: umk, irkPubHex, issuedAt: NOW, irkSign: (m) => ed.sign(m, irkSeed) });
const kemPub = verifyAccountKemBinding(binding, { username: USER, irkPubHex });
const deposit = sealDiskDeposit({ accountKemPub: kemPub, serverDomain: DOMAIN, diskKey, issuedAt: NOW, eseed: eseed(1) });
if (hex(openDiskDeposit({ umkSeed: umk, serverDomain: DOMAIN, sealed: deposit })) !== hex(diskKey)) throw new Error("round trip");
checkHybridDeposit(deposit);

const code = (f: () => unknown): string => {
  try {
    f();
    return "accepted";
  } catch (e) {
    return (e as { code?: string }).code ?? (e as Error).message;
  }
};
const otherIrk = hex(ed.getPublicKey(fill(0x54)));
const tampered = { ...binding, issuedAt: binding.issuedAt + 1 };
const bindingRefusals = [
  { name: "another account key", irkPubHex: otherIrk, code: code(() => verifyAccountKemBinding(binding, { username: USER, irkPubHex: otherIrk })) },
  { name: "another account", username: "bob", code: code(() => verifyAccountKemBinding(binding, { username: "bob", irkPubHex })) },
  { name: "a field changed under the signature", wire: tampered, code: code(() => verifyAccountKemBinding(tampered, { username: USER, irkPubHex })) },
];
for (const r of bindingRefusals) if (r.code === "accepted") throw new Error(`accepted ${r.name}`);

const classical = sealForRecipientWithRandomness(diskKey, ed25519.utils.toMontgomery(ed.getPublicKey(irkSeed)), fill(0x56), fill(0x57, 12));
const wrongPurpose = hybridSealWithRandomness(kemPub, { purpose: "flagship/swk-delivery/v2", senderKeyId: new Uint8Array(32), issuedAt: NOW }, [new TextEncoder().encode(DOMAIN)], diskKey, eseed(2));
const depositRefusals = [
  { name: "the classical (X25519) copy", sealedHex: hex(classical), code: code(() => checkHybridDeposit(classical)) },
  { name: "a hybrid seal of another purpose", sealedHex: hex(wrongPurpose), code: code(() => checkHybridDeposit(wrongPurpose)) },
];
const openRefusals = [
  { name: "opened for another server", serverDomain: "work.alice.flagship.services", code: code(() => openDiskDeposit({ umkSeed: umk, serverDomain: "work.alice.flagship.services", sealed: deposit })) },
  { name: "opened with another account root", umkHex: hex(fill(0x55)), code: code(() => openDiskDeposit({ umkSeed: fill(0x55), serverDomain: DOMAIN, sealed: deposit })) },
];
for (const r of [...depositRefusals, ...openRefusals]) if (r.code === "accepted") throw new Error(`accepted ${r.name}`);

// The migration of the classical copy: a deterministic re-seal for the vectors, then the IRK's consent.
const resealed = sealDiskDeposit({ accountKemPub: accountKemPublicKey(umk), serverDomain: DOMAIN, diskKey, issuedAt: NOW, eseed: eseed(3) });
const migration = { serverDomain: DOMAIN, sealedKeyDigestHex: hex(sha256(resealed)), replacesDigestHex: hex(sha256(classical)), issuedAt: NOW };
const migrationSig = hex(ed.sign(canonicalLuksDepositHybrid(migration), irkSeed));
if (!verifyLuksDepositHybrid(migration, migrationSig, irkPubHex)) throw new Error("migration signature");

const out = {
  note: "Disk deposit (pq-suites.md §24), generated by tools/disk-deposit-vectors.ts. Deterministic: fixed seeds and X-Wing randomness; Ed25519 is deterministic.",
  username: USER,
  serverDomain: DOMAIN,
  umkHex: hex(umk),
  irkSeedHex: hex(irkSeed),
  irkPubHex,
  accountKem: { seedHex: hex(deriveAccountKemSeed(umk)), pubHex: hex(kemPub), keyIdHex: accountKemKeyIdHex(kemPub) },
  binding: { canonical: new TextDecoder().decode(canonicalAccountKemBinding(binding)), wire: binding },
  bindingRefusals,
  deposit: { purpose: PURPOSE_LUKS_DEPOSIT_V2, diskKeyHex: hex(diskKey), issuedAt: NOW, eseedHex: hex(eseed(1)), sealedHex: hex(deposit) },
  depositRefusals,
  openRefusals,
  migration: {
    classicalHex: hex(classical),
    resealEseedHex: hex(eseed(3)),
    resealedHex: hex(resealed),
    statement: migration,
    canonical: new TextDecoder().decode(canonicalLuksDepositHybrid(migration)),
    signatureHex: migrationSig,
  },
};

const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  let cur = "";
  try {
    cur = readFileSync(OUT, "utf8");
  } catch {
    // absent
  }
  if (cur !== text) {
    console.error("packages/protocol/test-vectors/disk-deposit/vectors.json is stale; rerun npx tsx tools/disk-deposit-vectors.ts");
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
