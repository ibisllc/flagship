#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the per-server re-keys after an account-key change
 * (packages/protocol/src/serverRekey.ts): the SWK commitment, the lane carrier and its
 * canonical bytes, and an Ed25519-recipient seal made with fixed randomness that the box seed
 * opens. Read by packages/protocol/tests/serverRekey.test.ts, apps/web/tests/webappServerRekey.test.ts,
 * the Swift ServerRekeyVectorTests and the Kotlin ServerRekeyVectorsTest.
 *
 * Run:          npx tsx tools/server-rekey-vectors.ts
 * CI freshness: npx tsx tools/server-rekey-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ed } from "../packages/protocol/src/edSync.js";
import { canonicalCgkRekey, canonicalDiskRekey, canonicalSwkRekey } from "../packages/protocol/src/accountKeyRotation.js";
import { sealForRecipientWithRandomness } from "../packages/protocol/src/encryption.js";
import { diskRekeyKeyPlain, swkCommitHex, TAG_SWK_COMMIT } from "../packages/protocol/src/serverRekey.js";

const OUT = resolve(import.meta.dirname, "../packages/protocol/test-vectors/server-rekey/vectors.json");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);

const adminRootSeed = fill(32, 0x81);
const boxSeed = fill(32, 0x91);
const boxPub = ed.getPublicKey(boxSeed);
const oldSwk = fill(32, 0x11);
const newSwk = fill(32, 0x22);
const newCgk = fill(32, 0x33);
const newIrkSeed = fill(32, 0x71);
const diskKey = fill(64, 0x44);
const sealTo = (pt: Uint8Array, eph: number, nonce: number) =>
  hex(sealForRecipientWithRandomness(pt, ed25519.utils.toMontgomery(boxPub), fill(32, eph), fill(12, nonce)));

const cgkFields = { serverDomain: "home.alice.flagship.services", toEpoch: 1, sealedHex: sealTo(newCgk, 0xa1, 0xa2), issuedAt: 1795000000100 };
const swkFields = { serverDomain: "home.alice.flagship.services", toEpoch: 1, oldSwkCommitHex: swkCommitHex(oldSwk), sealedHex: sealTo(newSwk, 0xb1, 0xb2), issuedAt: 1795000000200 };
const diskPlain = diskRekeyKeyPlain("home.alice.flagship.services", 1, diskKey);
const diskFields = { serverDomain: "home.alice.flagship.services", toEpoch: 1, sealedHex: sealTo(diskPlain, 0xc1, 0xc2), issuedAt: 1795000000300 };
const diskCanonical = canonicalDiskRekey(diskFields);
const cgkCanonical = canonicalCgkRekey(cgkFields);
const swkCanonical = canonicalSwkRekey(swkFields);

const vectors = {
  about:
    "Per-server re-keys after an account-key change (packages/protocol/src/serverRekey.ts). swkCommit = SHA-256(UTF-8(`flagship/swk-commit/v1|`) || SWK). " +
    "Every port reproduces `swkCommit`, each carrier's `canonical` from its `rekey` fields and its admin-root `signatureHex` (deterministic Ed25519), " +
    "and the seal `sealedHex` from `seal` (fixed randomness, recipient = the box identity's X25519 form); the box opens it with `boxSeedHex`. " +
    "`parseCases` are carriers every port's parser must refuse. " +
    "`diskCarriers`: the disk's keyslot change (`disk-rekey`): `confirmHex` is the new account key's (`newIrkSeedHex`) signature over the same canonical bytes, " +
    "and the seal's plaintext is UTF-8 `flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<diskKeyHex>`.",
  tag: TAG_SWK_COMMIT,
  keys: { adminRootSeedHex: hex(adminRootSeed), adminRootPubHex: hex(ed.getPublicKey(adminRootSeed)), boxSeedHex: hex(boxSeed), boxPubHex: hex(boxPub), newIrkSeedHex: hex(newIrkSeed), newIrkPubHex: hex(ed.getPublicKey(newIrkSeed)) },
  swkCommit: [oldSwk, newSwk, fill(32, 0)].map((s) => ({ swkHex: hex(s), commitHex: swkCommitHex(s) })),
  carriers: [
    {
      carrier: { kind: "cgk-rekey", rekey: cgkFields, signatureHex: hex(ed.sign(cgkCanonical, adminRootSeed)) },
      canonical: utf8(cgkCanonical),
      seal: { plainHex: hex(newCgk), ephSeedHex: hex(fill(32, 0xa1)), nonceHex: hex(fill(12, 0xa2)) },
    },
    {
      carrier: { kind: "swk-rekey", rekey: swkFields, signatureHex: hex(ed.sign(swkCanonical, adminRootSeed)) },
      canonical: utf8(swkCanonical),
      oldSwkHex: hex(oldSwk),
      seal: { plainHex: hex(newSwk), ephSeedHex: hex(fill(32, 0xb1)), nonceHex: hex(fill(12, 0xb2)) },
    },
  ],
  diskCarriers: [
    {
      carrier: { kind: "disk-rekey", rekey: diskFields, signatureHex: hex(ed.sign(diskCanonical, adminRootSeed)), confirmHex: hex(ed.sign(diskCanonical, newIrkSeed)) },
      canonical: utf8(diskCanonical),
      diskKeyHex: hex(diskKey),
      seal: { plainHex: hex(diskPlain), plain: utf8(diskPlain), ephSeedHex: hex(fill(32, 0xc1)), nonceHex: hex(fill(12, 0xc2)) },
    },
  ],
  parseCases: [
    { name: "disk without confirmation", carrier: { kind: "disk-rekey", rekey: diskFields, signatureHex: "00".repeat(64) } },
    { name: "unknown kind", carrier: { kind: "luks-rekey", rekey: cgkFields, signatureHex: "00".repeat(64) } },
    { name: "epoch zero", carrier: { kind: "cgk-rekey", rekey: { ...cgkFields, toEpoch: 0 }, signatureHex: "00".repeat(64) } },
    { name: "short signature", carrier: { kind: "cgk-rekey", rekey: cgkFields, signatureHex: "00".repeat(63) } },
    { name: "swk without commit", carrier: { kind: "swk-rekey", rekey: { ...swkFields, oldSwkCommitHex: undefined }, signatureHex: "00".repeat(64) } },
    { name: "odd sealed hex", carrier: { kind: "cgk-rekey", rekey: { ...cgkFields, sealedHex: "abc" }, signatureHex: "00".repeat(64) } },
  ],
};

const text = `${JSON.stringify(vectors, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error("server-rekey vectors are stale: run npx tsx tools/server-rekey-vectors.ts");
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
