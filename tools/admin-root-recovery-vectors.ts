#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for recovering the admin key after the device that held it is lost
 * (packages/protocol/src/adminRootRecovery.ts): the request, veto, cancel and release statements with their
 * signatures, the escrow wrap of the admin root under the passkey's PRF output, and statements every builder must
 * refuse. Read by packages/protocol/tests/adminRootRecovery.test.ts, the webapp, the Swift AdminRootRecoveryVectorTests
 * and the Kotlin AdminRootRecoveryVectorsTest.
 *
 * Run:          npx tsx tools/admin-root-recovery-vectors.ts
 * CI freshness: npx tsx tools/admin-root-recovery-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ed } from "../packages/protocol/src/edSync.js";
import {
  canonicalAdminRootRecoveryCancel,
  canonicalAdminRootRecoveryRelease,
  canonicalAdminRootRecoveryRequest,
  canonicalAdminRootRecoveryVeto,
} from "../packages/protocol/src/adminRootRecovery.js";

const OUT = resolve(import.meta.dirname, "../packages/protocol/test-vectors/admin-root-recovery/vectors.json");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);

const requestSeed = fill(32, 0x61);
const adminRootSeed = fill(32, 0x62);
const vetoerSeed = fill(32, 0x63);
const requestPubHex = hex(ed.getPublicKey(requestSeed));
const adminRootPubHex = hex(ed.getPublicKey(adminRootSeed));
const vetoerPubHex = hex(ed.getPublicKey(vetoerSeed));
const username = "alice";

const request = { username, requestPubHex, adminRootPubHex, issuedAt: 1_800_000_000_000 };
const veto = { username, requestPubHex, initiatedAt: 1_800_000_000_000, completesAt: 1_800_259_200_000, vetoerPubHex, issuedAt: 1_800_000_600_000 };
const cancel = { username, requestPubHex, issuedAt: 1_800_000_700_000 };
const release = { username, requestPubHex, initiatedAt: 1_800_000_000_000, issuedAt: 1_800_259_300_000 };

const statement = (name: string, fields: object, bytes: Uint8Array, seed: Uint8Array) => ({
  name,
  fields,
  canonical: utf8(bytes),
  signerSeedHex: hex(seed),
  signature: hex(ed.sign(bytes, seed)),
});

// The escrow wrap the clients already write (AdminRootEscrow): AES-256-GCM under HKDF-SHA256(prf, salt), nonce‖ct‖tag.
const prfSecret = fill(32, 0x64);
const nonce = fill(12, 0x65);
const wrapKey = hkdf(sha256, prfSecret, new TextEncoder().encode("flagship/recovery-admin-root-wrap/v1"), new Uint8Array(0), 32);
const sealed = gcm(wrapKey, nonce).encrypt(adminRootSeed);
const wrapped = Buffer.concat([Buffer.from(nonce), Buffer.from(sealed)]).toString("base64");

const vectors = {
  description: "flagship/admin-root-recovery/v1 and its veto, cancel and release (docs/account-key-rotation.md)",
  statements: [
    statement("request", request, canonicalAdminRootRecoveryRequest(request), requestSeed),
    statement("veto", veto, canonicalAdminRootRecoveryVeto(veto), vetoerSeed),
    statement("cancel", cancel, canonicalAdminRootRecoveryCancel(cancel), requestSeed),
    statement("release", release, canonicalAdminRootRecoveryRelease(release), requestSeed),
  ],
  escrow: {
    prfSecretHex: hex(prfSecret),
    wrapKeyHex: hex(wrapKey),
    adminRootSeedHex: hex(adminRootSeed),
    adminRootPubHex,
    wrappedAdminRoot: wrapped,
  },
  refuse: [
    { kind: "request", name: "upper-case username", fields: { ...request, username: "Alice" } },
    { kind: "request", name: "separator in the username", fields: { ...request, username: "al|ice" } },
    { kind: "request", name: "short request key", fields: { ...request, requestPubHex: requestPubHex.slice(2) } },
    { kind: "request", name: "upper-case admin root", fields: { ...request, adminRootPubHex: adminRootPubHex.toUpperCase() } },
    { kind: "veto", name: "negative time", fields: { ...veto, completesAt: -1 } },
    { kind: "release", name: "fractional time", fields: { ...release, issuedAt: 1.5 } },
  ],
};

const text = `${JSON.stringify(vectors, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error(`${OUT} is stale: run npx tsx tools/admin-root-recovery-vectors.ts`);
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
