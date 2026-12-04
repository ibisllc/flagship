#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the box's receive key (packages/protocol/src/boxKem.ts, pq-suites.md §23,
 * 0.5 gate B-11): the STK's hybrid binding of the X-Wing key, and the seals to it (first SWK / CGK
 * delivery, SWK / CGK re-keys, the disk passphrase for a keyslot change). The TypeScript port
 * GENERATES them (fixed seeds, fixed encapsulation randomness, ML-DSA rnd = 0); TS keyd, Rust keyd,
 * the webapp, Swift and Kotlin check them.
 *
 * Run:          npx tsx tools/box-kem-vectors.ts
 * CI freshness: npx tsx tools/box-kem-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  BoxKemError,
  PURPOSE_CGK_DELIVERY_V2,
  PURPOSE_CGK_REKEY_SEAL,
  PURPOSE_DISK_REKEY_SEAL,
  PURPOSE_SWK_DELIVERY_V2,
  PURPOSE_SWK_REKEY_SEAL,
  TAG_BOX_KEM_BINDING,
  boxKemKeyIdHex,
  canonicalBoxKemBinding,
  openAtBox,
  sealToBox,
  signBoxKemBinding,
  verifyBoxKemBinding,
  type BoxSealPurpose,
} from "../packages/protocol/src/boxKem.js";
import { hybridSealKeygen, hybridSign, hybridSigKeygen } from "../packages/protocol/src/pqHybrid.js";
import { signPqKeyBinding, verifyPqKeyBinding } from "../packages/protocol/src/pqTrust.js";
import { buildSwkDelivery, swkDeliveryToCarrierHex } from "../packages/protocol/src/swkDelivery.js";
import { ed } from "../packages/protocol/src/edSync.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/box-kem/vectors.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fill = (v: number, n = 32): Uint8Array => new Uint8Array(n).fill(v);
const eseed = (v: number): Uint8Array => Uint8Array.from({ length: 64 }, (_, i) => (v + i * 13) & 0xff);

const DOMAIN = "home.alice.flagship.services";
const NOW = 1_764_806_400_000;
const stkSeed = fill(0x11);
const stkMldsaSeed = fill(0x12);
const kemSeed = fill(0x13);
const stkPubHex = hex(ed.getPublicKey(stkSeed));
const stkHybridSk = new Uint8Array([...stkSeed, ...stkMldsaSeed]);
const stkHybridPub = hybridSigKeygen(stkSeed, stkMldsaSeed).publicKey;
const stkSign = (m: Uint8Array, purpose: string) => hybridSign(stkHybridSk, purpose, m, { deterministic: true });

const stkBindingWire = signPqKeyBinding(
  { role: "box-stk", subjectId: DOMAIN, ed25519PubHex: stkPubHex, mldsaPubHex: hex(stkHybridPub.subarray(32)), issuedAt: NOW },
  (m) => stkSign(m, "flagship/pq-key-binding/v1"),
);
const stkBinding = verifyPqKeyBinding(stkBindingWire, { role: "box-stk", subjectId: DOMAIN, ed25519PubHex: stkPubHex, now: NOW });
const kemPub = hybridSealKeygen(kemSeed).publicKey;
const statement = { serverDomain: DOMAIN, stkPubHex, kemPubHex: hex(kemPub), issuedAt: NOW };
const kemWire = signBoxKemBinding(statement, (m) => stkSign(m, TAG_BOX_KEM_BINDING));
if (hex(verifyBoxKemBinding(kemWire, { serverDomain: DOMAIN, stkBinding })) !== hex(kemPub)) throw new Error("binding does not verify");

const code = (f: () => unknown): string => {
  try {
    f();
    return "accepted";
  } catch (e) {
    return (e as { code?: string }).code ?? (e as Error).message;
  }
};

// Another key and another server's binding for the refusals.
const otherStk = fill(0x21);
const otherBinding = verifyPqKeyBinding(
  signPqKeyBinding(
    { role: "box-stk", subjectId: DOMAIN, ed25519PubHex: hex(ed.getPublicKey(otherStk)), mldsaPubHex: hex(hybridSigKeygen(otherStk, fill(0x22)).publicKey.subarray(32)), issuedAt: NOW },
    (m) => hybridSign(new Uint8Array([...otherStk, ...fill(0x22)]), "flagship/pq-key-binding/v1", m, { deterministic: true }),
  ),
  { role: "box-stk", subjectId: DOMAIN, ed25519PubHex: hex(ed.getPublicKey(otherStk)), now: NOW },
);
const tamperedSig = { ...kemWire, signature: kemWire.signature.slice(0, -2) + (kemWire.signature.endsWith("00") ? "01" : "00") };
const bindingRefusals = [
  { name: "signed by another STK", wire: kemWire, useOtherStkBinding: true, code: code(() => verifyBoxKemBinding(kemWire, { serverDomain: DOMAIN, stkBinding: otherBinding })) },
  { name: "for another server", wire: kemWire, serverDomain: "work.alice.flagship.services", code: code(() => verifyBoxKemBinding(kemWire, { serverDomain: "work.alice.flagship.services", stkBinding })) },
  { name: "tampered signature", wire: tamperedSig, code: code(() => verifyBoxKemBinding(tamperedSig, { serverDomain: DOMAIN, stkBinding })) },
  { name: "another receive key under the same signature", wire: { ...kemWire, kemPubHex: hex(hybridSealKeygen(fill(0x14)).publicKey) }, code: code(() => verifyBoxKemBinding({ ...kemWire, kemPubHex: hex(hybridSealKeygen(fill(0x14)).publicKey) }, { serverDomain: DOMAIN, stkBinding })) },
  { name: "extra field", wire: { ...kemWire, extra: 1 }, code: code(() => verifyBoxKemBinding({ ...kemWire, extra: 1 }, { serverDomain: DOMAIN, stkBinding })) },
];
for (const r of bindingRefusals) if (r.code === "accepted") throw new Error(`accepted: ${r.name}`);

interface SealCase { name: string; purpose: BoxSealPurpose; toEpoch?: number; plaintextHex: string; issuedAt: number; eseedHex: string; sealedHex: string }
const seals: SealCase[] = [];
const addSeal = (name: string, purpose: BoxSealPurpose, plaintext: Uint8Array, e: number, toEpoch?: number) => {
  const sealed = sealToBox({ boxKemPub: kemPub, purpose, serverDomain: DOMAIN, ...(toEpoch !== undefined ? { toEpoch } : {}), plaintext, issuedAt: NOW, eseed: eseed(e) });
  const back = openAtBox({ kemSeed, purpose, serverDomain: DOMAIN, ...(toEpoch !== undefined ? { toEpoch } : {}), sealed });
  if (hex(back) !== hex(plaintext)) throw new Error(`round trip ${name}`);
  seals.push({ name, purpose, ...(toEpoch !== undefined ? { toEpoch } : {}), plaintextHex: hex(plaintext), issuedAt: NOW, eseedHex: hex(eseed(e)), sealedHex: hex(sealed) });
};
addSeal("first SWK", PURPOSE_SWK_DELIVERY_V2, fill(0x31), 1);
addSeal("first CGK", PURPOSE_CGK_DELIVERY_V2, fill(0x32), 2);
addSeal("SWK re-key", PURPOSE_SWK_REKEY_SEAL, fill(0x33), 3, 2);
addSeal("CGK re-key", PURPOSE_CGK_REKEY_SEAL, fill(0x34), 4, 2);
addSeal("disk passphrase", PURPOSE_DISK_REKEY_SEAL, new TextEncoder().encode(`flagship/disk-rekey-key/v1|${DOMAIN}|2|${"ab".repeat(64)}`), 5);

const first = seals[0]!;
const swkSealed = Uint8Array.from(Buffer.from(first.sealedHex, "hex"));
const flipped = Uint8Array.from(swkSealed);
flipped[flipped.length - 1]! ^= 1;
const sealRefusals = [
  { name: "SWK seal opened as a CGK", sealedHex: first.sealedHex, purpose: PURPOSE_CGK_DELIVERY_V2, code: code(() => openAtBox({ kemSeed, purpose: PURPOSE_CGK_DELIVERY_V2, serverDomain: DOMAIN, sealed: swkSealed })) },
  { name: "SWK seal opened for another server", sealedHex: first.sealedHex, purpose: PURPOSE_SWK_DELIVERY_V2, serverDomain: "work.alice.flagship.services", code: code(() => openAtBox({ kemSeed, purpose: PURPOSE_SWK_DELIVERY_V2, serverDomain: "work.alice.flagship.services", sealed: swkSealed })) },
  { name: "re-key opened for another epoch", sealedHex: seals[2]!.sealedHex, purpose: PURPOSE_SWK_REKEY_SEAL, toEpoch: 3, code: code(() => openAtBox({ kemSeed, purpose: PURPOSE_SWK_REKEY_SEAL, serverDomain: DOMAIN, toEpoch: 3, sealed: Uint8Array.from(Buffer.from(seals[2]!.sealedHex, "hex")) })) },
  { name: "another receive key", sealedHex: first.sealedHex, purpose: PURPOSE_SWK_DELIVERY_V2, kemSeedHex: hex(fill(0x14)), code: code(() => openAtBox({ kemSeed: fill(0x14), purpose: PURPOSE_SWK_DELIVERY_V2, serverDomain: DOMAIN, sealed: swkSealed })) },
  { name: "tampered tag", sealedHex: hex(flipped), purpose: PURPOSE_SWK_DELIVERY_V2, code: code(() => openAtBox({ kemSeed, purpose: PURPOSE_SWK_DELIVERY_V2, serverDomain: DOMAIN, sealed: flipped })) },
];
for (const r of sealRefusals) if (r.code === "accepted") throw new Error(`accepted: ${r.name}`);

// A whole SWK delivery carrier (owner IRK signature over flagship/swk-delivery/v2) as the box reads it.
const irkSeed = fill(0x41);
const delivery = buildSwkDelivery({ serverDomain: DOMAIN, swk: fill(0x31), boxKemPub: kemPub, irk: { privateKey: irkSeed, publicKey: ed.getPublicKey(irkSeed) }, issuedAt: NOW, eseed: eseed(1) });

const out = {
  note: "Box receive key (pq-suites.md §23), generated by tools/box-kem-vectors.ts. Deterministic: fixed seeds, fixed X-Wing randomness, ML-DSA rnd = 0.",
  serverDomain: DOMAIN,
  stk: { seedHex: hex(stkSeed), mldsaSeedHex: hex(stkMldsaSeed), pubHex: stkPubHex, hybridPubHex: hex(stkHybridPub), binding: stkBindingWire },
  kem: { seedHex: hex(kemSeed), pubHex: hex(kemPub), keyIdHex: boxKemKeyIdHex(kemPub) },
  binding: { canonical: new TextDecoder().decode(canonicalBoxKemBinding(statement)), wire: kemWire },
  bindingRefusals,
  seals,
  sealRefusals,
  swkDelivery: {
    irkSeedHex: hex(irkSeed),
    irkPubHex: hex(ed.getPublicKey(irkSeed)),
    canonical: `flagship/swk-delivery/v2|${DOMAIN}|${hex(delivery.delivery.sealed)}|${NOW}`,
    signatureHex: hex(delivery.signature),
    carrierHex: swkDeliveryToCarrierHex(delivery.delivery, delivery.signature),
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
    console.error("packages/protocol/test-vectors/box-kem/vectors.json is stale; rerun npx tsx tools/box-kem-vectors.ts");
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
void BoxKemError;
