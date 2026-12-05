#!/usr/bin/env node
/**
 * Golden vectors for device pairing v2 over `/qr-pipe` (pq-suites.md §22;
 * packages/protocol/src/devicePairingPq.ts). Only Android reads them now (P08 deletes them with the protocol module).
 *
 * Fixed X25519 keys for both ends and a fixed X-Wing seed for the incoming device give the hello
 * key, the X-Wing key id, the leg key and the 6-digit code; a fixed encapsulation seed and fixed
 * AES-GCM nonces freeze the leg-1 frame and the bundle (hybrid seal inside the leg key). The leg
 * key and code are derived two ways (node:crypto and the protocol package) and node:crypto opens
 * the frames before anything is written. The webapp (P14 part 2) and iOS (P07) no longer speak v2;
 * Kotlin (LiveDevicePairingRelayTest) derives the same code, opens the same bytes and refuses the
 * `refusals` cases.
 *
 * Run:          node tools/device-pairing-relay-vectors.mjs   (after `npx tsc -b`)
 * CI freshness: node tools/device-pairing-relay-vectors.mjs --check
 */
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const root = resolve(import.meta.dirname, "..");
const proto = await import(pathToFileURL(resolve(root, "packages/protocol/dist/index.js")).href);

const hex = (b) => Buffer.from(b).toString("hex");
const b64u = (b) => Buffer.from(b).toString("base64url");
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519_LEN = 12;

const adminPriv = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1));
const incomingPriv = Buffer.from(Array.from({ length: 32 }, (_, i) => 0xa0 + i));
const kemSeed = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i);
const eseed = Uint8Array.from({ length: 64 }, (_, i) => (i * 7 + 3) & 0xff);
const deviceIdHex = "00112233445566778899aabbccddeeff";
const issuedAt = 1_764_806_400_000;

const privKey = (raw) => createPrivateKey({ key: Buffer.concat([PKCS8_X25519, raw]), format: "der", type: "pkcs8" });
const rawPub = (k) => Uint8Array.from(createPublicKey(k).export({ format: "der", type: "spki" }).subarray(SPKI_X25519_LEN));
const adminPub = rawPub(privKey(adminPriv));
const incomingPub = rawPub(privKey(incomingPriv));
const kemPub = proto.hybridSealKeygen(kemSeed).publicKey;
const kemKeyId = proto.pqKeyId(proto.SUITE_HYBRID_SEAL_V1, kemPub);
const helloKey = proto.joinPairingHelloKey(incomingPub, kemPub);

const shared = diffieHellman({ privateKey: privKey(adminPriv), publicKey: createPublicKey(privKey(incomingPriv)) });
const salt = Buffer.from("flagship/qr/v2");
const kEnc = Buffer.from(hkdfSync("sha256", shared, salt, Buffer.concat([Buffer.from("flagship/qr/enc/v2"), kemKeyId]), 32));
const sasBytes = Buffer.from(hkdfSync("sha256", shared, salt, Buffer.concat([Buffer.from("flagship/qr/sas/v2"), kemKeyId]), 4));
const sas = String(sasBytes.readUInt32BE(0) % 1_000_000).padStart(6, "0");

const pm = proto.pairingMaterialV2(Uint8Array.from(shared), kemPub);
if (hex(pm.kEnc) !== hex(kEnc) || pm.sas !== sas) throw new Error("protocol disagrees with the independent derivation");
const split = proto.splitPairingHelloKey(helloKey);
if (hex(split.x25519) !== hex(incomingPub) || hex(split.kem) !== hex(kemPub)) throw new Error("hello key does not split back");

const aead = (plaintext, nonce) => {
  const c = createCipheriv("aes-256-gcm", kEnc, nonce);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
};
const aeadOpen = (ct, nonce) => {
  const d = createDecipheriv("aes-256-gcm", kEnc, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
};

const leg1Plaintext = JSON.stringify({
  devicePubHex: "ab".repeat(32),
  deviceId: deviceIdHex,
  returnSid: "cmV0dXJuLXNpZC0wMDAwMQ",
  returnPkB64u: b64u(Buffer.alloc(32, 7)),
});
const leg1Nonce = Buffer.from("000102030405060708090a0b", "hex");
const leg1Ct = aead(Buffer.from(leg1Plaintext), leg1Nonce);
if (aeadOpen(leg1Ct, leg1Nonce).toString() !== leg1Plaintext) throw new Error("could not open the leg-1 frame");

const bundlePlaintext = JSON.stringify({ umkSeedHex: "cd".repeat(32), admitSig: "ef".repeat(64) });
const sealArgs = { adminX25519Pub: adminPub, incomingX25519Pub: incomingPub, deviceIdHex };
const inner = proto.sealPairingBundle({ ...sealArgs, kemPub, bundle: new TextEncoder().encode(bundlePlaintext), issuedAt, eseed });
const bundleNonce = Buffer.from("0b0a09080706050403020100", "hex");
const bundleCt = aead(Buffer.from(inner), bundleNonce);
const openedInner = aeadOpen(bundleCt, bundleNonce);
const opened = proto.openPairingBundle({ ...sealArgs, kemSeed, sealed: Uint8Array.from(openedInner) });
if (new TextDecoder().decode(opened) !== bundlePlaintext) throw new Error("could not open the bundle");

// Refusals every port must reproduce; `code` is what the protocol package throws.
const code = (f) => {
  try {
    f();
    return "accepted";
  } catch (e) {
    return e.code ?? e.message;
  }
};
const open = (over) => () => proto.openPairingBundle({ ...sealArgs, kemSeed, sealed: inner, ...over });
const tampered = Uint8Array.from(inner);
tampered[tampered.length - 1] ^= 1;
const badKemHello = Uint8Array.from(Buffer.concat([incomingPub, Buffer.alloc(1216, 0xff)]));
const otherAdmin = new Uint8Array(32).fill(9);
const refusals = [
  { name: "v1 hello (X25519 only)", helloKeyB64u: b64u(incomingPub), code: code(() => proto.splitPairingHelloKey(incomingPub)) },
  { name: "hello with a bad X-Wing key", helloKeyB64u: b64u(badKemHello), code: code(() => proto.splitPairingHelloKey(badKemHello)) },
  { name: "bundle for another device id", deviceIdHex: "ffeeddccbbaa99887766554433221100", code: code(open({ deviceIdHex: "ffeeddccbbaa99887766554433221100" })) },
  { name: "bundle under another admin key", adminX25519PubHex: hex(otherAdmin), code: code(open({ adminX25519Pub: otherAdmin })) },
  { name: "tampered bundle", innerSealedHex: hex(tampered), code: code(open({ sealed: tampered })) },
];
for (const r of refusals) if (r.code === "accepted") throw new Error(`refusal accepted: ${r.name}`);

const out = {
  note: "Device pairing v2 (pq-suites.md §22), generated by tools/device-pairing-relay-vectors.mjs; the protocol package and node:crypto agree on every value. Kotlin derives the same code, opens the same bytes and refuses the refusals (iOS and the webapp moved to QR pipe v3).",
  adminPrivHex: hex(adminPriv),
  adminPubB64u: b64u(adminPub),
  incomingPrivHex: hex(incomingPriv),
  incomingPubB64u: b64u(incomingPub),
  incomingKemSeedHex: hex(kemSeed),
  incomingKemPubHex: hex(kemPub),
  kemKeyIdHex: hex(kemKeyId),
  helloKeyB64u: b64u(helloKey),
  kEncHex: hex(kEnc),
  sas,
  deviceIdHex,
  leg1Payload: { plaintext: leg1Plaintext, nonceB64u: b64u(leg1Nonce), ciphertextB64u: b64u(leg1Ct) },
  bundle: {
    plaintext: bundlePlaintext,
    purpose: proto.TAG_DEVICE_PAIRING_BUNDLE_V2,
    issuedAt,
    senderKeyIdHex: createHash("sha256").update(adminPub).digest("hex"),
    eseedHex: hex(eseed),
    innerSealedHex: hex(inner),
    nonceB64u: b64u(bundleNonce),
    ciphertextB64u: b64u(bundleCt),
  },
  refusals,
};

const file = resolve(root, "test-vectors", "device-pairing-relay.json");
const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--check")) {
  const current = await readFile(file, "utf8").catch(() => "");
  if (current !== text) {
    console.error("test-vectors/device-pairing-relay.json is stale; rerun node tools/device-pairing-relay-vectors.mjs");
    process.exit(1);
  }
} else {
  await writeFile(file, text);
  console.log("wrote", file);
}
