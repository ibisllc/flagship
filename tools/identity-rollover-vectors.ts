#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for the identity rollovers after an account-key change (packages/protocol/src/identityRollover.ts):
 * the rollover keys, the two statements and their three signatures, the rollover-key attestation request, and
 * statements every builder must refuse. Read by packages/protocol/tests/identityRollover.test.ts,
 * apps/web/tests/webappIdentityRollover.test.ts, the Swift IdentityRolloverVectorTests and the Kotlin
 * IdentityRolloverVectorsTest.
 *
 * Run:          npx tsx tools/identity-rollover-vectors.ts
 * CI freshness: npx tsx tools/identity-rollover-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { ed } from "../packages/protocol/src/edSync.js";
import { deriveAppAccountId } from "../packages/protocol/src/keys.js";
import { deriveShareMemberKey } from "../packages/protocol/src/serverShare.js";
import {
  canonicalAppAidRollover,
  canonicalRolloverKeyAttestationRequest,
  canonicalShareMemberRollover,
  deriveAppRolloverKey,
  deriveShareRolloverKey,
} from "../packages/protocol/src/identityRollover.js";

const OUT = resolve(import.meta.dirname, "../packages/protocol/test-vectors/identity-rollover/vectors.json");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);

const oldUmk = { seed: fill(32, 0x51) };
const newUmk = { seed: fill(32, 0x52) };
const serverDomain = "home.alice.flagship.services";
const shareId = "0123456789abcdef0123456789abcdef";
const accountZone = "alice.flagship.services";
const appRef = "alice--chess";

const oldMember = deriveShareMemberKey(oldUmk, shareId);
const newMember = deriveShareMemberKey(newUmk, shareId);
const shareRk = deriveShareRolloverKey(newUmk, serverDomain, shareId);
const oldAid = deriveAppAccountId(oldUmk, accountZone, appRef);
const newAid = deriveAppAccountId(newUmk, accountZone, appRef);
const appRk = deriveAppRolloverKey(newUmk, accountZone, appRef);

const share = {
  serverDomain,
  shareId,
  oldMemberPubHex: hex(oldMember.publicKey),
  newMemberPubHex: hex(newMember.publicKey),
  rolloverKeyPubHex: hex(shareRk.publicKey),
  issuedAt: 1795000000100,
};
const app = {
  accountZone,
  appRef,
  oldAidPubHex: hex(oldAid.publicKey),
  newAidPubHex: hex(newAid.publicKey),
  rolloverKeyPubHex: hex(appRk.publicKey),
  issuedAt: 1795000000200,
};
const deviceSeed = fill(32, 0x61);
const request = { username: "bob", deviceId: "fedcba9876543210fedcba9876543210", keyPubHex: share.rolloverKeyPubHex, issuedAt: 1795000000000 };

const shareBytes = canonicalShareMemberRollover(share);
const appBytes = canonicalAppAidRollover(app);
const requestBytes = canonicalRolloverKeyAttestationRequest(request);

const vectors = {
  about:
    "Identity rollovers after an account-key change (packages/protocol/src/identityRollover.ts). " +
    "Rollover keys: Ed25519 seed HKDF-SHA256(newUMK, salt empty, info `flagship/identity-rollover-key/v1|share|<serverDomain>|<shareId>` " +
    "or `flagship/identity-rollover-key/v1|app|<accountZone>|<appRef>`). Member keys and app ids are the existing derivations " +
    "(`flagship/server-share-member/v1|<shareId>`, `flagship/app-aid/v2|<accountZone>|<appRef>`) under the old and the new UMK. " +
    "Every port reproduces the keys, each statement's `canonical` from its fields and the three signatures (deterministic Ed25519), " +
    "and the request's canonical bytes and its device-key signature. `refuse` are statements every builder must refuse.",
  umk: { oldSeedHex: hex(oldUmk.seed), newSeedHex: hex(newUmk.seed) },
  share: {
    fields: share,
    canonical: utf8(shareBytes),
    keys: { oldMemberSeedHex: hex(oldMember.privateKey), newMemberSeedHex: hex(newMember.privateKey), rolloverSeedHex: hex(shareRk.privateKey) },
    oldSignature: hex(ed.sign(shareBytes, oldMember.privateKey)),
    newSignature: hex(ed.sign(shareBytes, newMember.privateKey)),
    rolloverSignature: hex(ed.sign(shareBytes, shareRk.privateKey)),
  },
  app: {
    fields: app,
    canonical: utf8(appBytes),
    keys: { oldAidSeedHex: hex(oldAid.privateKey), newAidSeedHex: hex(newAid.privateKey), rolloverSeedHex: hex(appRk.privateKey) },
    oldSignature: hex(ed.sign(appBytes, oldAid.privateKey)),
    newSignature: hex(ed.sign(appBytes, newAid.privateKey)),
    rolloverSignature: hex(ed.sign(appBytes, appRk.privateKey)),
  },
  request: {
    fields: request,
    canonical: utf8(requestBytes),
    deviceSeedHex: hex(deviceSeed),
    devicePubHex: hex(ed.getPublicKey(deviceSeed)),
    signature: hex(ed.sign(requestBytes, deviceSeed)),
  },
  refuse: [
    { kind: "share", name: "new key is the old key", fields: { ...share, newMemberPubHex: share.oldMemberPubHex } },
    { kind: "share", name: "rollover key is the new key", fields: { ...share, rolloverKeyPubHex: share.newMemberPubHex } },
    { kind: "share", name: "upper-case share id", fields: { ...share, shareId: shareId.toUpperCase() } },
    { kind: "share", name: "separator in the server name", fields: { ...share, serverDomain: "home|alice.flagship.services" } },
    { kind: "share", name: "negative time", fields: { ...share, issuedAt: -1 } },
    { kind: "app", name: "new id is the old id", fields: { ...app, newAidPubHex: app.oldAidPubHex } },
    { kind: "app", name: "rollover key is the old id", fields: { ...app, rolloverKeyPubHex: app.oldAidPubHex } },
    { kind: "app", name: "app ref with a separator", fields: { ...app, appRef: "alice|chess" } },
    { kind: "app", name: "upper-case zone", fields: { ...app, accountZone: "Alice.flagship.services" } },
    { kind: "app", name: "short key", fields: { ...app, newAidPubHex: app.newAidPubHex.slice(2) } },
  ],
};

const text = `${JSON.stringify(vectors, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error(`${OUT} is stale: run npx tsx tools/identity-rollover-vectors.ts`);
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
