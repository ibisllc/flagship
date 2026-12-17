#!/usr/bin/env -S npx tsx
/**
 * Canonical bytes for the helpdesk records (packages/protocol/src/deskDevice.ts, orgPageContent.ts), for the Swift,
 * Kotlin and browser ports. Who may sign them is covered by the org-authority vectors.
 *
 * Run:          npx tsx tools/desk-device-vectors.ts
 * CI freshness: npx tsx tools/desk-device-vectors.ts --check
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { canonicalDeskDevice, canonicalDeskDeviceRevocation } from "../packages/protocol/src/deskDevice.js";
import { canonicalOrgPageContent } from "../packages/protocol/src/orgPageContent.js";
import { deskHostname } from "../packages/protocol/src/phoneRoute.js";

const OUT = resolve(import.meta.dirname, "..", "packages", "protocol", "test-vectors", "desk-device", "vectors.json");
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

const record = {
  orgId: "0a".repeat(16),
  account: "acme",
  desk: "00112233445566ff",
  repId: "1b".repeat(16),
  deskPub: "2c".repeat(32),
  kemPub: "3d".repeat(1216),
  name: "Zoë, facturation",
  queues: ["billing", "general"],
  oarVersion: 2,
  issuedAt: 1_800_000_000_000,
  expiresAt: 1_831_536_000_000,
};
const revocation = { orgId: record.orgId, desk: record.desk, oarVersion: 2, issuedAt: record.issuedAt + 1 };
const pageContent = { orgId: record.orgId, version: 3, contentSha256: "4e".repeat(32), oarVersion: 2, issuedAt: record.issuedAt };

const vectors = {
  hostname: { desk: record.desk, account: record.account, apex: "flagship.services", expected: deskHostname(record.desk, record.account, "flagship.services") },
  record: { fields: record, canonical: dec(canonicalDeskDevice(record)) },
  revocation: { fields: revocation, canonical: dec(canonicalDeskDeviceRevocation(revocation)) },
  pageContent: { fields: pageContent, canonical: dec(canonicalOrgPageContent(pageContent)) },
};
const text = JSON.stringify(vectors, null, 2) + "\n";

if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error("desk-device vectors are stale: npx tsx tools/desk-device-vectors.ts");
    process.exit(1);
  }
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
}
