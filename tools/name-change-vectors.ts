#!/usr/bin/env -S npx tsx
/**
 * Shared vectors for a rename and the move of the account's servers (docs/naming-recovery-and-name-change.md §5):
 * the `flagship/name-change/v1` bytes and signature, `renamedServerDomain`, and the chain a box walks after several
 * renames (`walkRenameChain`), with the refusals.
 *
 * Run:          npx tsx tools/name-change-vectors.ts
 * CI freshness: npx tsx tools/name-change-vectors.ts --check
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed } from "../packages/protocol/src/edSync.js";
import { canonicalNameChange, type NameChange } from "../packages/protocol/src/nameDibs.js";
import { renamedServerDomain } from "../packages/protocol/src/accountRename.js";

const OUT = resolve(import.meta.dirname, "..", "packages/protocol/test-vectors/name-change/vectors.json");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const apex = "flagship.services";

const authoritySeed = new Uint8Array(32).fill(0x5a);
const authorityPub = ed.getPublicKey(authoritySeed);
const otherSeed = new Uint8Array(32).fill(0x6b);
const aid = hex(new Uint8Array(32).fill(0x11));

function hop(oldUsername: string, newUsername: string, issuedAt: number, seed = authoritySeed) {
  const request: NameChange = { aidPubHex: aid, oldUsername, newUsername, issuedAt };
  const bytes = canonicalNameChange(request);
  return { request, canonical: new TextDecoder().decode(bytes), signatureHex: hex(ed.sign(bytes, seed)) };
}

const ab = hop("brave-otter", "alice", 1_790_000_000_000);
const bc = hop("alice", "alice-home", 1_792_000_000_000);
const forged = hop("brave-otter", "alice", 1_790_000_000_000, otherSeed);

const vectors = {
  description:
    "flagship/name-change/v1 and the move of an account's servers: canonical bytes, Ed25519 signature under the account's admin authority, the renamed server name, and the chain a box walks.",
  apex,
  authorityPubHex: hex(authorityPub),
  nameChanges: [ab, bc],
  renamedDomains: [
    { serverDomain: "home.brave-otter.flagship.services", oldUsername: "brave-otter", newUsername: "alice", expected: renamedServerDomain("home.brave-otter.flagship.services", "brave-otter", "alice", apex) },
    { serverDomain: "Home.Brave-Otter.flagship.services", oldUsername: "Brave-Otter", newUsername: "Alice", expected: renamedServerDomain("Home.Brave-Otter.flagship.services", "Brave-Otter", "Alice", apex) },
    { serverDomain: "home.bob.flagship.services", oldUsername: "brave-otter", newUsername: "alice", expected: null },
    { serverDomain: "chess.home.brave-otter.flagship.services", oldUsername: "brave-otter", newUsername: "alice", expected: null },
    { serverDomain: "brave-otter.flagship.services", oldUsername: "brave-otter", newUsername: "alice", expected: null },
    { serverDomain: "home.brave-otter.fshp.app", oldUsername: "brave-otter", newUsername: "alice", expected: null },
    { serverDomain: "home.brave-otter.flagship.services", oldUsername: "brave-otter", newUsername: "brave-otter", expected: null },
  ],
  chains: [
    { name: "one rename", serverDomain: "home.brave-otter.flagship.services", hops: [ab], expected: { ok: true, serverDomain: "home.alice.flagship.services", username: "alice" } },
    { name: "two renames while the box was off", serverDomain: "home.brave-otter.flagship.services", hops: [ab, bc], expected: { ok: true, serverDomain: "home.alice-home.flagship.services", username: "alice-home" } },
    { name: "a chain for another account", serverDomain: "home.carol.flagship.services", hops: [ab], expected: { ok: false, reason: "not-this-account" } },
    { name: "hops out of order", serverDomain: "home.brave-otter.flagship.services", hops: [ab, ab], expected: { ok: false, reason: "broken-chain" } },
    { name: "signed by another key", serverDomain: "home.brave-otter.flagship.services", hops: [forged], expected: { ok: false, reason: "signature" } },
    { name: "no hops", serverDomain: "home.brave-otter.flagship.services", hops: [], expected: { ok: false, reason: "empty" } },
  ],
};

const text = JSON.stringify(vectors, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error("name-change vectors are stale: run npx tsx tools/name-change-vectors.ts");
    process.exit(1);
  }
} else {
  writeFileSync(OUT, text);
}
