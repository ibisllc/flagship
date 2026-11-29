#!/usr/bin/env node
// Writes packages/protocol/test-vectors/overlay/{addresses,paths}.json from the TS reference
// (docs/overlay-network.md; packages/protocol/src/overlay.ts).
//   npx tsc -b packages/protocol && node scripts/gen-overlay-vectors.mjs
// `--check` exits 1 when a file on disk differs.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as P from "../packages/protocol/dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dir = join(root, "packages/protocol/test-vectors/overlay");
const hex = (b) => Buffer.from(b).toString("hex");
const fill = (n, v) => new Uint8Array(n).fill(v);
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));

const keys = [
  hex(P.ed.getPublicKey(fill(32, 0x31))),
  hex(P.ed.getPublicKey(fill(32, 0x41))),
  "00".repeat(32),
  "ff".repeat(32),
];
const derive = [];
for (const k of keys) {
  for (const role of P.OVERLAY_ROLES) {
    const b = P.overlayAddressBytes(role, unhex(k));
    derive.push({ role, publicKeyHex: k, bytesHex: hex(b), address: P.formatIpv6(b) });
  }
}

const formatHex = [
  "00000000000000000000000000000000",
  "00000000000000000000000000000001",
  "00010000000000000000000000000000",
  "20010db8000000000001000000000001",
  "20010db8000000010000000000000001",
  "20010db8000100000000000100000000",
  "fd214e7edae400000000000000000000",
  "fd214e7edae4000a0b00000000000c0d",
  "20010db8000000000000000000000000",
  "abcdef0123456789abcdef0123456789",
];
const format = formatHex.map((h) => ({ hex: h, text: P.formatIpv6(unhex(h)) }));

const parseTexts = [
  "::", "::1", "1::", "2001:DB8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "fd21:4e7e:dae4::",
  "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
  "", ":::", "1:::2", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::", "::ffff:1.2.3.4",
  "fe80::1%en0", "g::1", "1:2:3:4:5:6:7:8::", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:",
];
const parse = parseTexts.map((t) => {
  const b = P.parseIpv6(t);
  return { text: t, hex: b ? hex(b) : null };
});

const box = derive[0];
const dev = derive[1];
const flip = (a) => {
  const b = P.parseIpv6(a);
  b[15] ^= 1;
  return P.formatIpv6(b);
};
const checks = [
  { address: box.address, role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: box.address.toUpperCase(), role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: dev.address, role: "device", publicKeyHex: dev.publicKeyHex },
  { address: box.address, role: "device", publicKeyHex: box.publicKeyHex },
  { address: flip(box.address), role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: box.address, role: "box-stk", publicKeyHex: keys[1] },
  { address: "fd00::1", role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: "2001:db8::1", role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: "not-an-address", role: "box-stk", publicKeyHex: box.publicKeyHex },
  { address: box.address, role: "box-stk", publicKeyHex: "00".repeat(31) },
].map((c) => ({ ...c, result: P.checkOverlayAddress(c.address, c.role, unhex(c.publicKeyHex)) ?? "ok" }));

const lan = ["fd21:4e7e:dae4::1", "fd21:4e7e:dae4:ffff:ffff:ffff:ffff:ffff", "fd21:4e7e:dae5::1", "fd00::1", "fc00::1", "10.0.0.2", "2001:db8::1"]
  .map((address) => ({ address, overlay: P.isOverlayAddress(address), lan: P.isLanAddress(address) }));

const addresses = { prefix: P.OVERLAY_PREFIX, prefixHex: hex(P.OVERLAY_PREFIX_BYTES), derive, format, parse, check: checks, lan };

const L = (id, state) => ({ id, kind: "lan", state });
const D = (id, state) => ({ id, kind: "direct", state });
const R = { id: "relay", kind: "relay", state: "unknown" };
const RF = { id: "relay", kind: "relay", state: "failed" };
const cases = [
  ["own box, proven LAN beats proven direct", [D("d1", "proven"), L("l1", "proven"), R], { trust: "own" }],
  ["own box, nothing proven: the relay now, probe the rest", [L("l1", "unknown"), D("d1", "unknown"), R], { trust: "own" }],
  ["own box, a failed LAN path falls back to direct, then relay", [L("l1", "failed"), D("d1", "proven"), R], { trust: "own" }],
  ["own box, every direct path failed: the relay", [L("l1", "failed"), D("d1", "failed"), R], { trust: "own" }],
  ["the relay is never skipped, even marked failed", [L("l1", "failed"), RF], { trust: "own" }],
  ["co-manager may see addresses", [L("l1", "proven"), R], { trust: "co-manager" }],
  ["invited member may see addresses", [D("d1", "proven"), R], { trust: "member" }],
  ["stranger: every address path refused, relay only", [L("l1", "proven"), D("d1", "proven"), R], { trust: "stranger" }],
  ["stranger with the owner's opt-in", [L("l1", "proven"), D("d1", "unknown"), R], { trust: "stranger", strangerDirectOptIn: true }],
  ["stranger, opt-in false is no opt-in", [D("d1", "proven"), R], { trust: "stranger", strangerDirectOptIn: false }],
  ["box to box tries unproven paths inline, LAN first", [D("d1", "unknown"), L("l1", "unknown"), R], { trust: "own", tryUnproven: true }],
  ["box to box after the LAN failed", [L("l1", "failed"), D("d1", "unknown"), R], { trust: "own", tryUnproven: true }],
  ["provider order kept within a kind", [L("l2", "proven"), L("l1", "proven"), L("l3", "unknown"), R], { trust: "own" }],
  ["no relay offered: only what was given", [L("l1", "proven")], { trust: "own" }],
  ["stranger with no relay offered gets nothing", [D("d1", "proven")], { trust: "stranger" }],
].map(([name, paths, policy]) => ({ name, paths, policy, expect: P.pickPeerPaths(paths, policy) }));
const paths = { cases };

const check = process.argv.includes("--check");
let bad = false;
mkdirSync(dir, { recursive: true });
for (const [file, body] of [["addresses.json", addresses], ["paths.json", paths]]) {
  const out = join(dir, file);
  const text = JSON.stringify(body, null, 2) + "\n";
  if (check) {
    if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
      console.error(`${file} is stale: run node scripts/gen-overlay-vectors.mjs`);
      bad = true;
    }
  } else {
    writeFileSync(out, text);
  }
}
process.exit(bad ? 1 : 0);
