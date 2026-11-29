#!/usr/bin/env node
// Writes packages/protocol/test-vectors/overlay/{addresses,paths,punch}.json from the TS reference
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
const U = (id, state) => ({ id, kind: "udp-direct", state });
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
  ["a punched UDP path ranks after a proven LAN path and before direct", [D("d1", "proven"), U("u1", "proven"), L("l1", "proven"), R], { trust: "own" }],
  ["an unproven UDP path is punched in the background", [U("u1", "unknown"), D("d1", "proven"), R], { trust: "own" }],
  ["a failed UDP path falls back to direct, then the relay", [U("u1", "failed"), D("d1", "proven"), R], { trust: "own" }],
  ["stranger never gets a UDP path", [U("u1", "proven"), R], { trust: "stranger" }],
  ["stranger with the opt-in may", [U("u1", "proven"), R], { trust: "stranger", strangerDirectOptIn: true }],
  ["box to box tries an unproven UDP path between LAN and direct", [D("d1", "unknown"), U("u1", "unknown"), L("l1", "unknown"), R], { trust: "own", tryUnproven: true }],
].map(([name, paths, policy]) => ({ name, paths, policy, expect: P.pickPeerPaths(paths, policy) }));
const paths = { cases };

// ---- milestone 2: punch.json (overlayPunch.ts) ----
const txid = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);
const stun = {
  request: { transactionIdHex: hex(txid), packetHex: hex(P.stunBindingRequest(txid)) },
  responses: [
    ["93.184.216.34", 54321],
    ["2a01:4f8:c17:1::1", 3478],
    ["::ffff:198.18.0.9", 1],
  ].map(([address, port]) => ({ address, port, packetHex: hex(P.stunBindingResponse(txid, address, port)), mapped: P.parseStunBindingResponse(P.stunBindingResponse(txid, address, port), txid) })),
  requestChecks: (() => {
    const ok = P.stunBindingRequest(txid);
    const withAttr = new Uint8Array(28);
    withAttr.set(ok, 0);
    withAttr[3] = 8;
    withAttr.set([0x80, 0x22, 0x00, 0x04, 0x66, 0x73, 0x00, 0x00], 20);
    const wrongCookie = Uint8Array.from(ok);
    wrongCookie[4] = 0;
    const response = P.stunBindingResponse(txid, "93.184.216.34", 1);
    const badLen = Uint8Array.from(ok);
    badLen[3] = 4;
    return [
      ["a plain request", ok],
      ["a request with an attribute", withAttr],
      ["a wrong magic cookie", wrongCookie],
      ["a response is not a request", response],
      ["a length that disagrees", badLen],
      ["too short", ok.subarray(0, 19)],
    ].map(([name, b]) => ({ name, packetHex: hex(b), transactionIdHex: P.stunRequestTransactionId(b) ? hex(P.stunRequestTransactionId(b)) : null }));
  })(),
  responseChecks: (() => {
    const good = P.stunBindingResponse(txid, "93.184.216.34", 54321);
    const otherTx = Uint8Array.from(txid);
    otherTx[0] ^= 1;
    const truncated = good.subarray(0, good.length - 1);
    const plainMapped = Uint8Array.from(good);
    plainMapped[21] = 0x01;
    plainMapped.set([0xd4, 0x31], 26);
    plainMapped.set([93, 184, 216, 34], 28);
    return [
      ["the right transaction", good, txid],
      ["another transaction", good, otherTx],
      ["truncated", truncated, txid],
      ["MAPPED-ADDRESS only", plainMapped, txid],
    ].map(([name, b, t]) => ({ name, packetHex: hex(b), transactionIdHex: hex(t), mapped: P.parseStunBindingResponse(b, t) }));
  })(),
};
const A = (server, address, port) => ({ server, mapped: { address, port } });
const mapping = [
  ["one mapping toward two echo endpoints", [A("iad1:3478", "93.184.216.34", 40000), A("iad1:3479", "93.184.216.34", 40000)]],
  ["a new port per destination", [A("iad1:3478", "93.184.216.34", 40000), A("iad1:3479", "93.184.216.34", 40001)]],
  ["a new address per destination", [A("iad1:3478", "93.184.216.34", 40000), A("fra1:3478", "93.184.216.35", 40000)]],
  ["one answer is not enough", [A("iad1:3478", "93.184.216.34", 40000)]],
  ["two answers from the same endpoint count once", [A("iad1:3478", "93.184.216.34", 40000), A("iad1:3478", "93.184.216.34", 40002)]],
  ["no answers (UDP blocked)", []],
].map(([name, answers]) => ({ name, answers, expect: P.classifyNatMapping(answers) }));
const C = (kind, address, port) => ({ kind, address, port });
const candidateCases = [
  C("host", "192.168.1.20", 50000), C("host", "10.0.0.5", 443), C("host", "fd00::5", 50000), C("host", "2a01:4f8:c17:1::1", 50000),
  C("host", "93.184.216.34", 50000), C("srflx", "93.184.216.34", 50000), C("srflx", "192.168.1.20", 50000),
  C("host", "127.0.0.1", 50000), C("host", "169.254.0.9", 50000), C("host", "fe80::1", 50000), C("host", "100.64.0.1", 50000),
  C("host", "fd21:4e7e:dae4::1", 50000), C("host", "224.0.0.1", 50000), C("host", "::ffff:192.168.1.2", 50000),
  C("host", "2001:DB8::1", 50000), C("host", "192.168.1.20", 0), C("host", "192.168.1.20", 70000), C("relay", "93.184.216.34", 3478),
  { kind: "host", address: "192.168.1.20" }, { kind: "host", address: "192.168.1.20", port: 1, extra: true }, C("host", "not-an-ip", 1),
].map((c) => ({ candidate: c, result: P.candidateProblem(c) ?? "ok" }));
const S = (mapping, ...candidates) => ({ mapping, candidates });
const plan = [
  ["both cone NATs: the private host first, then reflexive", S("independent", C("host", "192.168.1.20", 50000), C("srflx", "93.184.216.34", 61000)), S("independent", C("host", "192.168.7.3", 4433), C("srflx", "203.0.114.1", 4433))],
  ["a symmetric NAT on one side: no reflexive targets, host ones kept", S("dependent", C("host", "192.168.1.20", 50000), C("srflx", "93.184.216.34", 61000)), S("independent", C("host", "192.168.7.3", 4433), C("srflx", "203.0.114.1", 4433))],
  ["a symmetric NAT and only reflexive candidates: refused", S("independent", C("srflx", "93.184.216.34", 61000)), S("dependent", C("srflx", "203.0.114.1", 4433))],
  ["only families the caller has", S("independent", C("srflx", "93.184.216.34", 61000)), S("independent", C("host", "2a01:4f8:c17:1::1", 4433), C("srflx", "203.0.114.1", 4433))],
  ["a public IPv6 host on the box, IPv6 on the phone", S("unknown", C("host", "2a02:8070::5", 50000)), S("unknown", C("host", "2a01:4f8:c17:1::1", 4433))],
  ["nothing to try", S("independent", C("host", "192.168.1.20", 50000)), S("independent")],
  ["bad candidates are never targets", S("independent", C("host", "192.168.1.20", 50000)), S("independent", C("host", "127.0.0.1", 4433), C("host", "fd21:4e7e:dae4::1", 4433))],
].map(([name, local, remote]) => ({ name, local, remote, expect: P.planPunch(local, remote) }));

const boxSeed = fill(32, 0x31);
const boxPub = hex(P.ed.getPublicKey(boxSeed));
const boxAddr = P.overlayAddress("box-stk", unhex(boxPub));
const binding = { role: "box-stk", nodeKeyHex: boxPub, spkiSha256: "5a".repeat(32), issuedAt: 1_800_000_000_000, expiresAt: 1_800_000_000_000 + 6 * 3600_000 };
const bindingSig = hex(P.signOverlayQuicKey(binding, { publicKey: unhex(boxPub), privateKey: boxSeed }));
const otherPub = hex(P.ed.getPublicKey(fill(32, 0x41)));
const quicChecks = [
  ["the box's key, its address, the shown certificate", {}],
  ["a certificate the binding doesn't name", { presentedSpkiSha256: "5b".repeat(32) }],
  ["dialed another address", { dialedAddress: P.overlayAddress("box-stk", unhex(otherPub)) }],
  ["a key the caller doesn't trust for this peer", { trustedKeyHex: otherPub }],
  ["the device role for a box key", { role: "device" }],
  ["a signature over other bytes", { signatureHex: hex(P.signOverlayQuicKey({ ...binding, expiresAt: binding.expiresAt + 1 }, { publicKey: unhex(boxPub), privateKey: boxSeed })) }],
  ["after it ends", { now: binding.expiresAt }],
  ["long before it starts", { now: binding.issuedAt - 10 * 60_000 }],
  ["a lifetime over a day", { binding: { ...binding, expiresAt: binding.issuedAt + 25 * 3600_000 }, signatureHex: hex(P.signOverlayQuicKey({ ...binding, expiresAt: binding.issuedAt + 25 * 3600_000 }, { publicKey: unhex(boxPub), privateKey: boxSeed })) }],
  ["upper-case key hex", { binding: { ...binding, nodeKeyHex: boxPub.toUpperCase() } }],
  ["a short signature", { signatureHex: "00" }],
].map(([name, over]) => {
  const args = { binding, signatureHex: bindingSig, dialedAddress: boxAddr, role: "box-stk", trustedKeyHex: boxPub, presentedSpkiSha256: binding.spkiSha256, now: binding.issuedAt + 60_000, ...over };
  return { name, ...args, result: P.checkOverlayQuicPeer(args) ?? "ok" };
});
const adminSeed = fill(32, 0x55);
const adminPub = hex(P.ed.getPublicKey(adminSeed));
const stranger = [
  { serverDomain: "home.alice.flagship.services", enabled: true, issuedAt: 1_800_000_000_000 },
  { serverDomain: "home.alice.flagship.services", enabled: false, issuedAt: 1_800_000_000_001 },
].map((o) => ({ order: o, canonical: new TextDecoder().decode(P.canonicalOverlayStrangerOrder(o)), signerPubHex: adminPub, signatureHex: hex(P.signOverlayStrangerOrder(o, { publicKey: unhex(adminPub), privateKey: adminSeed })), sha256: P.overlayStrangerOrderSha256(o) }));
const strangerParse = [
  { serverDomain: "home.alice.flagship.services", enabled: true, issuedAt: 1 },
  { serverDomain: "home.alice.flagship.services", enabled: "yes", issuedAt: 1 },
  { serverDomain: "home.alice.flagship.services", enabled: true, issuedAt: 0 },
  { serverDomain: "a|b", enabled: true, issuedAt: 1 },
  { serverDomain: "home.alice.flagship.services", enabled: true, issuedAt: 1, extra: 1 },
].map((raw) => ({ raw, ok: P.parseOverlayStrangerOrder(raw) !== null }));
const callPolicy = [{ trust: "own" }, { trust: "co-manager" }, { trust: "member" }, { trust: "stranger" }, { trust: "stranger", strangerDirectOptIn: true }]
  .map((policy) => ({ policy, types: P.callIceCandidateTypes(policy) }));
const candLines = [
  "candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host generation 0",
  "a=candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host",
  "candidate:2 1 udp 1686052607 93.184.216.34 61000 typ srflx raddr 192.168.1.20 rport 50000",
  "candidate:3 1 udp 41885439 198.18.1.1 3478 typ relay raddr 93.184.216.34 rport 61000",
  "candidate:4 1 udp 2122260223 2c1a63a4-5bd5-4b07-9e43-3d6c4ad1e1b2.local 50000 typ host",
  "candidate:5 1 udp 1845501695 93.184.216.34 61000 typ prflx",
  "candidate:6 1 udp 2122260223 127.0.0.1 50000 typ host",
  "candidate:7 1 udp 2122260223 fd21:4e7e:dae4::1 50000 typ host",
  "candidate:10 1 udp 2122260223 ::1 50000 typ host",
  "candidate:8 1 udp 1686052607 192.168.1.20 50000 typ srflx",
  "candidate:9 1 tcp 1518280447 192.168.1.20 9 typ host tcptype active",
  "candidate:x",
];
const callCandidates = candLines.flatMap((line) => [["relay"], ["host", "srflx", "relay"]].map((allowed) => ({ line, allowed, result: P.checkCallCandidate(line, allowed) ?? "ok" })));
const punchParse = [
  { v: 1, nonce: "ab".repeat(16), candidates: [C("srflx", "93.184.216.34", 61000)], mapping: "independent" },
  { v: 1, nonce: "ab".repeat(16), candidates: [C("host", "127.0.0.1", 1)], mapping: "independent" },
  { v: 1, nonce: "AB".repeat(16), candidates: [], mapping: "unknown" },
  { v: 2, nonce: "ab".repeat(16), candidates: [], mapping: "unknown" },
  { v: 1, nonce: "ab".repeat(16), candidates: [], mapping: "cone" },
  { v: 1, nonce: "ab".repeat(16), candidates: Array.from({ length: 9 }, (_, i) => C("host", `192.168.1.${i + 1}`, 1)), mapping: "unknown" },
].map((raw) => ({ raw, ok: P.parsePunchOffer(raw) !== null }));
const offerCanonical = [
  { v: 1, nonce: "ab".repeat(16), candidates: [C("host", "192.168.1.40", 50000), C("srflx", "203.0.114.7", 61000)], mapping: "independent" },
  { v: 1, nonce: "cd".repeat(16), candidates: [C("host", "2a02:8070::5", 50000)], mapping: "unknown" },
  { v: 1, nonce: "ef".repeat(16), candidates: [], mapping: "dependent" },
].map((offer) => ({ offer, canonical: new TextDecoder().decode(P.canonicalPunchOffer(offer)), sha256: P.punchOfferSha256(offer) }));
const punch = {
  alpn: P.OVERLAY_QUIC_ALPN,
  windowMs: P.OVERLAY_PUNCH_WINDOW_MS,
  punchDatagram: { nonceHex: "ab".repeat(16), packetHex: hex(P.punchDatagram("ab".repeat(16))) },
  stun,
  mapping,
  candidates: candidateCases,
  plan,
  quicKey: { binding, canonical: new TextDecoder().decode(P.canonicalOverlayQuicKey(binding)), signatureHex: bindingSig, address: boxAddr, checks: quicChecks },
  offers: punchParse,
  offerCanonical,
  strangerOrder: { orders: stranger, parse: strangerParse },
  calls: { policy: callPolicy, candidates: callCandidates },
};

const check = process.argv.includes("--check");
let bad = false;
mkdirSync(dir, { recursive: true });
for (const [file, body] of [["addresses.json", addresses], ["paths.json", paths], ["punch.json", punch]]) {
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
