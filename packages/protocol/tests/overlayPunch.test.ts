import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  callIceCandidateTypes,
  candidateProblem,
  canonicalOverlayQuicKey,
  canonicalOverlayStrangerOrder,
  canonicalPunchOffer,
  checkCallCandidate,
  checkCallSdpCandidates,
  checkOverlayQuicPeer,
  classifyNatMapping,
  ed,
  OVERLAY_QUIC_ALPN,
  overlayStrangerOrderSha256,
  parseOverlayStrangerOrder,
  parsePunchAnswer,
  parsePunchOffer,
  parseStunBindingResponse,
  planPunch,
  punchDatagram,
  punchOfferSha256,
  stunBindingRequest,
  stunBindingResponse,
  stunRequestTransactionId,
  verifyOverlayStrangerOrder,
  type IceCandidateType,
} from "../src/index.js";

const v = JSON.parse(readFileSync(new URL("../test-vectors/overlay/punch.json", import.meta.url), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("overlay punching (docs/overlay-network.md §9)", () => {
  it("speaks STUN Binding as the vectors do", () => {
    const tx = unhex(v.stun.request.transactionIdHex);
    expect(hex(stunBindingRequest(tx))).toBe(v.stun.request.packetHex);
    for (const r of v.stun.responses) {
      expect(hex(stunBindingResponse(tx, r.address, r.port))).toBe(r.packetHex);
      expect(parseStunBindingResponse(unhex(r.packetHex), tx)).toEqual(r.mapped);
    }
    for (const c of v.stun.requestChecks) {
      const got = stunRequestTransactionId(unhex(c.packetHex));
      expect(got ? hex(got) : null, c.name).toBe(c.transactionIdHex);
    }
    for (const c of v.stun.responseChecks) expect(parseStunBindingResponse(unhex(c.packetHex), unhex(c.transactionIdHex)), c.name).toEqual(c.mapped);
  });

  it("never throws on junk", () => {
    const tx = new Uint8Array(12);
    for (let n = 0; n < 64; n++) expect(parseStunBindingResponse(Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff), tx)).toBeNull();
  });

  it("reads the NAT's mapping from two echo endpoints", () => {
    for (const c of v.mapping) expect(classifyNatMapping(c.answers), c.name).toBe(c.expect);
  });

  it("keeps loopback, link-local, CGNAT and overlay addresses out of candidates", () => {
    for (const c of v.candidates) expect(candidateProblem(c.candidate) ?? "ok", JSON.stringify(c.candidate)).toBe(c.result);
  });

  it("plans which candidates to punch toward", () => {
    for (const c of v.plan) expect(planPunch(c.local, c.remote), c.name).toEqual(c.expect);
  });

  it("binds the outer QUIC key to the node's key and overlay address", () => {
    expect(OVERLAY_QUIC_ALPN).toBe(v.alpn);
    expect(new TextDecoder().decode(canonicalOverlayQuicKey(v.quicKey.binding))).toBe(v.quicKey.canonical);
    for (const c of v.quicKey.checks) {
      const { name, result, ...args } = c;
      expect(checkOverlayQuicPeer(args) ?? "ok", name).toBe(result);
    }
  });

  it("reads offers and answers with exactly their fields", () => {
    for (const c of v.offers) expect(parsePunchOffer(c.raw) !== null, JSON.stringify(c.raw)).toBe(c.ok);
    for (const c of v.offerCanonical) {
      expect(new TextDecoder().decode(canonicalPunchOffer(c.offer))).toBe(c.canonical);
      expect(punchOfferSha256(c.offer)).toBe(c.sha256);
    }
    for (const c of v.offers.filter((o: { ok: boolean }) => !o.ok)) expect(() => canonicalPunchOffer(c.raw), JSON.stringify(c.raw)).toThrow();
    const quicKey = { binding: v.quicKey.binding, signatureHex: v.quicKey.signatureHex };
    const answer = { v: 1, nonce: "ab".repeat(16), candidates: [{ kind: "srflx", address: "93.184.216.34", port: 4433 }], mapping: "independent", quicKey, windowMs: 3000 };
    expect(parsePunchAnswer(answer)).toEqual(answer);
    expect(parsePunchAnswer({ ...answer, windowMs: 3001 })).toBeNull();
    expect(parsePunchAnswer({ ...answer, extra: 1 })).toBeNull();
    expect(parsePunchAnswer({ v: 1, nonce: "ab".repeat(16), refused: "stranger-ip-hidden" })).toEqual({ v: 1, nonce: "ab".repeat(16), refused: "stranger-ip-hidden" });
    expect(parsePunchAnswer({ v: 1, nonce: "ab".repeat(16), refused: "nope" })).toBeNull();
    expect(hex(punchDatagram(v.punchDatagram.nonceHex))).toBe(v.punchDatagram.packetHex);
    // The punch datagram's first byte has QUIC's fixed bit (0x40) clear, so a QUIC stack drops it.
    expect(punchDatagram(v.punchDatagram.nonceHex)[0]! & 0x40).toBe(0);
  });

  it("signs the owner's opt-in for strangers", () => {
    for (const s of v.strangerOrder.orders) {
      expect(new TextDecoder().decode(canonicalOverlayStrangerOrder(s.order))).toBe(s.canonical);
      expect(verifyOverlayStrangerOrder(s.order, unhex(s.signatureHex), unhex(s.signerPubHex))).toBe(true);
      expect(verifyOverlayStrangerOrder({ ...s.order, enabled: !s.order.enabled }, unhex(s.signatureHex), unhex(s.signerPubHex))).toBe(false);
      expect(overlayStrangerOrderSha256(s.order)).toBe(s.sha256);
      expect(ed.getPublicKey(new Uint8Array(32).fill(0x55))).toEqual(unhex(s.signerPubHex));
    }
    for (const c of v.strangerOrder.parse) expect(parseOverlayStrangerOrder(c.raw) !== null, JSON.stringify(c.raw)).toBe(c.ok);
  });

  it("lets a call carry host and reflexive candidates only where the picker shows an address", () => {
    for (const c of v.calls.policy) expect(callIceCandidateTypes(c.policy)).toEqual(c.types);
    for (const c of v.calls.candidates) expect(checkCallCandidate(c.line, c.allowed as IceCandidateType[]) ?? "ok", `${c.line} ${c.allowed}`).toBe(c.result);
    const sdp = ["v=0", "m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=candidate:1 1 udp 1 93.184.216.34 1 typ srflx", ""].join("\r\n");
    expect(checkCallSdpCandidates(sdp, ["relay"])).toBe("candidate-type");
    expect(checkCallSdpCandidates(sdp, ["host", "srflx", "relay"])).toBeNull();
  });
});
