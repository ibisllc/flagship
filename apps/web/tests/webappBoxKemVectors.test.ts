/** The webapp's port of the box's receive key (lib/boxKem.js) against packages/protocol/test-vectors/box-kem. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { boxKemKeyIdHex, canonicalBoxKemBinding, openAtBox, sealToBox, verifyBoxKemBinding } from "../public/webapp/lib/boxKem.js";
import { verifyPqKeyBinding } from "../public/webapp/lib/pqBinding.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/box-kem/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const stkBinding = verifyPqKeyBinding(V.stk.binding, { role: "box-stk", subjectId: V.serverDomain, ed25519PubHex: V.stk.pubHex, now: V.binding.wire.issuedAt });

describe("webapp box receive key vectors", () => {
  it("verifies the binding and derives the key id", () => {
    expect(boxKemKeyIdHex(b(V.kem.pubHex))).toBe(V.kem.keyIdHex);
    expect(new TextDecoder().decode(canonicalBoxKemBinding(V.binding.wire))).toBe(V.binding.canonical);
    expect(hex(verifyBoxKemBinding(V.binding.wire, { serverDomain: V.serverDomain, stkBinding }))).toBe(V.kem.pubHex);
    for (const r of V.bindingRefusals) {
      if (r.useOtherStkBinding) continue;
      expect(() => verifyBoxKemBinding(r.wire, { serverDomain: r.serverDomain ?? V.serverDomain, stkBinding }), r.name).toThrow(r.code);
    }
  });

  it("seals byte for byte, opens, and refuses the refusals", () => {
    for (const s of V.seals) {
      const sealed = sealToBox({ boxKemPub: b(V.kem.pubHex), purpose: s.purpose, serverDomain: V.serverDomain, toEpoch: s.toEpoch, plaintext: b(s.plaintextHex), issuedAt: s.issuedAt, eseed: b(s.eseedHex) });
      expect(hex(sealed), s.name).toBe(s.sealedHex);
      expect(hex(openAtBox({ kemSeed: b(V.kem.seedHex), purpose: s.purpose, serverDomain: V.serverDomain, toEpoch: s.toEpoch, sealed })), s.name).toBe(s.plaintextHex);
    }
    for (const r of V.sealRefusals) {
      expect(() => openAtBox({ kemSeed: b(r.kemSeedHex ?? V.kem.seedHex), purpose: r.purpose, serverDomain: r.serverDomain ?? V.serverDomain, toEpoch: r.toEpoch, sealed: b(r.sealedHex) }), r.name).toThrow(r.code);
    }
  });
});
