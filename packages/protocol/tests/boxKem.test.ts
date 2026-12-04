import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  boxKemKeyIdHex,
  canonicalBoxKemBinding,
  carrierHexToSwkDelivery,
  hybridSealKeygen,
  openAndVerifySwkDelivery,
  openAtBox,
  sealToBox,
  verifyBoxKemBinding,
  verifyPqKeyBinding,
  type BoxSealPurpose,
} from "../src/index.js";

// packages/protocol/test-vectors/box-kem/vectors.json (pq-suites.md §23), read by TS keyd, Rust keyd,
// the webapp, Swift and Kotlin.
const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/box-kem/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const NOW = V.binding.wire.issuedAt as number;
const stkBinding = verifyPqKeyBinding(V.stk.binding, { role: "box-stk", subjectId: V.serverDomain, ed25519PubHex: V.stk.pubHex, now: NOW });

describe("box receive key (boxKem.ts)", () => {
  it("the file is what the generator writes", () => {
    execFileSync("npx", ["tsx", resolve(ROOT, "tools/box-kem-vectors.ts"), "--check"], { cwd: ROOT });
  });

  it("derives the key, the canonical statement and verifies the binding", () => {
    expect(hex(hybridSealKeygen(b(V.kem.seedHex)).publicKey)).toBe(V.kem.pubHex);
    expect(boxKemKeyIdHex(b(V.kem.pubHex))).toBe(V.kem.keyIdHex);
    expect(new TextDecoder().decode(canonicalBoxKemBinding(V.binding.wire))).toBe(V.binding.canonical);
    expect(hex(verifyBoxKemBinding(V.binding.wire, { serverDomain: V.serverDomain, stkBinding }))).toBe(V.kem.pubHex);
  });

  it("refuses every binding refusal", () => {
    for (const r of V.bindingRefusals) {
      if (r.useOtherStkBinding) continue; // the generator checked it with another key's binding
      expect(() => verifyBoxKemBinding(r.wire, { serverDomain: r.serverDomain ?? V.serverDomain, stkBinding }), r.name).toThrow(r.code);
    }
  });

  it("reproduces every seal byte for byte and opens it", () => {
    for (const s of V.seals as { name: string; purpose: BoxSealPurpose; toEpoch?: number; plaintextHex: string; issuedAt: number; eseedHex: string; sealedHex: string }[]) {
      const epoch = s.toEpoch !== undefined ? { toEpoch: s.toEpoch } : {};
      const sealed = sealToBox({ boxKemPub: b(V.kem.pubHex), purpose: s.purpose, serverDomain: V.serverDomain, ...epoch, plaintext: b(s.plaintextHex), issuedAt: s.issuedAt, eseed: b(s.eseedHex) });
      expect(hex(sealed), s.name).toBe(s.sealedHex);
      expect(hex(openAtBox({ kemSeed: b(V.kem.seedHex), purpose: s.purpose, serverDomain: V.serverDomain, ...epoch, sealed })), s.name).toBe(s.plaintextHex);
    }
  });

  it("refuses every seal refusal with its code", () => {
    for (const r of V.sealRefusals) {
      const epoch = r.toEpoch !== undefined ? { toEpoch: r.toEpoch } : {};
      expect(() => openAtBox({ kemSeed: b(r.kemSeedHex ?? V.kem.seedHex), purpose: r.purpose, serverDomain: r.serverDomain ?? V.serverDomain, ...epoch, sealed: b(r.sealedHex) }), r.name).toThrow(r.code);
    }
  });

  it("opens the SWK delivery carrier under the owner's key, and nothing else", () => {
    const p = carrierHexToSwkDelivery(V.swkDelivery.carrierHex)!;
    const open = (o: Partial<Parameters<typeof openAndVerifySwkDelivery>[0]>) =>
      openAndVerifySwkDelivery({ delivery: p.delivery, signature: p.signature, ownerIrkPub: b(V.swkDelivery.irkPubHex), boxKemSeed: b(V.kem.seedHex), serverDomain: V.serverDomain, ...o });
    expect(hex(open({})!)).toBe(V.seals[0].plaintextHex);
    expect(open({ boxKemSeed: new Uint8Array(32).fill(0x14) })).toBeNull();
    expect(open({ ownerIrkPub: b(V.stk.pubHex) })).toBeNull();
    expect(open({ serverDomain: "work.alice.flagship.services" })).toBeNull();
  });
});
