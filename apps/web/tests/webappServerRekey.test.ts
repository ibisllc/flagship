/**
 * The webapp's port of the server re-key carriers (packages/protocol/src/serverRekey.ts) against the
 * shared vectors: the SWK commitment, each carrier's canonical bytes, signature and seal.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as A from "../public/webapp/lib/accountKeyRotation.js";
import { openAtBox } from "../public/webapp/lib/boxKem.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/server-rekey/vectors.json"), "utf8"));
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("webapp server re-key vectors", () => {
  it("reproduces the SWK commitments", () => {
    for (const c of V.swkCommit) expect(A.swkCommitHex(bytes(c.swkHex))).toBe(c.commitHex);
  });

  it("builds each carrier byte for byte, and the box opens it", () => {
    for (const v of V.carriers) {
      const r = v.carrier.rekey;
      const randomness = { eseed: bytes(v.seal.eseedHex) };
      const common = { serverDomain: r.serverDomain, toEpoch: r.toEpoch, boxKemPub: bytes(V.keys.boxKemPubHex), issuedAt: r.issuedAt, adminRootSeed: bytes(V.keys.adminRootSeedHex), randomness };
      const built = v.carrier.kind === "cgk-rekey"
        ? A.buildCgkRekey({ ...common, cgk: bytes(v.seal.plainHex) })
        : A.buildSwkRekey({ ...common, oldSwk: bytes(v.oldSwkHex), newSwk: bytes(v.seal.plainHex) });
      expect(built).toEqual(v.carrier);
      expect(new TextDecoder().decode(A.rekeyCanonical(built))).toBe(v.canonical);
      expect(A.parseRekeyCarrier(JSON.parse(JSON.stringify(built)))).toEqual(v.carrier);
      expect(hex(openAtBox({ kemSeed: bytes(V.keys.boxKemSeedHex), purpose: v.seal.purpose, serverDomain: r.serverDomain, toEpoch: v.seal.toEpoch, sealed: bytes(built.rekey.sealedHex) }))).toBe(v.seal.plainHex);
    }
  });

  it("builds the disk re-key byte for byte, confirmed by the new account key", () => {
    for (const v of V.diskCarriers) {
      const r = v.carrier.rekey;
      const built = A.buildDiskRekey({
        serverDomain: r.serverDomain, toEpoch: r.toEpoch, diskKey: bytes(v.diskKeyHex), boxKemPub: bytes(V.keys.boxKemPubHex), issuedAt: r.issuedAt,
        adminRootSeed: bytes(V.keys.adminRootSeedHex), newIrkSeed: bytes(V.keys.newIrkSeedHex), randomness: { eseed: bytes(v.seal.eseedHex) },
      });
      expect(built).toEqual(v.carrier);
      expect(new TextDecoder().decode(A.rekeyCanonical(built))).toBe(v.canonical);
      expect(A.parseRekeyCarrier(JSON.parse(JSON.stringify(built)))).toEqual(v.carrier);
      expect(new TextDecoder().decode(openAtBox({ kemSeed: bytes(V.keys.boxKemSeedHex), purpose: v.seal.purpose, serverDomain: r.serverDomain, sealed: bytes(built.rekey.sealedHex) }))).toBe(v.seal.plain);
    }
  });

  it("refuses every malformed carrier", () => {
    for (const p of V.parseCases) expect(A.parseRekeyCarrier(p.carrier), p.name).toBeNull();
  });
});
