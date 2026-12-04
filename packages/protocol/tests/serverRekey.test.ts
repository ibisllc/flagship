import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildCgkRekey,
  buildDiskRekey,
  buildSwkRekey,
  diskRekeyKeyPlain,
  parseDiskRekeyKeyPlain,
  openAtBox,
  parseRekeyCarrier,
  rekeyCanonical,
  sealToBox,
  type BoxSealPurpose,
  swkCommitHex,
  verifyRekey,
} from "../src/index.js";
import { ed } from "../src/edSync.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/server-rekey/vectors.json"), "utf8"));
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kemPub = () => bytes(V.keys.boxKemPubHex);
const kemSeed = () => bytes(V.keys.boxKemSeedHex);
interface Seal { plainHex: string; purpose: BoxSealPurpose; toEpoch?: number; issuedAt: number; eseedHex: string }
const reseal = (domain: string, s: Seal) =>
  hex(sealToBox({ boxKemPub: kemPub(), purpose: s.purpose, serverDomain: domain, ...(s.toEpoch !== undefined ? { toEpoch: s.toEpoch } : {}), plaintext: bytes(s.plainHex), issuedAt: s.issuedAt, eseed: bytes(s.eseedHex) }));
const open = (domain: string, s: Seal, sealedHex: string) =>
  hex(openAtBox({ kemSeed: kemSeed(), purpose: s.purpose, serverDomain: domain, ...(s.toEpoch !== undefined ? { toEpoch: s.toEpoch } : {}), sealed: bytes(sealedHex) }));

describe("server re-key vectors", () => {
  it("reproduces the SWK commitments", () => {
    for (const c of V.swkCommit) expect(swkCommitHex(bytes(c.swkHex))).toBe(c.commitHex);
  });

  it("reproduces each carrier's canonical bytes, signature and seal; the box opens it", () => {
    for (const v of V.carriers) {
      const c = parseRekeyCarrier(v.carrier);
      expect(c).not.toBeNull();
      expect(new TextDecoder().decode(rekeyCanonical(c!))).toBe(v.canonical);
      expect(hex(ed.sign(rekeyCanonical(c!), bytes(V.keys.adminRootSeedHex)))).toBe(v.carrier.signatureHex);
      expect(verifyRekey(() => rekeyCanonical(c!), c!.signatureHex, V.keys.adminRootPubHex)).toBe(true);
      expect(reseal(c!.rekey.serverDomain, v.seal)).toBe(c!.rekey.sealedHex);
      expect(open(c!.rekey.serverDomain, v.seal, c!.rekey.sealedHex)).toBe(v.seal.plainHex);
      if (c!.kind === "swk-rekey") expect(c!.rekey.oldSwkCommitHex).toBe(swkCommitHex(bytes(v.oldSwkHex)));
    }
  });

  it("reproduces the disk re-key: canonical bytes, both signatures, the seal and its plaintext", () => {
    for (const v of V.diskCarriers) {
      const c = parseRekeyCarrier(v.carrier);
      expect(c?.kind).toBe("disk-rekey");
      if (c?.kind !== "disk-rekey") continue;
      expect(new TextDecoder().decode(rekeyCanonical(c))).toBe(v.canonical);
      expect(verifyRekey(() => rekeyCanonical(c), c.signatureHex, V.keys.adminRootPubHex)).toBe(true);
      expect(verifyRekey(() => rekeyCanonical(c), c.confirmHex, V.keys.newIrkPubHex)).toBe(true);
      expect(hex(diskRekeyKeyPlain(c.rekey.serverDomain, c.rekey.toEpoch, bytes(v.diskKeyHex)))).toBe(v.seal.plainHex);
      expect(reseal(c.rekey.serverDomain, v.seal)).toBe(c.rekey.sealedHex);
      const plain = bytes(open(c.rekey.serverDomain, v.seal, c.rekey.sealedHex));
      expect(hex(parseDiskRekeyKeyPlain(plain, c.rekey.serverDomain, c.rekey.toEpoch)!)).toBe(v.diskKeyHex);
      expect(parseDiskRekeyKeyPlain(plain, "other.alice.flagship.services", c.rekey.toEpoch)).toBeNull();
      expect(parseDiskRekeyKeyPlain(plain, c.rekey.serverDomain, c.rekey.toEpoch + 1)).toBeNull();
    }
    const built = buildDiskRekey({
      serverDomain: "home.alice.flagship.services",
      toEpoch: 3,
      diskKey: new Uint8Array(64).fill(9),
      boxKemPub: kemPub(),
      issuedAt: 7,
      adminRoot: (m) => ed.sign(m, bytes(V.keys.adminRootSeedHex)),
      newIrk: (m) => ed.sign(m, bytes(V.keys.newIrkSeedHex)),
    });
    expect(parseRekeyCarrier(JSON.parse(JSON.stringify(built)))).toEqual(built);
  });

  it("refuses every malformed carrier", () => {
    for (const p of V.parseCases) expect(parseRekeyCarrier(p.carrier), p.name).toBeNull();
  });

  it("builds carriers that verify under the admin root and open on the box", () => {
    const seed = bytes(V.keys.adminRootSeedHex);
    const root = (m: Uint8Array) => ed.sign(m, seed);
    const cgk = buildCgkRekey({ serverDomain: "Home.Alice.flagship.services", toEpoch: 2, cgk: new Uint8Array(32).fill(7), boxKemPub: kemPub(), issuedAt: 5, adminRoot: root });
    expect(cgk.rekey.serverDomain).toBe("home.alice.flagship.services");
    expect(verifyRekey(() => rekeyCanonical(cgk), cgk.signatureHex, V.keys.adminRootPubHex)).toBe(true);
    expect(openAtBox({ kemSeed: kemSeed(), purpose: "flagship/cgk-rekey-seal/v1", serverDomain: "home.alice.flagship.services", toEpoch: 2, sealed: bytes(cgk.rekey.sealedHex) })).toEqual(new Uint8Array(32).fill(7));
    expect(() => openAtBox({ kemSeed: kemSeed(), purpose: "flagship/cgk-rekey-seal/v1", serverDomain: "home.alice.flagship.services", toEpoch: 3, sealed: bytes(cgk.rekey.sealedHex) })).toThrow("decrypt-failed");
    const swk = buildSwkRekey({ serverDomain: "home.alice.flagship.services", toEpoch: 2, oldSwk: new Uint8Array(32).fill(1), newSwk: new Uint8Array(32).fill(2), boxKemPub: kemPub(), issuedAt: 6, adminRoot: root });
    expect(parseRekeyCarrier(JSON.parse(JSON.stringify(swk)))).toEqual(swk);
    expect(swk.kind === "swk-rekey" && swk.rekey.oldSwkCommitHex).toBe(swkCommitHex(new Uint8Array(32).fill(1)));
  });
});
