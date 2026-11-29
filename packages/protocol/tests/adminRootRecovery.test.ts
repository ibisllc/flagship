/** The admin-key recovery statements against the shared vectors (tools/admin-root-recovery-vectors.ts). */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  canonicalAdminRootRecoveryCancel,
  canonicalAdminRootRecoveryRelease,
  canonicalAdminRootRecoveryRequest,
  canonicalAdminRootRecoveryVeto,
  ed,
  parseAdminRootRecoveryRequest,
  parseAdminRootRecoveryVeto,
  signAdminRootRecoveryRequest,
  verifyAdminRootRecoveryCancel,
  verifyAdminRootRecoveryRelease,
  verifyAdminRootRecoveryRequest,
  verifyAdminRootRecoveryVeto,
} from "../src/index.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../test-vectors/admin-root-recovery/vectors.json"), "utf8"));
const canon: Record<string, (f: never) => Uint8Array> = {
  request: canonicalAdminRootRecoveryRequest as never,
  veto: canonicalAdminRootRecoveryVeto as never,
  cancel: canonicalAdminRootRecoveryCancel as never,
  release: canonicalAdminRootRecoveryRelease as never,
};
const verifiers: Record<string, (f: never, s: string) => boolean> = {
  request: verifyAdminRootRecoveryRequest as never,
  veto: verifyAdminRootRecoveryVeto as never,
  cancel: verifyAdminRootRecoveryCancel as never,
  release: verifyAdminRootRecoveryRelease as never,
};

describe("admin-root recovery statements", () => {
  for (const s of V.statements) {
    it(`${s.name}: canonical bytes, signature and verify`, () => {
      expect(new TextDecoder().decode(canon[s.name]!(s.fields as never))).toBe(s.canonical);
      const sig = Buffer.from(ed.sign(new TextEncoder().encode(s.canonical), Buffer.from(s.signerSeedHex, "hex"))).toString("hex");
      expect(sig).toBe(s.signature);
      expect(verifiers[s.name]!(s.fields as never, s.signature)).toBe(true);
      const flipped = s.signature.slice(0, -2) + (s.signature.endsWith("00") ? "01" : "00");
      expect(verifiers[s.name]!(s.fields as never, flipped)).toBe(false);
    });
  }

  it("refuses what every builder must refuse", () => {
    for (const r of V.refuse) expect(() => canon[r.kind]!(r.fields as never), r.name).toThrow();
  });

  it("a request signed by another key does not verify, and parse keeps only the statement's fields", () => {
    const req = V.statements[0].fields;
    const other = { privateKey: new Uint8Array(32).fill(9), publicKey: ed.getPublicKey(new Uint8Array(32).fill(9)) };
    expect(verifyAdminRootRecoveryRequest(req, signAdminRootRecoveryRequest(req, other))).toBe(false);
    expect(parseAdminRootRecoveryRequest({ ...req, extra: 1 })).toEqual(req);
    expect(parseAdminRootRecoveryRequest({ ...req, issuedAt: "1" })).toBeNull();
    expect(parseAdminRootRecoveryVeto(V.statements[1].fields)).toEqual(V.statements[1].fields);
  });
});
