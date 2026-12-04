// The CA's hybrid key and the signed feature-rights document against the shared vectors
// (tools/feature-rights-vectors.ts): accepted and refused cases, rollback, and that nothing classical passes.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  canonicalFeatureRights,
  makeCaKeyBinding,
  rightsUpdateRefusal,
  signFeatureRights,
  verifyCaKeyPq,
  verifyFeatureRights,
  type CaLeasePqPin,
  type FeatureRightsDocument,
} from "../src/index.js";

const K = JSON.parse(readFileSync(new URL("../test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const V = JSON.parse(readFileSync(new URL("../test-vectors/feature-rights/vectors.json", import.meta.url), "utf8"));
const pin = K.pin as CaLeasePqPin;
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const base = { authorizedCaKeys: [K.caEd25519PubHex], holderBindings: [K.holderBinding], pin };

describe("the CA's hybrid key (flagship/ca-key-pq/v1)", () => {
  it("verifies the holder's statement for the CA binding", () => {
    const v = verifyCaKeyPq(K.caPq, { ...base, now: V.now });
    expect(v.ok && v.binding.ed25519PubHex).toBe(K.caEd25519PubHex);
    expect(makeCaKeyBinding(hex(K.caEd25519SeedHex), hex(K.caMldsaSeedHex), K.caPq.binding.issuedAt, { deterministic: true })).toEqual(K.caPq.binding);
  });
  it.each(K.refused as Array<{ why: string; caPq: unknown; holderBindings: unknown[]; authorizedCaKeys?: string[]; reason: string }>)("refuses $why", (r) => {
    expect(verifyCaKeyPq(r.caPq, { authorizedCaKeys: r.authorizedCaKeys ?? base.authorizedCaKeys, holderBindings: r.holderBindings, pin, now: V.now })).toEqual({ ok: false, reason: r.reason });
  });
  it("without a ca-track pin nothing verifies", () => {
    expect(verifyCaKeyPq(K.caPq, { ...base, pin: { version: 1, keyIds: [], legacyLeases: [] }, now: V.now })).toEqual({ ok: false, reason: "ca-pq-pin-unconfigured" });
  });
});

describe("the signed feature-rights document (flagship/feature-rights/v1)", () => {
  it.each(V.accepted as Array<{ why: string; canonicalUtf8: string; signed: FeatureRightsDocument; expect: any; knownRights: Record<string, unknown> }>)("accepts $why", (a) => {
    expect(new TextDecoder().decode(canonicalFeatureRights(a.signed))).toBe(a.canonicalUtf8);
    const r = verifyFeatureRights(a.signed, { ...a.expect, ...base, now: V.now });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.rights).toEqual(a.knownRights);
    // Deterministic signing reproduces the vector byte for byte.
    const ca = { edSeed: hex(K.caEd25519SeedHex), mldsaSeed: hex(K.caMldsaSeedHex), caPq: K.caPq };
    const { kind: _k, version: _v, suite: _s, signature: _g, caPq: _c, ...body } = a.signed;
    expect(signFeatureRights(body, ca, { deterministic: true })).toEqual(a.signed);
  });
  it.each(V.refused as Array<{ why: string; doc: unknown; expect: any; now?: number; reason: string }>)("refuses $why", (r) => {
    expect(verifyFeatureRights(r.doc, { ...r.expect, ...base, now: r.now ?? V.now })).toEqual({ ok: false, reason: r.reason });
  });
  it.each(V.running as Array<{ why: string; doc: unknown; expect: any; now: number; fresh: boolean }>)("running: $why", (r) => {
    const v = verifyFeatureRights(r.doc, { ...r.expect, ...base, now: r.now });
    expect(v.ok && v.value.fresh).toBe(r.fresh);
    expect(v.ok).toBe(true);
    if (!r.fresh) expect(verifyFeatureRights(r.doc, { ...r.expect, allowRunning: false, ...base, now: r.now })).toEqual({ ok: false, reason: "rights-expired" });
  });
  it.each(V.updates as Array<{ why: string; held: any; next: any; refusal: string | null }>)("update rule: $why", (u) => {
    expect(rightsUpdateRefusal(u.held, u.next)).toBe(u.refusal);
  });
});
