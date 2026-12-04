import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  appSyncHelloBytes,
  canonicalAppSyncCrown,
  crownSupersedes,
  decideCrownClaim,
  ed,
  parseAppSyncCrown,
  parseAppSyncHello,
  signAppSyncCrown,
  verifyCaSignedAppSyncCrown,
  type AppSyncCrownBody,
  type AppSyncHello,
  type CrownDecision,
  type CrownRow,
} from "../src/index.js";

const V = JSON.parse(readFileSync(new URL("../test-vectors/app-sync-crown/vectors.json", import.meta.url), "utf8")) as {
  caSeedHex: string;
  caPublicKeyHex: string;
  crowns: Array<{ body: AppSyncCrownBody; canonicalUtf8: string; signed: unknown }>;
  refusedCrowns: Array<{ why: string; body: AppSyncCrownBody }>;
  hello: { boxSeedHex: string; boxPublicKeyHex: string; hello: AppSyncHello; canonicalUtf8: string; signatureHex: string };
  claims: Array<{ why: string; cur: CrownRow | null; claim: { term: number; holder: string; at: number }; now: number; decision: CrownDecision }>;
};
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const PIN = "cd".repeat(32);
const chain = { authorizedCaKeys: () => [V.caPublicKeyHex] };
const K = JSON.parse(readFileSync(new URL("../test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const opts = { holderBindings: [K.holderBinding], pinnedMandateHash: PIN, caLeasePqPin: K.pin };
const ca = { edSeed: hex(K.caEd25519SeedHex), mldsaSeed: hex(K.caMldsaSeedHex), caPq: K.caPq };

describe("app-sync crown (docs/app-sync-and-failover.md §10)", () => {
  it("matches the vectors' bytes and the CA's hybrid signatures", () => {
    expect(Buffer.from(ed.getPublicKey(hex(V.caSeedHex))).toString("hex")).toBe(V.caPublicKeyHex);
    for (const v of V.crowns) {
      expect(new TextDecoder().decode(canonicalAppSyncCrown(v.body))).toBe(v.canonicalUtf8);
      const c = parseAppSyncCrown(v.signed)!;
      expect(c).not.toBeNull();
      expect(verifyCaSignedAppSyncCrown(c, chain, v.body.issuedAt, opts)).toEqual({ ok: true });
      // No expiry: a crown stands until a higher one replaces it.
      expect(verifyCaSignedAppSyncCrown(c, chain, v.body.issuedAt + 365 * 86_400_000, opts)).toEqual({ ok: true });
      expect(signAppSyncCrown(v.body, ca, { deterministic: true })).toEqual(v.signed);
    }
  });
  it("refuses a changed holder or term, another CA, no chain, a crown from the future, a classical or v1 crown", () => {
    const c = parseAppSyncCrown(V.crowns[0]!.signed)!;
    const at = c.issuedAt;
    expect(verifyCaSignedAppSyncCrown({ ...c, holder: "cabin.alice.flagship.services" }, chain, at, opts).ok).toBe(false);
    expect(verifyCaSignedAppSyncCrown({ ...c, term: 9 }, chain, at, opts).ok).toBe(false);
    expect(verifyCaSignedAppSyncCrown(c, { authorizedCaKeys: () => ["ab".repeat(32)] }, at, opts).ok).toBe(false);
    expect(verifyCaSignedAppSyncCrown(c, null, at, opts).ok).toBe(false);
    expect(verifyCaSignedAppSyncCrown(c, chain, at - 60_001, opts)).toEqual({ ok: false, reason: "artifact-expired" });
    expect(verifyCaSignedAppSyncCrown(c, chain, at, { ...opts, holderBindings: [] })).toEqual({ ok: false, reason: "ca-pq-holder-unknown" });
    const classical = { ...c, signature: Buffer.from(ed.sign(canonicalAppSyncCrown(c), hex(V.caSeedHex))).toString("hex") };
    expect(verifyCaSignedAppSyncCrown(classical, chain, at, opts)).toEqual({ ok: false, reason: "ca-pq-signature" });
    expect(parseAppSyncCrown({ ...V.crowns[0]!.signed, version: 1 })).toBeNull();
  });
  it("refuses malformed crowns", () => {
    for (const r of V.refusedCrowns) expect(() => canonicalAppSyncCrown(r.body), r.why).toThrow();
  });
  it("the box's request is an app-sync hello on the channel crown", () => {
    const h = V.hello;
    expect(new TextDecoder().decode(appSyncHelloBytes(h.hello))).toBe(h.canonicalUtf8);
    expect(parseAppSyncHello(JSON.parse(JSON.stringify(h.hello)))).toEqual(h.hello);
    expect(ed.verify(hex(h.signatureHex), appSyncHelloBytes(h.hello), hex(h.boxPublicKeyHex))).toBe(true);
    expect(parseAppSyncHello({ ...h.hello, channel: "king" })).toBeNull();
  });
  it("the compare-and-set rule matches the vectors", () => {
    for (const c of V.claims) expect(decideCrownClaim(c.cur, c.claim, c.now), c.why).toEqual(c.decision);
  });
  it("only a higher term supersedes", () => {
    expect(crownSupersedes({ term: 2 }, { term: 1 })).toBe(true);
    expect(crownSupersedes({ term: 1 }, { term: 1 })).toBe(false);
    expect(crownSupersedes({ term: 1 }, null)).toBe(true);
  });
});
