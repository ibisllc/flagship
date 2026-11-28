import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  canonicalAppAidRollover,
  canonicalRolloverKeyAttestationRequest,
  canonicalShareMemberRollover,
  deriveAppAccountId,
  deriveAppRolloverKey,
  deriveShareMemberKey,
  deriveShareRolloverKey,
  ed,
  parseAccountKeyAttestation,
  parseSignedAppAidRollover,
  parseSignedShareMemberRollover,
  ROLLOVER_KEY_ATTESTATION_TTL_MS,
  signAccountKeyAttestation,
  signAppAidRollover,
  signShareMemberRollover,
  verifyAppAidRolloverSignatures,
  verifyRolloverAttestation,
  verifyRolloverKeyAttestationRequest,
  verifyShareMemberRolloverSignatures,
  type CaTrustChain,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const V = JSON.parse(readFileSync(join(here, "..", "test-vectors", "identity-rollover", "vectors.json"), "utf8"));
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);
const oldUmk = { seed: bytes(V.umk.oldSeedHex) };
const newUmk = { seed: bytes(V.umk.newSeedHex) };
const caSeed = new Uint8Array(32).fill(0x0c);
const ca = { privateKey: caSeed, publicKey: ed.getPublicKey(caSeed) };
const chain: CaTrustChain = { authorizedCaKeys: () => [hex(ca.publicKey)] } as unknown as CaTrustChain;
const attest = (keyPubHex: string, issuedAt: number, keyKind: "rollover" | "share" = "rollover") =>
  signAccountKeyAttestation({ keyKind, keyPubHex, issuedAt, expiresAt: issuedAt + ROLLOVER_KEY_ATTESTATION_TTL_MS }, ca);

describe("identity rollover vectors", () => {
  it("is fresh", () => {
    execFileSync("npx", ["tsx", "tools/identity-rollover-vectors.ts", "--check"], { cwd: root });
  });

  it("derives the keys from the old and the new account key", () => {
    const f = V.share.fields;
    expect(hex(deriveShareMemberKey(oldUmk, f.shareId).publicKey)).toBe(f.oldMemberPubHex);
    expect(hex(deriveShareMemberKey(newUmk, f.shareId).publicKey)).toBe(f.newMemberPubHex);
    expect(hex(deriveShareRolloverKey(newUmk, f.serverDomain, f.shareId).publicKey)).toBe(f.rolloverKeyPubHex);
    const a = V.app.fields;
    expect(hex(deriveAppAccountId(oldUmk, a.accountZone, a.appRef).publicKey)).toBe(a.oldAidPubHex);
    expect(hex(deriveAppAccountId(newUmk, a.accountZone, a.appRef).publicKey)).toBe(a.newAidPubHex);
    expect(hex(deriveAppRolloverKey(newUmk, a.accountZone, a.appRef).publicKey)).toBe(a.rolloverKeyPubHex);
    // Nothing shared between the two relationships.
    expect(new Set([f.oldMemberPubHex, f.newMemberPubHex, f.rolloverKeyPubHex, a.oldAidPubHex, a.newAidPubHex, a.rolloverKeyPubHex]).size).toBe(6);
  });

  it("builds the canonical bytes and the signatures", () => {
    const sb = canonicalShareMemberRollover(V.share.fields);
    expect(utf8(sb)).toBe(V.share.canonical);
    expect(hex(ed.sign(sb, bytes(V.share.keys.oldMemberSeedHex)))).toBe(V.share.oldSignature);
    expect(hex(ed.sign(sb, bytes(V.share.keys.newMemberSeedHex)))).toBe(V.share.newSignature);
    expect(hex(ed.sign(sb, bytes(V.share.keys.rolloverSeedHex)))).toBe(V.share.rolloverSignature);
    const ab = canonicalAppAidRollover(V.app.fields);
    expect(utf8(ab)).toBe(V.app.canonical);
    expect(hex(ed.sign(ab, bytes(V.app.keys.oldAidSeedHex)))).toBe(V.app.oldSignature);
    expect(hex(ed.sign(ab, bytes(V.app.keys.newAidSeedHex)))).toBe(V.app.newSignature);
    expect(hex(ed.sign(ab, bytes(V.app.keys.rolloverSeedHex)))).toBe(V.app.rolloverSignature);
    const rb = canonicalRolloverKeyAttestationRequest(V.request.fields);
    expect(utf8(rb)).toBe(V.request.canonical);
    expect(hex(ed.sign(rb, bytes(V.request.deviceSeedHex)))).toBe(V.request.signature);
    expect(verifyRolloverKeyAttestationRequest(V.request.fields, bytes(V.request.signature), bytes(V.request.devicePubHex))).toBe(true);
    expect(verifyRolloverKeyAttestationRequest({ ...V.request.fields, keyPubHex: V.app.fields.rolloverKeyPubHex }, bytes(V.request.signature), bytes(V.request.devicePubHex))).toBe(false);
  });

  it("refuses every refuse case", () => {
    expect(V.refuse.length).toBeGreaterThan(5);
    for (const c of V.refuse) {
      const build = c.kind === "share" ? canonicalShareMemberRollover : canonicalAppAidRollover;
      expect(() => build(c.fields), c.name).toThrow();
    }
  });
});

describe("checking a rollover", () => {
  const f = V.share.fields;
  const keys = {
    old: deriveShareMemberKey(oldUmk, f.shareId),
    new: deriveShareMemberKey(newUmk, f.shareId),
    rollover: deriveShareRolloverKey(newUmk, f.serverDomain, f.shareId),
  };
  const signed = signShareMemberRollover(f, keys, attest(f.rolloverKeyPubHex, f.issuedAt - 1000));

  it("takes a rollover signed by all three keys under a rollover attestation", () => {
    const parsed = parseSignedShareMemberRollover(JSON.parse(JSON.stringify(signed)))!;
    expect(parsed).not.toBeNull();
    expect(verifyShareMemberRolloverSignatures(parsed)).toEqual({ ok: true });
    expect(verifyRolloverAttestation(parsed, chain, f.issuedAt + 60_000)).toEqual({ ok: true });
  });

  it("refuses one signed by only one side", () => {
    const onlyOld = { ...signed, newSignature: signed.oldSignature };
    expect(verifyShareMemberRolloverSignatures(onlyOld)).toEqual({ ok: false, reason: "new-signature" });
    const onlyNew = { ...signed, oldSignature: signed.newSignature };
    expect(verifyShareMemberRolloverSignatures(onlyNew)).toEqual({ ok: false, reason: "old-signature" });
    const noRollover = { ...signed, rolloverSignature: signed.newSignature };
    expect(verifyShareMemberRolloverSignatures(noRollover)).toEqual({ ok: false, reason: "rollover-signature" });
  });

  it("refuses a forged new key (a key the removed device made)", () => {
    const evil = { privateKey: new Uint8Array(32).fill(0xee), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xee)) };
    const forged = signShareMemberRollover({ ...f, newMemberPubHex: hex(evil.publicKey) }, { ...keys, new: evil }, signed.attestation);
    // The rollover key's signature covers the new key: re-signing needs the attested key the removed device lacks.
    expect(verifyShareMemberRolloverSignatures({ ...forged, rolloverSignature: signed.rolloverSignature })).toEqual({ ok: false, reason: "rollover-signature" });
    // Its own rollover key isn't the one `.com` attested.
    const own = signShareMemberRollover({ ...f, newMemberPubHex: hex(evil.publicKey), rolloverKeyPubHex: hex(ed.getPublicKey(new Uint8Array(32).fill(0xef))) }, { ...keys, new: evil, rollover: { privateKey: new Uint8Array(32).fill(0xef), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xef)) } }, signed.attestation);
    expect(verifyShareMemberRolloverSignatures(own)).toEqual({ ok: true });
    expect(verifyRolloverAttestation(own, chain, f.issuedAt)).toEqual({ ok: false, reason: "attestation-key" });
  });

  it("refuses an attestation of the wrong kind, an unknown CA, and stale or early statements", () => {
    const shareKind = { ...signed, attestation: attest(f.rolloverKeyPubHex, f.issuedAt - 1000, "share") };
    expect(parseSignedShareMemberRollover(shareKind)).toBeNull();
    expect(verifyRolloverAttestation(shareKind, chain, f.issuedAt)).toEqual({ ok: false, reason: "attestation-key" });
    const other: CaTrustChain = { authorizedCaKeys: () => ["11".repeat(32)] } as unknown as CaTrustChain;
    expect(verifyRolloverAttestation(signed, other, f.issuedAt).ok).toBe(false);
    expect(verifyRolloverAttestation(signed, chain, f.issuedAt + ROLLOVER_KEY_ATTESTATION_TTL_MS)).toEqual({ ok: false, reason: "artifact-expired" });
    expect(verifyRolloverAttestation(signed, chain, f.issuedAt - 10 * 60_000)).toEqual({ ok: false, reason: "attestation-time" });
    // From the app's journal, later: checked at the statement's own time.
    expect(verifyRolloverAttestation(signed, chain, f.issuedAt + 30 * 24 * 3600_000, { atStatementTime: true })).toEqual({ ok: true });
  });

  it("parses and checks an app rollover the same way", () => {
    const a = V.app.fields;
    const s = signAppAidRollover(
      a,
      { old: deriveAppAccountId(oldUmk, a.accountZone, a.appRef), new: deriveAppAccountId(newUmk, a.accountZone, a.appRef), rollover: deriveAppRolloverKey(newUmk, a.accountZone, a.appRef) },
      attest(a.rolloverKeyPubHex, a.issuedAt),
    );
    expect(s.oldSignature).toBe(V.app.oldSignature);
    const p = parseSignedAppAidRollover(JSON.parse(JSON.stringify(s)))!;
    expect(verifyAppAidRolloverSignatures(p)).toEqual({ ok: true });
    expect(parseAccountKeyAttestation(p.attestation)?.keyKind).toBe("rollover");
    expect(parseSignedAppAidRollover({ ...s, rollover: { ...a, appRef: "A" } })).toBeNull();
  });
});
