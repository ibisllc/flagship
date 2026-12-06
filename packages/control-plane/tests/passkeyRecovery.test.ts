import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { InMemoryStorage } from "@flagship/storage";
import {
  ANDROID_CERT_SHA256,
  checkRecoveryChallenge,
  issueRecoveryChallenge,
  readAttestationObject,
  recoveryPasskeyPolicy,
  verifyPasskeyAssertion,
} from "../src/passkeyAssertion.js";
import { accountUnderStrict } from "../src/recoveryPasskey.js";

const v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/recovery-passkey/vectors.json", import.meta.url), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const policy = recoveryPasskeyPolicy("flagshipserver.com");
const NOW = v.now as number;
const SECRET = v.secretUtf8 as string;
const ES = v.entries[0];
const ED = v.entries[1];

describe("recovery passkey: the shared vectors", () => {
  it("reads each registration's key and credential, and accepts each assertion over the challenge", async () => {
    for (const e of v.entries) {
      const r = readAttestationObject(Buffer.from(e.attestationObject, "base64url"));
      expect(hex(r.credentialId)).toBe(e.credentialIdHex);
      expect(hex(r.cose)).toBe(e.coseHex);
      expect(await verifyPasskeyAssertion({ coseHex: e.coseHex, credentialIdHex: e.credentialIdHex, assertion: e.assertion, challenge: v.challenge, policy }), e.name).toEqual({ ok: true });
    }
  });

  it("refuses another origin, rpId, challenge, credential or key, and a passkey that did not verify the user", async () => {
    for (const c of v.invalid) {
      const r = await verifyPasskeyAssertion({ coseHex: ES.coseHex, credentialIdHex: ES.credentialIdHex, assertion: c.assertion, challenge: v.challenge, policy });
      expect(r.ok, c.name).toBe(false);
    }
    expect((await verifyPasskeyAssertion({ coseHex: ES.coseHex, credentialIdHex: ES.credentialIdHex, assertion: null, challenge: v.challenge, policy })).ok).toBe(false);
  });

  it("issues the challenge byte for byte, for one account, until it expires", async () => {
    expect((await issueRecoveryChallenge(SECRET, v.username, NOW, new Uint8Array(16).fill(0x5a))).challenge).toBe(v.challenge);
    expect(await checkRecoveryChallenge(SECRET, v.username, v.challenge, NOW)).toBe(true);
    expect(await checkRecoveryChallenge(SECRET, "bob", v.challenge, NOW)).toBe(false);
    expect(await checkRecoveryChallenge("another secret", v.username, v.challenge, NOW)).toBe(false);
    expect(await checkRecoveryChallenge(SECRET, v.username, v.challenge, v.challengeExpiresAt)).toBe(false);
  });

  it("trusts exactly the Android signing certificates the recovery host publishes in assetlinks.json", () => {
    const links = JSON.parse(readFileSync(new URL("../../../apps/web/public/recovery/.well-known/assetlinks.json", import.meta.url), "utf8")) as Array<{ target: { sha256_cert_fingerprints: string[] } }>;
    expect([...ANDROID_CERT_SHA256]).toEqual(links[0]!.target.sha256_cert_fingerprints);
    expect(policy.origins).toEqual(v.origins);
  });
});

describe("B2 #13: which accounts are under strict (still used by the account-key rotation)", () => {
  const SERVER = `home.${v.username}.flagship.services`;
  it("sees strict on any of the account's servers or devices, and nothing else", async () => {
    const storage = new InMemoryStorage();
    const deps = { servers: storage.servers, pqTrust: storage.pqTrust, identities: storage.deviceIdentities };
    expect(await accountUnderStrict(deps, v.username)).toBe(false);
    await storage.servers.put({ serverDomain: SERVER, username: v.username, identityPubKeyHex: "ab".repeat(32), registeredAt: 1 });
    await storage.pqTrust.putPolicy({ scopeKind: "installation", scopeId: SERVER, profile: "compatibility", rollout: "enforced", generation: 1, headDigest: "00".repeat(32), enforcedEver: true, updatedAt: 1 });
    expect(await accountUnderStrict(deps, v.username)).toBe(false);
    await storage.pqTrust.putPolicy({ scopeKind: "installation", scopeId: SERVER, profile: "strict", rollout: "enforced", generation: 2, headDigest: "00".repeat(32), enforcedEver: true, updatedAt: 1 });
    expect(await accountUnderStrict(deps, v.username)).toBe(true);
  });
});
