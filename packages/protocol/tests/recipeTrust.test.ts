import { ed25519 } from "@noble/curves/ed25519.js";
import { mandatePinHash, signCaEndorsement, signMandate, type CaEndorsement, type Mandate } from "@ibisllc/maintainers";
import { beforeAll, describe, expect, it } from "vitest";
import { makeCaKeyBinding, signCaKeyPq, type CaHybridSigner } from "../src/caKeyPq.js";
import { CA_LEASE_PQ_BINDING_SUBJECT, caLeaseV1Digest, signCaLeasePq, type CaLeasePqPin } from "../src/caLeasePq.js";
import { credentialFromSecrets, generateCredentialSecrets, type CredentialSecrets } from "../src/credential.js";
import { installBlobDigest, type InstallBlob } from "../src/installBlob.js";
import { mldsa65PublicKey, hybridSignExternal, pqKeyId, SUITE_HYBRID_SIG_ED25519_MLDSA65_V1 } from "../src/pqHybrid.js";
import { canonicalPqKeyBindingV2, pqBindingPublicKey } from "../src/pqTrust.js";
import { signRecipeAuthPin } from "../src/recipeAuthPin.js";
import { signRecipeAccount, signRecipeDelegation, verifyRecipeTrust, type RecipeTrustInput } from "../src/recipeTrust.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const NOW = Date.parse("2026-12-16T12:00:00Z");
const DAY = 86_400_000;

let input: RecipeTrustInput;
let classicalLeasePin: CaLeasePqPin;
let accountKey: ReturnType<typeof generateCredentialSecrets>;
let otherAccountKey: CredentialSecrets;

beforeAll(async () => {
  const holderSeed = seed(1), holderMl = seed(2), caEd = seed(3), caMl = seed(4);
  const holderPub = hex(ed25519.getPublicKey(holderSeed));
  const mandate: Mandate = signMandate({
    kind: "Mandate", version: 1, mandateId: "11111111-1111-4111-8111-111111111111", track: "ca", holder: holderPub,
    issuedAt: "2026-01-01T00:00:00Z", expiresAt: "2027-06-01T00:00:00Z", successors: [holderPub],
    approvalRule: { kind: "threshold", threshold: 1 }, minSuccessors: 1, maxDurationSeconds: 3 * 365 * 86_400,
    defaultDurationSeconds: 365 * 86_400, signedBy: holderPub,
  }, [{ privKey: hex(holderSeed) }]);
  const lease: CaEndorsement = signCaEndorsement({
    kind: "CaEndorsement", version: 1, endorsementId: "22222222-2222-4222-8222-222222222222", track: "ca",
    caPubkey: hex(ed25519.getPublicKey(caEd)), scope: "flagship/directory-attestation",
    notBefore: "2026-12-01T00:00:00Z", notAfter: "2027-02-01T00:00:00Z", issuedAt: "2026-12-01T00:00:00Z", signedBy: holderPub,
  }, [{ privKey: hex(holderSeed) }]);

  const holder = { ed25519PubHex: holderPub, mldsaPubHex: hex(mldsa65PublicKey(holderMl)) };
  const sign = async (m: Uint8Array) => ed25519.sign(m, holderSeed);
  const statement = { role: "release-key" as const, subjectId: CA_LEASE_PQ_BINDING_SUBJECT, ...holder, issuedAt: NOW - DAY };
  const holderBinding = { v: 2, ...statement, signature: hex(await hybridSignExternal(pqBindingPublicKey(statement), "flagship/pq-key-binding/v2", canonicalPqKeyBindingV2(statement), sign, holderMl)) };
  const keyIds = [hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pqBindingPublicKey(statement)))];
  classicalLeasePin = { version: 1, keyIds, legacyLeases: [caLeaseV1Digest(lease)!] };

  const caPq = await signCaKeyPq(makeCaKeyBinding(caEd, caMl, NOW - DAY), holder, sign, holderMl, NOW - DAY);
  const ca: CaHybridSigner = { edSeed: caEd, mldsaSeed: caMl, caPq };

  accountKey = generateCredentialSecrets("phone");
  otherAccountKey = generateCredentialSecrets("phone");
  const accountRecord = credentialFromSecrets(accountKey, "phone", "software", NOW).record;
  const phone = generateCredentialSecrets("phone");
  const cred = credentialFromSecrets(phone, "phone", "software", NOW);

  const accountId = "ab".repeat(16), headHash = "cd".repeat(32), serial = "01ABCDEF", domain = "home.alice.flagship.services";
  const blob = {
    version: 2, serverDomain: domain, username: "alice", serverName: "home", phoneDelegatedPubKey: seed(5),
    registrationUrl: "https://flagshipserver.com/api/server/register",
    authCode: { version: 1, serial, username: "alice", serverName: "home", serverDomain: domain, delegatedPubKey: seed(5), userPubKey: seed(6), issuedAt: NOW, expiresAt: NOW + DAY },
    authCodeUserSignature: new Uint8Array(64), installerGitRef: "a".repeat(40), rckPubKey: seed(7),
  } as InstallBlob;

  const account = signRecipeAccount({
    v: 1, accountId, username: "alice",
    accountKey: { id: credentialFromSecrets(accountKey, "phone", "software", NOW).credId, edPub: accountRecord.edPub, mldsaPub: accountRecord.mldsaPub },
    umkEpoch: 1, headVersion: 2, headHash, credId: cred.credId, serverDomain: domain, serial, issuedAt: NOW, expiresAt: NOW + DAY,
  }, ca);
  const delegation = signRecipeDelegation({
    v: 1, accountId, accountKeyId: account.accountKey.id, credId: cred.credId, recordHash: cred.recordHash,
    scope: "recipe-sign", notBefore: NOW - DAY, notAfter: NOW + 365 * DAY,
  }, accountKey);
  const authPin = signRecipeAuthPin({ v: 1, accountId, genesisHash: "ef".repeat(32), headVersion: 2, headHash, serverDomain: domain, serial, joinKeyId: "12".repeat(32), issuedAt: NOW, blobDigest: installBlobDigest(blob) }, phone);

  const companion = await signCaLeasePq(lease, holder, sign, holderMl);
  input = {
    trust: { v: 1, mandates: [mandate], lease, leasePq: { bindings: [holderBinding], endorsements: [companion] }, account, delegation, credential: cred.record },
    authPin, blob, now: NOW + 1000,
    pins: { mandateHash: mandatePinHash(mandate), caLeasePq: { version: 1, keyIds, legacyLeases: [] } },
  };
}, 60_000);

/** A deep copy of the good input with one thing changed. */
function verdict(change: (i: any) => void): string {
  const copy = { ...JSON.parse(JSON.stringify({ ...input, blob: undefined })), blob: structuredClone(input.blob) };
  change(copy);
  const r = verifyRecipeTrust(copy);
  return r.ok ? "ok" : r.reason;
}
const flip = (s: string) => (s[0] === "0" ? "1" : "0") + s.slice(1);

describe("recipe trust chain", () => {
  it("accepts the whole chain from the pinned roots", () => {
    expect(verifyRecipeTrust(input)).toEqual({
      ok: true, accountId: "ab".repeat(16), username: "alice", serverDomain: "home.alice.flagship.services",
      accountKeyId: (input.trust as any).account.accountKey.id,
    });
  });

  it("refuses a broken or unpinned link", () => {
    expect(verdict((i) => delete i.trust)).toBe("trust-missing");
    expect(verdict((i) => (i.pins.mandateHash = "00".repeat(32)))).toBe("root");
    expect(verdict((i) => (i.pins.caLeasePq.keyIds = []))).toBe("root");
    expect(verdict((i) => (i.pins.caLeasePq.keyIds = ["00".repeat(32)]))).toBe("ca-lease");
    expect(verdict((i) => (i.trust.account.username = "mallory"))).toBe("ca-signature");
    expect(verdict((i) => (i.trust.account.signature = i.trust.account.signature.slice(0, 128)))).toBe("ca-signature");
    expect(verdict((i) => (i.trust.delegation.sig.mldsa = flip(i.trust.delegation.sig.mldsa)))).toBe("account-signature");
    expect(verdict((i) => (i.trust.delegation.sig.mldsa = ""))).toBe("account-signature");
    expect(verdict((i) => (i.trust.credential.kind = "browser"))).toBe("credential");
    expect(verdict((i) => (i.authPin.sig.mldsa = flip(i.authPin.sig.mldsa)))).toBe("pin-signature");
  });

  it("never falls back to a classical-only lease, grandfathered or not", () => {
    expect(verdict((i) => { i.trust.leasePq.endorsements = []; i.pins.caLeasePq = classicalLeasePin; })).toBe("ca-lease");
  });

  it("takes a delegation only from this account's key, for this credential, in its window", () => {
    const delegated = (over: object, key = accountKey) =>
      verdict((i) => {
        const { sig: _sig, ...body } = i.trust.delegation;
        i.trust.delegation = signRecipeDelegation({ ...body, ...over }, key);
      });
    expect(delegated({})).toBe("ok");
    expect(delegated({}, otherAccountKey)).toBe("account-signature");
    expect(delegated({ credId: "00".repeat(32) })).not.toBe("ok");
    expect(delegated({ scope: "admin" })).not.toBe("ok");
    expect(delegated({ notAfter: NOW })).not.toBe("ok");
    expect(delegated({ notBefore: NOW + DAY })).not.toBe("ok");
  });

  it("binds the settings, the server and the time", () => {
    expect(verdict((i) => (i.blob.installerGitRef = "b".repeat(40)))).toBe("blob-mismatch");
    expect(verdict((i) => (i.blob.authCode.delegatedPubKey = seed(9)))).toBe("blob-mismatch");
    expect(verdict((i) => (i.blob.authCode.serial = "01OTHER"))).toBe("target-mismatch");
    expect(verdict((i) => (i.blob.serverDomain = "home.mallory.flagship.services"))).toBe("target-mismatch");
    expect(verdict((i) => (i.now = NOW + 2 * DAY))).toBe("expired");
    expect(verdict((i) => (i.now = Date.parse("2027-03-01T00:00:00Z")))).toBe("ca-lease");
  });

  it("refuses another legitimate account when the installer knows which one it wants", () => {
    const keyId = credentialFromSecrets(otherAccountKey, "phone", "software", NOW).credId;
    expect(verdict((i) => (i.expected = { username: "bob" }))).toBe("wrong-account");
    expect(verdict((i) => (i.expected = { accountKeyId: keyId }))).toBe("wrong-account");
    expect(verdict((i) => (i.expected = { username: "alice", accountId: "ab".repeat(16) }))).toBe("ok");
  });
});
