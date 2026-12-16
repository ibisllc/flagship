import { ed25519 } from "@noble/curves/ed25519.js";
import { mandatePinHash, signCaEndorsement, signMandate } from "@ibisllc/maintainers";
import {
  CA_LEASE_PQ_BINDING_SUBJECT,
  canonicalPqKeyBindingV2,
  hybridSignExternal,
  makeCaKeyBinding,
  mldsa65PublicKey,
  pqBindingPublicKey,
  pqKeyId,
  signCaKeyPq,
  signCaLeasePq,
  SUITE_HYBRID_SIG_ED25519_MLDSA65_V1,
  type CaLeasePqPin,
} from "@flagship/protocol";
import type { RecipeCa } from "../../src/recipeAccount.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const DAY = 86_400_000;

/** A CA with test roots, live around `now`, and the pins an installer would check it with. */
export async function testRecipeCa(now: number) {
  const holderSeed = seed(1), holderMl = seed(2), caEd = seed(3), caMl = seed(4);
  const holderPub = hex(ed25519.getPublicKey(holderSeed));
  const mandate = signMandate({
    kind: "Mandate", version: 1, mandateId: "11111111-1111-4111-8111-111111111111", track: "ca", holder: holderPub,
    issuedAt: iso(now - 300 * DAY), expiresAt: iso(now + 300 * DAY), successors: [holderPub],
    approvalRule: { kind: "threshold", threshold: 1 }, minSuccessors: 1, maxDurationSeconds: 3 * 365 * 86_400,
    defaultDurationSeconds: 365 * 86_400, signedBy: holderPub,
  }, [{ privKey: hex(holderSeed) }]);
  const lease = signCaEndorsement({
    kind: "CaEndorsement", version: 1, endorsementId: "22222222-2222-4222-8222-222222222222", track: "ca",
    caPubkey: hex(ed25519.getPublicKey(caEd)), scope: "flagship/directory-attestation",
    notBefore: iso(now - 15 * DAY), notAfter: iso(now + 45 * DAY), issuedAt: iso(now - 15 * DAY), signedBy: holderPub,
  }, [{ privKey: hex(holderSeed) }]);
  const holder = { ed25519PubHex: holderPub, mldsaPubHex: hex(mldsa65PublicKey(holderMl)) };
  const sign = async (m: Uint8Array) => ed25519.sign(m, holderSeed);
  const statement = { role: "release-key" as const, subjectId: CA_LEASE_PQ_BINDING_SUBJECT, ...holder, issuedAt: now - DAY };
  const binding = { v: 2, ...statement, signature: hex(await hybridSignExternal(pqBindingPublicKey(statement), "flagship/pq-key-binding/v2", canonicalPqKeyBindingV2(statement), sign, holderMl)) };
  const pin: CaLeasePqPin = { version: 1, keyIds: [hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pqBindingPublicKey(statement)))], legacyLeases: [] };
  const caPq = await signCaKeyPq(makeCaKeyBinding(caEd, caMl, now - DAY), holder, sign, holderMl, now - DAY);
  const ca: RecipeCa = {
    signer: { edSeed: caEd, mldsaSeed: caMl, caPq },
    mandates: [mandate],
    caEndorsements: [lease],
    caLeasePq: { bindings: [binding], endorsements: [await signCaLeasePq(lease, holder, sign, holderMl)] },
    pin,
  };
  return { ca, lease, pins: { mandateHash: mandatePinHash(mandate), caLeasePq: pin } };
}
