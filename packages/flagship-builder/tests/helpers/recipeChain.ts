/** The chain an installer demands of every recipe, made with test roots for a test's own blob. */
import {
  credentialFromSecrets,
  generateCredentialSecrets,
  installBlobDigest,
  signRecipeAuthPin,
  signRecipeDelegation,
  type InstallBlob,
} from "@flagship/protocol";
import { buildRecipeAccount } from "../../../control-plane/src/recipeAccount.js";
import { testRecipeCa } from "../../../control-plane/tests/support/recipeCa.js";

export async function testRecipeChain(now = Date.now()) {
  const { ca, pins } = await testRecipeCa(now);
  const accountKey = generateCredentialSecrets("phone");
  const key = credentialFromSecrets(accountKey, "phone", "software", now);
  const signer = generateCredentialSecrets("key-surface");
  const cred = credentialFromSecrets(signer, "key-surface", "software", now);
  const accountId = "ab".repeat(16), headHash = "cd".repeat(32);

  /** `{ authPin, recipeTrust }`, the two recipe siblings that vouch for [blob]. */
  function siblings(blob: InstallBlob) {
    const { serial, serverDomain, expiresAt } = blob.authCode;
    const part = buildRecipeAccount(ca, {
      head: { body: { accountId, umkEpoch: 1, version: 2, umkProofKey: { id: key.credId, edPub: key.record.edPub, mldsaPub: key.record.mldsaPub } } as never, stateHash: headHash },
      credId: cred.credId, username: blob.username, serverDomain, serial, expiresAt, now,
    })!;
    const delegation = signRecipeDelegation(
      { v: 1, accountId, accountKeyId: key.credId, credId: cred.credId, recordHash: cred.recordHash, scope: "recipe-sign", notBefore: now - 1000, notAfter: now + 3_600_000 },
      accountKey,
    );
    const authPin = signRecipeAuthPin(
      { v: 1, accountId, genesisHash: "ef".repeat(32), headVersion: 2, headHash, serverDomain, serial, joinKeyId: "12".repeat(32), issuedAt: now, blobDigest: installBlobDigest(blob) },
      signer,
    );
    return { authPin, recipeTrust: { ...part, delegation, credential: cred.record } };
  }
  return { pins, siblings };
}
