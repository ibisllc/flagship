import { writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  credentialFromSecrets,
  generateCredentialSecrets,
  installBlobDigest,
  signRecipeAuthPin,
  signRecipeDelegation,
  type InstallBlob,
} from "@flagship/protocol";
import { buildRecipeAccount } from "../../control-plane/src/recipeAccount.js";
import { testRecipeCa } from "../../control-plane/tests/support/recipeCa.js";
import { loadBlobFromString } from "../src/loadBlob.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);

/** A browser-made recipe: no account-key signature, the chain beside it. */
async function chainRecipe(now = Date.now()) {
  const { ca, pins } = await testRecipeCa(now);
  const accountKey = generateCredentialSecrets("phone");
  const key = credentialFromSecrets(accountKey, "phone", "software", now);
  const signer = generateCredentialSecrets("key-surface");
  const cred = credentialFromSecrets(signer, "key-surface", "software", now);
  const accountId = "ab".repeat(16), headHash = "cd".repeat(32), serial = "01ABCDEF", serverDomain = "home.alice.flagship.services";
  const authCode = { version: 1, serial, username: "alice", serverName: "home", serverDomain, delegatedPubKey: seed(5), userPubKey: seed(6), issuedAt: now, expiresAt: now + 3_600_000 };
  const blob = {
    version: 2, serverDomain, username: "alice", serverName: "home", phoneDelegatedPubKey: seed(5),
    registrationUrl: "https://flagshipserver.com/api/server/register", authCode,
    authCodeUserSignature: new Uint8Array(64), installerGitRef: "a".repeat(40), rckPubKey: seed(7),
  } as InstallBlob;
  const part = buildRecipeAccount(ca, {
    head: { body: { accountId, umkEpoch: 1, version: 2, umkProofKey: { id: key.credId, edPub: key.record.edPub, mldsaPub: key.record.mldsaPub } } as never, stateHash: headHash },
    credId: cred.credId, username: "alice", serverDomain, serial, expiresAt: authCode.expiresAt, now,
  })!;
  const delegation = signRecipeDelegation(
    { v: 1, accountId, accountKeyId: key.credId, credId: cred.credId, recordHash: cred.recordHash, scope: "recipe-sign", notBefore: now - 1000, notAfter: now + 3_600_000 },
    accountKey,
  );
  const authPin = signRecipeAuthPin(
    { v: 1, accountId, genesisHash: "ef".repeat(32), headVersion: 2, headHash, serverDomain, serial, joinKeyId: "12".repeat(32), issuedAt: now, blobDigest: installBlobDigest(blob) },
    signer,
  );
  const json = JSON.stringify({
    blob: {
      ...blob,
      phoneDelegatedPubKey: hex(blob.phoneDelegatedPubKey),
      authCode: { ...authCode, delegatedPubKey: hex(authCode.delegatedPubKey), userPubKey: hex(authCode.userPubKey) },
      authCodeUserSignature: "00".repeat(64),
      rckPubKey: hex(blob.rckPubKey),
    },
    blobSignature: "00".repeat(64),
    authPin,
    recipeTrust: { ...part, delegation, credential: cred.record },
  });
  return { json, pins, now };
}

const code = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return { code: (e as { code?: string }).code, message: (e as Error).message };
  }
  return { code: "ok", message: "" };
};
const source = { kind: "stdin" } as const;

describe("a recipe verified by its chain", () => {
  it("loads only once the person has named its account", async () => {
    const { json, pins } = await chainRecipe();
    expect(code(() => loadBlobFromString(json, source, { trustPins: pins }))).toEqual({ code: "confirm-account", message: "alice" });
    expect(loadBlobFromString(json, source, { trustPins: pins, account: "alice" }).blob.username).toBe("alice");
    expect(code(() => loadBlobFromString(json, source, { trustPins: pins, account: "bob" })).message).toContain("wrong-account");
  }, 60_000);

  it("is refused from other roots, without a chain, or with changed settings", async () => {
    const { json, pins } = await chainRecipe();
    expect(code(() => loadBlobFromString(json, source, { account: "alice" })).code).toBe("bad-signature");
    const bare = JSON.parse(json);
    delete bare.recipeTrust;
    expect(code(() => loadBlobFromString(JSON.stringify(bare), source, { trustPins: pins, account: "alice" })).message).toContain("trust-missing");
    const changed = JSON.parse(json);
    changed.blob.installerGitRef = "b".repeat(40);
    expect(code(() => loadBlobFromString(JSON.stringify(changed), source, { trustPins: pins, account: "alice" })).message).toContain("blob-mismatch");
  }, 60_000);
});

it("writes the Windows Studio's fixture when asked to", async () => {
  if (!process.env.FLAGSHIP_WRITE_FIXTURES) return;
  const r = await chainRecipe(1_800_000_000_000);
  writeFileSync(
    new URL("../../../apps/builder-windows/tests/fixtures/recipe-chain.json", import.meta.url),
    JSON.stringify({ recipe: r.json, pins: r.pins, now: r.now }, null, 2) + "\n",
  );
}, 60_000);
