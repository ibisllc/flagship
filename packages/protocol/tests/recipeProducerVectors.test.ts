/** The phone producers of a recipe's trust chain (pq-suites.md §31.9) match these; Kotlin reads the same file. */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verifyCredentialSignature } from "../src/credential.js";
import { installBlobDigest, type InstallBlob } from "../src/installBlob.js";
import { TAG_RECIPE_DELEGATION } from "../src/recipeTrust.js";
import { canonicalJson } from "../src/webEnvelope.js";

const v = JSON.parse(readFileSync(new URL("../test-vectors/recipe-producer/vectors.json", import.meta.url), "utf8"));
const b = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const typed = (w: any): InstallBlob => ({
  ...w, phoneDelegatedPubKey: b(w.phoneDelegatedPubKey), authCodeUserSignature: b(w.authCodeUserSignature), rckPubKey: b(w.rckPubKey),
  authCode: {
    ...w.authCode, delegatedPubKey: b(w.authCode.delegatedPubKey), userPubKey: b(w.authCode.userPubKey),
    ...(w.authCode.adminRootPubKey ? { adminRootPubKey: b(w.authCode.adminRootPubKey) } : {}),
  },
});

describe("recipe producer vectors", () => {
  it("digests each install blob", () => {
    for (const { blob, digest } of v.blobs) expect(installBlobDigest(typed(blob))).toBe(digest);
  });

  it("verifies the account key's delegation", () => {
    const { sig, ...body } = v.delegation;
    expect(verifyCredentialSignature(v.accountKey, TAG_RECIPE_DELEGATION, new TextEncoder().encode(canonicalJson(body)), sig)).toBe("ok");
  });
});
