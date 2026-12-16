/**
 * Builder: loadBlob signature + expiry contract.
 *
 * These tests prove the Builder refuses to consume an InstallBlob whose
 * phone-signed bytes don't verify, or whose authCode has already
 * expired. They use the production `signInstallBlob` helper so the
 * canonical-bytes layout is exercised, not mocked.
 */
import { describe, it, expect } from "vitest";
import {
  signInstallBlob,
  type InstallBlob,
  type AuthCode,
} from "@flagship/protocol";
import { ed } from "@flagship/protocol";
import { BuilderLoadError, loadBlobFromString } from "../src/loadBlob.js";
import { testRecipeChain } from "./helpers/recipeChain.js";

const chain = await testRecipeChain();

function makeKeypair(seedByte: number) {
  const sk = new Uint8Array(32).fill(seedByte);
  return { privateKey: sk, publicKey: ed.getPublicKey(sk) };
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function buildSignedRecipe(opts: {
  authExpiresAt: number;
  irkSeed?: number;
  delegateSeed?: number;
  rckSeed?: number;
  bootUnlockMode?: "auto" | "approve";
  adminRoot?: boolean;
}): { json: string; userPubKey: Uint8Array } {
  const irk = makeKeypair(opts.irkSeed ?? 7);
  const delegate = makeKeypair(opts.delegateSeed ?? 8);
  const rck = makeKeypair(opts.rckSeed ?? 9);
  const adminRoot = makeKeypair(10);
  const authCode: AuthCode = {
    version: 1,
    serial: "01TESTABCDEF",
    username: "harry",
    serverName: "home",
    serverDomain: "home.harry.flagship.services",
    delegatedPubKey: delegate.publicKey,
    userPubKey: irk.publicKey,
    issuedAt: opts.authExpiresAt - 60 * 60_000, // 1h before expiry
    expiresAt: opts.authExpiresAt,
    ...(opts.adminRoot ? { adminRootPubKey: adminRoot.publicKey } : {}),
  };
  const blob: InstallBlob = {
    version: 2,
    serverDomain: authCode.serverDomain,
    username: authCode.username,
    serverName: authCode.serverName,
    phoneDelegatedPubKey: delegate.publicKey,
    registrationUrl: "https://flagship.services/api/server/register",
    authCode,
    authCodeUserSignature: new Uint8Array(64), // not verified by the Builder
    installerGitRef: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    rckPubKey: rck.publicKey,
    ...(opts.bootUnlockMode ? { bootUnlockMode: opts.bootUnlockMode } : {}),
  };
  const sig = signInstallBlob(blob, irk);
  const json = JSON.stringify({
    version: 2,
    serverDomain: blob.serverDomain,
    username: blob.username,
    serverName: blob.serverName,
    phoneDelegatedPubKey: bytesToHex(blob.phoneDelegatedPubKey),
    registrationUrl: blob.registrationUrl,
    authCode: {
      version: 1,
      serial: authCode.serial,
      username: authCode.username,
      serverName: authCode.serverName,
      serverDomain: authCode.serverDomain,
      delegatedPubKey: bytesToHex(authCode.delegatedPubKey),
      userPubKey: bytesToHex(authCode.userPubKey),
      issuedAt: authCode.issuedAt,
      expiresAt: authCode.expiresAt,
      ...(authCode.adminRootPubKey
        ? { adminRootPubKey: bytesToHex(authCode.adminRootPubKey) }
        : {}),
    },
    authCodeUserSignature: bytesToHex(blob.authCodeUserSignature),
    installerGitRef: blob.installerGitRef,
    rckPubKey: bytesToHex(blob.rckPubKey),
    ...(opts.bootUnlockMode ? { bootUnlockMode: opts.bootUnlockMode } : {}),
    blobSignatureHex: bytesToHex(sig),
    // An expired recipe is refused before its chain is looked at.
    ...(opts.authExpiresAt > Date.now() ? chain.siblings(blob) : {}),
  });
  return { json, userPubKey: irk.publicKey };
}

const load = (json: string) => loadBlobFromString(json, { kind: "stdin" }, { account: "harry", trustPins: chain.pins });

describe("loadBlobFromString", () => {
  it("refuses a phone-signed recipe without a chain, and a chain under other roots", () => {
    const { json } = buildSignedRecipe({ authExpiresAt: Date.now() + 60 * 60_000 });
    const bare = JSON.parse(json) as Record<string, unknown>;
    delete bare.recipeTrust;
    expect(() => load(JSON.stringify(bare))).toThrow(/trust-missing/);
    expect(() => loadBlobFromString(json, { kind: "stdin" }, { account: "harry" })).toThrow(/signature chain/);
  });

  it("accepts a signed v2 blob whose authCode is still fresh", () => {
    const future = Date.now() + 6 * 60 * 60_000; // 6h ahead
    const { json } = buildSignedRecipe({ authExpiresAt: future });
    const loaded = load(json);
    expect(loaded.blob.version).toBe(2);
    expect(loaded.blob.serverDomain).toBe("home.harry.flagship.services");
    expect(loaded.blob.authCode.expiresAt).toBe(future);
  });

  it("accepts (verifies) a blob carrying bootUnlockMode", () => {
    // The signature covers this field; parseInstallBlob MUST reconstruct it
    // or verify fails. Proves the builder round-trip is signature-safe.
    const future = Date.now() + 6 * 60 * 60_000;
    const { json } = buildSignedRecipe({
      authExpiresAt: future,
      bootUnlockMode: "approve",
    });
    const loaded = load(json);
    expect(loaded.blob.bootUnlockMode).toBe("approve");
  });

  it("accepts and preserves an admin-root-gated auth code", () => {
    const future = Date.now() + 6 * 60 * 60_000;
    const { json } = buildSignedRecipe({ authExpiresAt: future, adminRoot: true });
    const loaded = load(json);
    expect(loaded.blob.authCode.adminRootPubKey).toEqual(makeKeypair(10).publicKey);
  });

  it("accepts the issued envelope { blob, blobSignature } (what .com/website hand out)", () => {
    const future = Date.now() + 6 * 60 * 60_000;
    const { json } = buildSignedRecipe({ authExpiresAt: future });
    const flat = JSON.parse(json) as Record<string, unknown>;
    const blobSignature = flat.blobSignatureHex as string;
    delete flat.blobSignatureHex;
    const { authPin, recipeTrust, ...blob } = flat;
    const envelope = JSON.stringify({ blob, blobSignature, authPin, recipeTrust });
    const loaded = load(envelope);
    expect(loaded.blob.serverDomain).toBe("home.harry.flagship.services");
    expect(loaded.blobSignatureHex).toBe(blobSignature);
  });

  it("refuses a blob whose authCode is expired", () => {
    const past = Date.now() - 60 * 60_000; // 1h ago
    const { json } = buildSignedRecipe({ authExpiresAt: past });
    expect(() => load(json)).toThrow(BuilderLoadError);
    try {
      load(json);
    } catch (e) {
      expect((e as BuilderLoadError).code).toBe("expired");
    }
  });

  it("refuses a v1 blob (rejects with malformed/missing-field)", () => {
    const future = Date.now() + 60 * 60_000;
    const { json } = buildSignedRecipe({ authExpiresAt: future });
    const v1 = json.replace('"version":2', '"version":1');
    expect(() => load(v1)).toThrow(BuilderLoadError);
  });

  it("refuses a blob whose blobSignatureHex doesn't verify", () => {
    const future = Date.now() + 60 * 60_000;
    const { json } = buildSignedRecipe({ authExpiresAt: future });
    // Flip one byte in the signature.
    const tampered = json.replace(/"blobSignatureHex":"([0-9a-f]{4})/, '"blobSignatureHex":"ffff');
    expect(() => load(tampered)).toThrow(BuilderLoadError);
    try {
      load(tampered);
    } catch (e) {
      expect((e as BuilderLoadError).code).toBe("bad-signature");
    }
  });

  it("refuses malformed JSON", () => {
    expect(() => load("{")).toThrow(BuilderLoadError);
    expect(() => load("[]")).toThrow(BuilderLoadError);
    expect(() => load("null")).toThrow(BuilderLoadError);
  });

  it("refuses a blob missing blobSignatureHex", () => {
    const future = Date.now() + 60 * 60_000;
    const { json } = buildSignedRecipe({ authExpiresAt: future });
    const noSig = json.replace(/,"blobSignatureHex":"[0-9a-f]+"/, "");
    expect(() => load(noSig)).toThrow(BuilderLoadError);
  });
});

