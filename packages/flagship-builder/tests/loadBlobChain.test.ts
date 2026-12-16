import { readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { InstallBlob } from "@flagship/protocol";
import { loadBlobFromString, parseInstallBlob } from "../src/loadBlob.js";
import { testRecipeChain } from "./helpers/recipeChain.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);

/** A browser-made recipe: no account-key signature, the chain beside it. */
async function chainRecipe(now = Date.now()) {
  const chain = await testRecipeChain(now);
  const serial = "01ABCDEF", serverDomain = "home.alice.flagship.services";
  const authCode = { version: 1, serial, username: "alice", serverName: "home", serverDomain, delegatedPubKey: seed(5), userPubKey: seed(6), issuedAt: now, expiresAt: now + 3_600_000 };
  const blob = {
    version: 2, serverDomain, username: "alice", serverName: "home", phoneDelegatedPubKey: seed(5),
    registrationUrl: "https://flagshipserver.com/api/server/register", authCode,
    authCodeUserSignature: new Uint8Array(64), installerGitRef: "a".repeat(40), rckPubKey: seed(7),
  } as InstallBlob;
  const json = JSON.stringify({
    blob: {
      ...blob,
      phoneDelegatedPubKey: hex(blob.phoneDelegatedPubKey),
      authCode: { ...authCode, delegatedPubKey: hex(authCode.delegatedPubKey), userPubKey: hex(authCode.userPubKey) },
      authCodeUserSignature: "00".repeat(64),
      rckPubKey: hex(blob.rckPubKey),
    },
    blobSignature: "00".repeat(64),
    ...chain.siblings(blob),
  });
  return { json, pins: chain.pins, now };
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

describe("the recipe chain", () => {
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
  // The same roots vouch for the phone-signed recipes RecipeTests.cs pins.
  const chain = await testRecipeChain(r.now);
  const cs = readFileSync(new URL("../../../apps/builder-windows/tests/RecipeTests.cs", import.meta.url), "utf8");
  const goldens = [
    /GoldenJson = """([\s\S]*?)""";/.exec(cs)![1]!,
    JSON.parse(/ApproveGoldenJson =\s*(".*");/.exec(cs)![1]!) as string,
    JSON.parse(/DiskEncryptionNoneGoldenJson =\s*(".*");/.exec(cs)![1]!) as string,
  ];
  const phone = Object.fromEntries(goldens.map((text) => {
    const blob = parseInstallBlob(JSON.parse(text))!;
    return [blob.serverDomain, chain.siblings(blob)];
  }));
  writeFileSync(
    new URL("../../../apps/builder-windows/tests/fixtures/recipe-chain.json", import.meta.url),
    JSON.stringify({ recipe: r.json, pins: chain.pins, now: r.now, phone }, null, 2) + "\n",
  );
}, 60_000);
