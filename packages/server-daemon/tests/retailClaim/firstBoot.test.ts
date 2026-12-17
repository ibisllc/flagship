// A retail box's first boot after a claim (retailClaim/firstBoot.ts): the seed the specializer runs
// is made on the box from the claimed recipe with the release's committed preseed engine, and the
// daemon runs the claim service alone until that first boot has finished.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { ed, signAuthCode, signInstallBlob, type AuthCode, type InstallBlob, type Keypair } from "@flagship/protocol";
import { firstBootRestartRefusal, retailBootMode, retailSeedFromRecipe } from "../../src/retailClaim/firstBoot.js";
import { claimedRecipeVerifies, verifyClaimRecipe } from "../../src/retailClaim/recipe.js";
import { testRecipeChain } from "../../../flagship-builder/tests/helpers/recipeChain.js";

const ENGINE = readFileSync(fileURLToPath(new URL("../../../flagship-builder/engine/preseed-engine.js", import.meta.url)), "utf8");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (byte: number): Keypair => {
  const priv = new Uint8Array(32).fill(byte);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
};
function wire(v: unknown): unknown {
  if (v instanceof Uint8Array) return hex(v);
  if (Array.isArray(v)) return v.map(wire);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, wire(x)]));
  return v;
}

let chain: Awaited<ReturnType<typeof testRecipeChain>>;
beforeAll(async () => {
  chain = await testRecipeChain(1_800_000_000_000);
});

/** A recipe as the phone sends it in a claim: `{blob, blobSignature, authPin, recipeTrust}`. */
function claimedRecipe(): string {
  const irk = kp(0x11);
  const t0 = 1_800_000_000_000;
  const c: AuthCode = {
    version: 1,
    serial: "retail-serial-1-xxxx",
    username: "harry",
    serverName: "home",
    serverDomain: "home.harry.flagship.services",
    delegatedPubKey: kp(0x61).publicKey,
    userPubKey: irk.publicKey,
    issuedAt: t0,
    expiresAt: t0 + 6 * 3600_000,
    adminRootPubKey: kp(0x22).publicKey,
  };
  const blob: InstallBlob = {
    version: 2,
    serverDomain: c.serverDomain,
    username: "harry",
    serverName: "home",
    phoneDelegatedPubKey: c.delegatedPubKey,
    registrationUrl: "https://flagshipserver.com/api/server/register",
    authCode: c,
    authCodeUserSignature: signAuthCode(c, irk),
    installerGitRef: "a".repeat(40),
    rckPubKey: kp(0x71).publicKey,
    bootUnlockMode: "approve",
  };
  return JSON.stringify({ blob: wire(blob), blobSignature: hex(signInstallBlob(blob, irk)), ...chain.siblings(blob) });
}

describe("retail first-boot seed", () => {
  it("is the specializer's seed for the recipe the claim took, with a bootstrap that keeps keyd's key", () => {
    const recipe = claimedRecipe();
    expect(verifyClaimRecipe(recipe, 1_800_000_000_001, chain.pins)).toMatchObject({ ok: true, serverDomain: "home.harry.flagship.services" });
    const seed = retailSeedFromRecipe(recipe, ENGINE);
    expect(seed.version).toBe(1);
    const blob = Buffer.from(seed.recipeBase64, "base64");
    expect(createHash("sha256").update(blob).digest("hex")).toBe(seed.recipeSha256);
    const parsed = JSON.parse(blob.toString("utf8"));
    expect(parsed.serverDomain).toBe("home.harry.flagship.services");
    expect(parsed.authCode.serial).toBe("retail-serial-1-xxxx");
    expect(parsed.blobSignatureHex).toMatch(/^[0-9a-f]{128}$/);
    const bootstrap = Buffer.from(seed.bootstrapBase64, "base64").toString("utf8");
    expect(bootstrap.startsWith("#!/bin/bash")).toBe(true);
    expect(bootstrap).toContain('if [ "${FLAGSHIP_BOX_KEY_IN_KEYD:-0}" = "1" ]; then');
    expect(bootstrap).toContain("install-helper.ts keyd-public-key --keyd-socket");
    expect(bootstrap).toContain(`echo "approve" > /boot/flagship-boot-unlock-mode`);
  });

  it("refuses a recipe the engine cannot read and an engine that is not one", () => {
    expect(() => retailSeedFromRecipe("{}", ENGINE)).toThrow();
    expect(() => retailSeedFromRecipe(claimedRecipe(), "var x = 1;")).toThrow("the preseed engine did not load");
  });
});

describe("retail boot mode", () => {
  it("serves only once a claim's first boot finished; otherwise the claim service runs alone", () => {
    expect(retailBootMode("unclaimed", false)).toBe("claim-only");
    expect(retailBootMode("unclaimed", true)).toBe("claim-only");
    expect(retailBootMode("locked", true)).toBe("claim-only");
    expect(retailBootMode("claimed", false)).toBe("claim-only");
    expect(retailBootMode("claimed", true)).toBe("serve");
  });
});

describe("the claim helper's restart into a first boot", () => {
  const verify = (t: string) => claimedRecipeVerifies(t, chain.pins);
  let ok: Parameters<typeof firstBootRestartRefusal>[0];
  beforeAll(() => {
    ok = { retailImage: true, lifecycle: "claimed", firstBootDone: false, recipeText: claimedRecipe(), verify };
  });

  it("restarts only a claimed retail box with a recipe that verifies and no first boot yet", () => {
    expect(firstBootRestartRefusal(ok)).toBeNull();
    expect(firstBootRestartRefusal({ ...ok, retailImage: false })).toBe("not a retail image");
    expect(firstBootRestartRefusal({ ...ok, lifecycle: "unclaimed" })).toBe("the box is not claimed");
    expect(firstBootRestartRefusal({ ...ok, lifecycle: "locked" })).toBe("the box is not claimed");
    expect(firstBootRestartRefusal({ ...ok, firstBootDone: true })).toBe("the first boot already ran");
    expect(firstBootRestartRefusal({ ...ok, recipeText: null })).toBe("no claimed recipe");
  });

  it("a recipe the claim account wrote itself, or changed, does not verify", () => {
    const r = JSON.parse(claimedRecipe());
    r.blob.serverName = "other";
    expect(firstBootRestartRefusal({ ...ok, recipeText: JSON.stringify(r) })).toBe("the claimed recipe does not verify");
    expect(firstBootRestartRefusal({ ...ok, recipeText: "{}" })).toBe("the claimed recipe does not verify");
  });
});
