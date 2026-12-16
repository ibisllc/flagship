// The webapp's half of a browser-only owner's server creation (lib/browserCreate.js; Q01 P34). The recovery window's half
// is in recoverySurfaceFlows.test.ts; these pin the pure parts to the protocol package and the recipe's shape.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deriveJoinKey, rckRegisterServerRef } from "@flagship/protocol";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { joinKeyPublic, mintBrowserRecipe, rckRegisterServerRef as webRef, ZERO_SIGNATURE_HEX } from "../public/webapp/lib/browserCreate.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(__dirname, "../public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

describe("browser server creation, the webapp's side", () => {
  it("derives the slot key and the routing-key reference exactly as the protocol package does", async () => {
    const secret = new Uint8Array(32).map((_, i) => i * 7 + 1);
    const k = deriveJoinKey(secret);
    expect(await joinKeyPublic(secret)).toEqual({ edPub: k.pub.edPub, mldsaPub: k.pub.mldsaPub });
    expect(webRef("Home.Quiet-Harbour.flagship.services")).toBe(rckRegisterServerRef("home.quiet-harbour.flagship.services"));
  });

  it("sends the two commands to .com and writes the recipe with the pin and the enrolment secret", async () => {
    const calls: Array<{ url: string; body: any }> = [];
    const fetchImpl = async (url: string, init: { body: string }) => {
      calls.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify(url.endsWith("/issue") ? { recipeAccount: { v: 1, account: {} } } : {}), { status: 200 });
    };
    let asked: any;
    const code = { version: 1, serial: "01ABCDEF0123456789", username: "quiet-harbour", serverName: "home", serverDomain: "home.quiet-harbour.flagship.services", delegatedPubKey: "11".repeat(32), userPubKey: "ab".repeat(32), issuedAt: 1, expiresAt: 2 };
    const recipe = await mintBrowserRecipe({
      session: { username: "quiet-harbour", credential: {} },
      inputs: { serverName: "home", bootUnlockMode: "approve", recipeTtlMs: 3_600_000 },
      createWithSurface: async (a: any) => ((asked = a), { authPin: { v: 1 }, delegation: { v: 1 }, credential: { v: 1 }, blob: { authCode: code, serverDomain: code.serverDomain }, serverCreate: { op: "com.server-create" }, rckRegister: { op: "com.rck-register" }, authCode: code }),
      fetchImpl: fetchImpl as never,
      apex: "https://flagshipserver.com",
      commit: "c".repeat(40),
    });
    expect(asked.account).toBe("quiet-harbour");
    expect(asked.create.name).toBe("home");
    expect(asked.create.unlockMode).toBe("approve");
    expect(asked.create.joinKey.edPub).toMatch(/^[0-9a-f]{64}$/);
    expect(calls.map((c) => c.url)).toEqual(["https://flagshipserver.com/api/auth-code/issue", "https://flagshipserver.com/api/routing/register-rck"]);
    expect(calls[0]!.body).toEqual({ code, command: { op: "com.server-create" } });
    expect(calls[1]!.body).toEqual({ command: { op: "com.rck-register" }, subdomain: code.serverDomain });
    // The secret the slot key came from rides the recipe, and the slot key the surface reserved derives from it.
    expect(await joinKeyPublic(Uint8Array.from(Buffer.from(recipe.enrollmentKeyHex, "hex")))).toEqual(asked.create.joinKey);
    expect(recipe.authPin).toEqual({ v: 1 });
    expect(asked.create.installerGitRef).toBe("c".repeat(40));
    expect(recipe.blob).toEqual({ authCode: code, serverDomain: code.serverDomain });
    expect(recipe.recipeTrust).toEqual({ v: 1, account: {}, delegation: { v: 1 }, credential: { v: 1 } });
    expect(recipe.blobSignature).toBe(ZERO_SIGNATURE_HEX);
  });

  it("a session with no credential makes nothing", async () => {
    await expect(mintBrowserRecipe({ session: { username: "x" }, inputs: { serverName: "home" } })).rejects.toMatchObject({ code: "no-credential" });
    void hex;
  });
});
