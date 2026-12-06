import { readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseRecipeAuthPin, signRecipeAuthPin, verifyRecipeAuthPin, type RecipeAuthPinBody } from "../src/recipeAuthPin.js";
import { recipeAuthPinFixture } from "./support/recipeAuthPinFixture.js";

// The native ports check their canonical bytes against `test-vectors/recipe-auth-pin/vectors.json`:
// FLAGSHIP_WRITE_VECTORS=1 rewrites it.
const read = (p: string) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const A = read("../test-vectors/auth-state/vectors.json") as {
  fixtures: { hops: Record<string, unknown>; accountId: string; stateHashes: Record<string, string>; credentials?: unknown };
  cases: Array<{ name: string; input: { hop: unknown; now?: number } }>;
};
const { secrets, state, body, enrolmentSecret, joinKey } = recipeAuthPinFixture();

describe("the recipe's account pin (§28.5, §31.6; P48)", () => {
  const pin = signRecipeAuthPin(body, secrets, { deterministic: true });
  const order = { serverDomain: body.serverDomain, serial: body.serial };

  it("verifies under the head's admin credential, for its own order only", () => {
    expect(verifyRecipeAuthPin(pin, order, state, body.issuedAt)).toBe("ok");
    expect(verifyRecipeAuthPin(pin, { ...order, serial: "other" }, state, body.issuedAt)).toBe("wrong-order");
    expect(verifyRecipeAuthPin(pin, { ...order, serverDomain: "x.y.flagship.services" }, state, body.issuedAt)).toBe("wrong-order");
  });

  it("refuses a changed pin, an unknown signer and another account's head", () => {
    expect(verifyRecipeAuthPin({ ...pin, headVersion: pin.headVersion + 1 }, order, state, body.issuedAt)).toBe("bad-signature");
    expect(verifyRecipeAuthPin({ ...pin, slot: { later: true } }, order, state, body.issuedAt)).toBe("bad-signature");
    expect(verifyRecipeAuthPin(pin, order, recipeAuthPinFixture("1".repeat(32)).state, body.issuedAt)).toBe("wrong-order");
    expect(verifyRecipeAuthPin({ ...pin, sig: { ...pin.sig, cred: "0".repeat(64) } }, order, state, body.issuedAt)).toBe("signer-unknown");
    expect(parseRecipeAuthPin({ ...pin, v: 2 })).toBe("unsupported-version");
    expect(parseRecipeAuthPin(undefined)).toBe("bad-encoding");
  });

  it("matches the shared vector", () => {
    const url = new URL("../test-vectors/recipe-auth-pin/vectors.json", import.meta.url);
    const record = [...state.records.values()][0]!;
    const want = { record, pin, joinKey: { enrolmentSecretHex: Buffer.from(enrolmentSecret).toString("hex"), ...joinKey } };
    if (process.env.FLAGSHIP_WRITE_VECTORS === "1") writeFileSync(url, JSON.stringify(want, null, 2) + "\n");
    expect(read("../test-vectors/recipe-auth-pin/vectors.json")).toEqual(JSON.parse(JSON.stringify(want)));
  });
});