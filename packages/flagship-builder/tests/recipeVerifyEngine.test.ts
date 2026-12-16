import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";

// The Studios run this bundle in a bare engine: nothing but ECMAScript.
describe("the recipe verifier bundle", () => {
  it("builds and runs with no host APIs", () => {
    const out = join(mkdtempSync(join(tmpdir(), "rv-")), "recipe-verify.js");
    execFileSync("npm", ["run", "-s", "bundle:recipe-verify", "--", `--outfile=${out}`], { cwd: join(__dirname, "..") });
    // The committed copy the Studios embed: rebuild with `npm run bundle:recipe-verify`.
    expect(readFileSync(join(__dirname, "../engine/recipe-verify.js"), "utf8")).toBe(readFileSync(out, "utf8"));
    const ctx = createContext({}) as { FlagshipRecipeTrust: { verifyRecipeChain(json: string, now: number): string } };
    runInContext(readFileSync(out, "utf8"), ctx as never);
    const recipe = JSON.stringify({ blob: { version: 2 } });
    expect(JSON.parse(ctx.FlagshipRecipeTrust.verifyRecipeChain(recipe, 0))).toEqual({ ok: false, reason: "bad-encoding" });
  }, 60_000);
});
