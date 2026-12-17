// `tsc -b` does not cover apps/com, and the Worker is bundled without a typecheck: a missing import only fails when its
// route runs. This fails on any name apps/com/src uses without defining it (its other type errors are not judged here).
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

describe("apps/com names", () => {
  it("uses no undefined name", () => {
    const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
    const r = spawnSync(process.execPath, [tsc, "-p", "tsconfig.json", "--noEmit", "--pretty", "false"], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      encoding: "utf8",
    });
    expect(r.error).toBeUndefined();
    expect(r.stdout.split("\n").filter((l) => /^src\/.*error TS(2304|2552):/.test(l))).toEqual([]);
  }, 180_000);
});
