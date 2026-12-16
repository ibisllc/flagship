// Builds the Studios' recipe verifier (src/recipeVerifyEngine.ts) as one script for JavaScriptCore and Jint.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { transformAsync } from "@babel/core";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv.find((a) => a.startsWith("--outfile="))?.slice(10) ?? join(root, "engine/recipe-verify.js");
const entry = process.argv.find((a) => a.startsWith("--entry="))?.slice(8) ?? "src/recipeVerifyEngine.ts";

const bundle = await build({
  absWorkingDir: root, entryPoints: [entry], bundle: true, platform: "neutral", mainFields: ["module", "main"],
  format: "iife", target: "es2020", legalComments: "none", inject: ["./src/engineShims.js"], write: false,
});
const { code } = await transformAsync(bundle.outputFiles[0].text, {
  babelrc: false, configFile: false, compact: false, plugins: [join(root, "engine.bigint.babel.cjs")],
});
writeFileSync(out, code + "\n");
