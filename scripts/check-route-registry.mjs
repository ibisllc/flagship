#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

export function checkRouteRegistry(source, filename = "controlPlaneRoutes.ts") {
  const file = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const registries = [];
  function visit(node) {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === "ROUTE_RE") registries.push(node);
    ts.forEachChild(node, visit);
  }
  visit(file);
  if (registries.length !== 1 || !registries[0].initializer || !ts.isObjectLiteralExpression(registries[0].initializer))
    return ["expected one static ROUTE_RE object"];
  const seen = new Set(), errors = [];
  for (const property of registries[0].initializer.properties) {
    const line = file.getLineAndCharacterOfPosition(property.getStart(file)).line + 1;
    if (!ts.isPropertyAssignment(property) || (!ts.isIdentifier(property.name) && !ts.isStringLiteral(property.name))) {
      errors.push(`${filename}:${line}: ROUTE_RE entries must have explicit static names`);
      continue;
    }
    const name = property.name.text;
    if (seen.has(name)) errors.push(`${filename}:${line}: duplicate route key ${name}`);
    seen.add(name);
  }
  if (seen.size === 0) errors.push("ROUTE_RE has no named routes");
  return errors;
}

export function main(argv) {
  if (argv.length !== 0 && (argv.length !== 2 || argv[0] !== "--source")) throw new Error("usage: check-route-registry.mjs [--source <file>]");
  const filename = argv.length ? resolve(argv[1]) : fileURLToPath(new URL("../apps/com/src/controlPlaneRoutes.ts", import.meta.url));
  const errors = checkRouteRegistry(readFileSync(filename, "utf8"), filename);
  if (errors.length) throw new Error(errors.join("\n"));
  process.stdout.write("route-registry: OK\n");
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { main(process.argv.slice(2)); }
  catch (error) { process.stderr.write(`route-registry: ${error.message}\n`); process.exitCode = 1; }
}
