#!/usr/bin/env node
import {hkdfSync} from "node:crypto";
import {readFileSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import {deriveVaultOwnerHybridKeyV3} from "../packages/protocol/dist/vault.js";
const out = fileURLToPath(new URL("../packages/protocol/test-vectors/vault-owner-v3/vectors.json", import.meta.url));
const cases = [
  ["base", Buffer.from(Array.from({length: 32}, (_, i) => i)), "a1".repeat(16), 0],
  ["other-vault", Buffer.from(Array.from({length: 32}, (_, i) => i)), "a2".repeat(16), 0],
  ["next-generation", Buffer.from(Array.from({length: 32}, (_, i) => i)), "a1".repeat(16), 1],
  ["largest-generation", Buffer.from(Array.from({length: 32}, (_, i) => i)), "a1".repeat(16), Number.MAX_SAFE_INTEGER],
  ["other-root", Buffer.alloc(32, 66), "a1".repeat(16), 0],
].map(([name, seed, vaultId, generation]) => {
  const context = `flagship/vault-owner-key/v3|${vaultId}|ed25519-mldsa65-v1|${generation}`;
  // OpenSSL HKDF is independent of the production Noble HKDF implementation.
  const edSeed = Buffer.from(hkdfSync("sha256", seed, Buffer.alloc(0), context + "|ed25519", 32));
  const mlSeed = Buffer.from(hkdfSync("sha256", seed, Buffer.alloc(0), context + "|ml-dsa-65", 32));
  const key = deriveVaultOwnerHybridKeyV3({seed}, vaultId, generation);
  const secretKeyHex = Buffer.concat([edSeed, mlSeed]).toString("hex");
  if (Buffer.from(key.secretKey).toString("hex") !== secretKeyHex) throw Error("independent HKDF vector mismatch");
  const publicKeyHex = Buffer.from(key.publicKey).toString("hex"); key.secretKey.fill(0);
  return {name, umkSeedHex: seed.toString("hex"), vaultId, generation, edSeedHex: edSeed.toString("hex"), mlDsaSeedHex: mlSeed.toString("hex"), secretKeyHex, publicKeyHex};
});
const text = JSON.stringify({version: 3, cases}, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(out, "utf8") !== text) {process.stderr.write("Vault owner v3 vectors differ\n"); process.exitCode = 1;}
} else writeFileSync(out, text);
