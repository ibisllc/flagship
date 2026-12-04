/**
 * `node healthBootSign.js <tagged report file> <boot key PEM> <boot ML-DSA seed file>`: the health timer's signer
 * when keyd cannot answer (healthReporter.ts). The boot key signs the tagged report, and with its ML-DSA-65 half
 * (`/boot/flagship-boot-mldsa.key`, pq-suites.md §19.1) a hybrid signature too, which `.com` takes under the boot key's
 * v3 material the STK vouched for (serverHealth.ts; 0.5 gate B-1, owner answer Q-B1-3). Prints
 * `{"signature":hex,"hybrid":hex}` (no `hybrid` when the box has no ML-DSA half). Only the box's own files are read;
 * nothing leaves the box here.
 */
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { ed, hybridSign, TAG_BOX_HEALTH } from "@flagship/protocol";
import { seedFromPkcs8Pem } from "./bootPq.js";

const PREFIX = `${TAG_BOX_HEALTH}|`;

export function signHealthWithBootKey(tagged: Uint8Array, bootSeed: Uint8Array, mldsaSeedHex: string | null): { signature: string; hybrid?: string } {
  if (!Buffer.from(tagged).toString("utf8").startsWith(PREFIX) || tagged.length <= PREFIX.length) throw new Error("not a tagged box health report");
  const signature = Buffer.from(ed.sign(tagged, bootSeed)).toString("hex");
  if (!mldsaSeedHex || !/^[0-9a-f]{64}$/.test(mldsaSeedHex)) return { signature };
  const sk = new Uint8Array(64);
  sk.set(bootSeed, 0);
  sk.set(Buffer.from(mldsaSeedHex, "hex"), 32);
  try {
    return { signature, hybrid: Buffer.from(hybridSign(sk, TAG_BOX_HEALTH, tagged)).toString("hex") };
  } finally {
    sk.fill(0);
  }
}

function main(argv: string[]): void {
  const [file, pem, mldsa] = argv;
  if (!file || !pem) throw new Error("usage: healthBootSign <tagged file> <boot key PEM> [<ML-DSA seed file>]");
  let seedHex: string | null = null;
  try {
    seedHex = mldsa ? readFileSync(mldsa, "utf8").trim() : null;
  } catch {
    seedHex = null;
  }
  const bootSeed = seedFromPkcs8Pem(readFileSync(pem, "utf8"));
  try {
    process.stdout.write(JSON.stringify(signHealthWithBootKey(readFileSync(file), bootSeed, seedHex)));
  } finally {
    bootSeed.fill(0);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
