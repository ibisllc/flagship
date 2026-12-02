#!/usr/bin/env node
// domain-connect-key — the RSA key `.com` signs Domain Connect apply links with (control-plane domainConnect.ts).
//
//   node scripts/domain-connect-key.mjs new <file>   write a fresh RSA-2048 PKCS#8 PEM to <file> (0600, refuses to
//                                                    overwrite) and print the TXT records to publish
//   node scripts/domain-connect-key.mjs txt <file>   print the TXT records for an existing key
//
// The private key goes only to `npx wrangler secret put DOMAIN_CONNECT_PRIVATE_KEY_PEM < <file>` (in apps/com). The
// public half is published as TXT records at _dck1.domainconnect.flagshipserver.com, one per `p=` piece, DNS only.
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const [cmd, file] = process.argv.slice(2);
if (!file || (cmd !== "new" && cmd !== "txt")) {
  console.error("usage: domain-connect-key.mjs new|txt <file>");
  process.exit(2);
}
if (cmd === "new") {
  if (existsSync(file)) {
    console.error(`${file} exists; refusing to overwrite`);
    process.exit(1);
  }
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  writeFileSync(file, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
}
const spki = createPublicKey(createPrivateKey(readFileSync(file, "utf8"))).export({ type: "spki", format: "der" }).toString("base64");
const pieces = spki.match(/.{1,200}/g);
console.log("TXT records at _dck1.domainconnect.flagshipserver.com (DNS only):");
pieces.forEach((d, i) => console.log(`  p=${i + 1},a=RS256,d=${d}`));
