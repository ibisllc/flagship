#!/usr/bin/env node
// head-receipt-key — makes `.com`'s head-receipt key and its certificate (docs/architecture-v2/pq-suites.md §26.7.1).
//
// The receipt key is a hybrid pair (Ed25519 + ML-DSA-65) the `.com` Worker holds as the secret HEAD_RECEIPT_KEY; it
// signs head receipts and recovery decisions and nothing else. The cold CA key certifies it for at most 90 days:
// the YubiKey's Ed25519 half (PIV slot 9c) and the release ML-DSA seed (age-encrypted to the YubiKeys,
// scripts/pq-release-key.mjs), whose hybrid key id is CA_LEASE_PQ_PIN. Only the owner runs this, at a ceremony.
//
// Usage:
//   node scripts/head-receipt-key.mjs make --out <file>
//        a new receipt key; its 128-hex secret goes to <file> (mode 0600, never overwritten). Then
//        `npx wrangler secret put HEAD_RECEIPT_KEY < <file>` in apps/com, and shred the file.
//   node scripts/head-receipt-key.mjs statement (--secret-file <file> | --ed-pub <hex> --mldsa-pub <hex>)
//        [--not-before <ISO date|ms>] [--days <1..90>] [--out <statement.json>]
//        prints the certificate statement the CA key signs (writes it to --out when given)
//   node scripts/head-receipt-key.mjs certify --statement <statement.json>
//        [--signing-key yubikey-piv:slot=9c] [--key-file <age file>] [--identity <stubs>] [--fake-yubikey <dir>]
//        signs the statement with the cold CA key (PIN + touch), checks it against CA_LEASE_PQ_PIN and adds the
//        certificate to release/head-receipt-keys.json
//
// Exit codes: 0 ok, 1 error, 2 usage.
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CA_LEASE_PQ_PIN,
  mldsa65PublicKey,
  RECEIPT_KEY_MAX_SPAN_MS,
  receiptKeyCertBytes,
  receiptKeyCertStatement,
  receiptKeyFromSecret,
  signReceiptKeyCertExternal,
  verifyReceiptKeyCert,
} from "@flagship/protocol";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO = path.resolve(HERE, "..");
export const CERTS_FILE = path.join(REPO, "release", "head-receipt-keys.json");
const DAY = 86_400_000;

export class UsageError extends Error {}

export function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  const flags = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!a.startsWith("--")) throw new UsageError(`unexpected argument ${a}`);
    const v = rest[i + 1];
    if (v === undefined || v.startsWith("--")) throw new UsageError(`${a} needs a value`);
    const k = a.slice(2);
    if (k === "identity") (flags.identity ??= []).push(v);
    else flags[k] = v;
    i++;
  }
  return { cmd, flags };
}

/** A new receipt key: the secret's hex and its public halves. */
export function makeReceiptKey(rand = randomBytes) {
  const secret = new Uint8Array(rand(64));
  const k = receiptKeyFromSecret(secret);
  return { secretHex: Buffer.from(secret).toString("hex"), keyId: k.keyId, edPub: k.edPub, mldsaPub: k.mldsaPub };
}

export function parseTime(v, now) {
  if (v === undefined) return now;
  if (/^\d+$/.test(v)) return Number(v);
  const t = Date.parse(v);
  if (Number.isNaN(t)) throw new UsageError(`bad time ${v}`);
  return t;
}

/** The statement for a receipt public key, from the secret file or the two public halves. */
export function buildStatement(flags, now = Date.now()) {
  let pub;
  if (flags["secret-file"]) {
    const hex = fs.readFileSync(flags["secret-file"], "utf8").trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(hex)) throw new UsageError("the secret file must hold 128 hex characters");
    pub = receiptKeyFromSecret(Buffer.from(hex, "hex")).publicKey;
  } else if (flags["ed-pub"] && flags["mldsa-pub"]) {
    if (!/^[0-9a-f]{64}$/.test(flags["ed-pub"]) || !/^[0-9a-f]{3904}$/.test(flags["mldsa-pub"])) throw new UsageError("bad --ed-pub or --mldsa-pub");
    pub = Buffer.concat([Buffer.from(flags["ed-pub"], "hex"), Buffer.from(flags["mldsa-pub"], "hex")]);
  } else {
    throw new UsageError("statement needs --secret-file, or --ed-pub and --mldsa-pub");
  }
  const days = flags.days === undefined ? 90 : Number(flags.days);
  if (!Number.isInteger(days) || days < 1 || days * DAY > RECEIPT_KEY_MAX_SPAN_MS) throw new UsageError("--days must be 1 to 90");
  const notBefore = parseTime(flags["not-before"], now);
  return receiptKeyCertStatement(new Uint8Array(pub), notBefore, notBefore + days * DAY);
}

export function describeStatement(s) {
  return [
    "Head-receipt key certificate statement (pq-suites.md §26.7.1):",
    `  key id      ${s.keyId}`,
    `  Ed25519     ${s.edPub}`,
    `  valid from  ${new Date(s.notBefore).toISOString()}`,
    `  valid until ${new Date(s.notAfter).toISOString()}`,
    "",
    "The CA key signs exactly these bytes:",
    Buffer.from(receiptKeyCertBytes(s)).toString("utf8").replace(s.mldsaPub, `${s.mldsaPub.slice(0, 32)}…(${s.mldsaPub.length / 2} bytes)`),
  ].join("\n");
}

/** Signs a statement with the CA halves and checks the certificate under `pin` before returning it. */
export async function certifyStatement({ statement, ed, mldsaSeed, pin = CA_LEASE_PQ_PIN, now = Date.now() }) {
  const ca = { edPub: ed.pubHex, mldsaPub: Buffer.from(mldsa65PublicKey(mldsaSeed)).toString("hex") };
  const cert = await signReceiptKeyCertExternal(statement, ca, ed.sign, mldsaSeed);
  const v = verifyReceiptKeyCert(cert, { keyIds: pin.keyIds }, now);
  if (!v.ok) throw new Error(`the new certificate does not verify under the pinned CA key (${v.code}); nothing written`);
  return cert;
}

/** Adds a certificate to the committed list (one entry per key id and window). */
export function addCert(cert, file = CERTS_FILE) {
  const doc = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : { certs: [] };
  doc.certs = (doc.certs ?? []).filter((c) => !(c.keyId === cert.keyId && c.notBefore === cert.notBefore && c.notAfter === cert.notAfter));
  doc.certs.push(cert);
  doc.certs.sort((a, b) => a.notBefore - b.notBefore);
  fs.writeFileSync(file, JSON.stringify(doc, null, 2) + "\n");
  return doc.certs.length;
}

async function main(argv, out = (s) => process.stdout.write(s + "\n")) {
  const { cmd, flags } = parseArgs(argv);
  if (cmd === "make") {
    if (!flags.out) throw new UsageError("make needs --out <file>");
    if (fs.existsSync(flags.out)) throw new UsageError(`${flags.out} exists; refusing to overwrite a key`);
    const k = makeReceiptKey();
    fs.writeFileSync(flags.out, k.secretHex + "\n", { mode: 0o600, flag: "wx" });
    out(`Receipt key ${k.keyId} written to ${flags.out} (0600).`);
    out("Next: `npx wrangler secret put HEAD_RECEIPT_KEY < <file>` in apps/com, then `statement --secret-file <file>`, then shred it.");
    return;
  }
  if (cmd === "statement") {
    const s = buildStatement(flags);
    out(describeStatement(s));
    if (flags.out) fs.writeFileSync(flags.out, JSON.stringify(s, null, 2) + "\n", { flag: "wx" });
    return;
  }
  if (cmd === "certify") {
    if (!flags.statement) throw new UsageError("certify needs --statement <file>");
    const statement = JSON.parse(fs.readFileSync(flags.statement, "utf8"));
    const rk = await import(pathToFileURL(path.join(HERE, "pq-release-key.mjs")).href);
    const ed = await rk.loadEd25519Signer(flags["signing-key"] ?? "yubikey-piv:slot=9c");
    const vault = rk.vaultFromFlags({ fakeYubikey: flags["fake-yubikey"], identities: flags.identity ?? [] });
    out(describeStatement(statement));
    out("Opening the release ML-DSA key: PIN and touch on a YubiKey.");
    const cert = await rk.withSeed(vault, flags["key-file"] ?? rk.DEFAULT_KEY_FILE, async (seed) => {
      out("Signing: approve on the YubiKey (PIN, then touch).");
      return certifyStatement({ statement, ed, mldsaSeed: seed });
    });
    const n = addCert(cert);
    out(`Certified ${cert.keyId}; ${CERTS_FILE} now lists ${n}. Commit it, then deploy .com.`);
    return;
  }
  throw new UsageError("commands: make, statement, certify");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => {
    process.stderr.write(`${e.message}\n`);
    process.exit(e instanceof UsageError ? 2 : 1);
  });
}
