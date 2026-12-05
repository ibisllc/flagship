// Writes packages/protocol/test-vectors/recovery-totp/vectors.json.
// Run: node --import tsx tools/recovery-totp-vectors.mjs
import { writeFileSync, mkdirSync } from "node:fs";
import { ed } from "../packages/protocol/src/edSync.ts";
import { canonicalRecoveryTotpChange, recoveryTotpSecretDigestHex } from "../packages/protocol/src/recoveryTotp.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const seed = new Uint8Array(32).fill(0x66);
const pub = ed.getPublicKey(seed);
const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const digest = recoveryTotpSecretDigestHex(secret);
if (recoveryTotpSecretDigestHex("jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp==") !== digest) throw new Error("normalisation");
const cases = [
  { name: "turn on", change: { username: "Alice", enabled: true, secretDigestHex: digest, issuedAt: 1765000000000, nonceHex: "0a".repeat(16) } },
  { name: "turn off", change: { username: "alice", enabled: false, secretDigestHex: "none", issuedAt: 1765000060000, nonceHex: "0b".repeat(16) } },
].map((c) => {
  const bytes = canonicalRecoveryTotpChange(c.change);
  return { ...c, canonical: new TextDecoder().decode(bytes), signatureHex: hex(ed.sign(bytes, seed)) };
});
const invalid = [
  { name: "on without a digest", change: { username: "alice", enabled: true, secretDigestHex: "none", issuedAt: 1, nonceHex: "0a".repeat(16) } },
  { name: "off with a digest", change: { username: "alice", enabled: false, secretDigestHex: digest, issuedAt: 1, nonceHex: "0a".repeat(16) } },
  { name: "upper-case digest", change: { username: "alice", enabled: true, secretDigestHex: digest.toUpperCase(), issuedAt: 1, nonceHex: "0a".repeat(16) } },
  { name: "short nonce", change: { username: "alice", enabled: false, secretDigestHex: "none", issuedAt: 1, nonceHex: "0a" } },
  { name: "pipe in username", change: { username: "a|b", enabled: false, secretDigestHex: "none", issuedAt: 1, nonceHex: "0a".repeat(16) } },
].map((c) => {
  let threw = false;
  try { canonicalRecoveryTotpChange(c.change); } catch { threw = true; }
  if (!threw) throw new Error(`${c.name} did not throw`);
  return c;
});
mkdirSync("packages/protocol/test-vectors/recovery-totp", { recursive: true });
writeFileSync("packages/protocol/test-vectors/recovery-totp/vectors.json", JSON.stringify({
  about: "The admin's code check on the cloud-recovery download. Canonical bytes: flagship/recovery-totp/v1|username(lowercase)|on|off|secretDigestHex|issuedAt|nonceHex, where secretDigestHex is SHA-256 (hex) of the authenticator secret's base32 text (upper case, spaces and = removed) when on, and none when off. Ed25519 by the admin (seed 0x66 repeated); the hybrid companion signs the same bytes.",
  adminSeedHex: hex(seed), adminPubHex: hex(pub),
  secretBase32: secret, secretDigestHex: digest,
  cases, invalid,
}, null, 2) + "\n");
console.log("wrote", cases.length, invalid.length);
