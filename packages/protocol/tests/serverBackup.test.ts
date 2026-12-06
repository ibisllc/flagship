import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { hex } from "../src/canonicalBase.js";
import { deriveIRK } from "../src/keys.js";
import {
  backupPasscodeKek,
  backupPasscodeProblem,
  generateBackupPasscode,
  openRestoreFromPairingJson,
  parseServerRestoreOrder,
  serverRestoreCanonicalBytes,
  signServerRestoreOrder,
  verifyServerRestoreOrder,
  type ServerRestoreOrder,
} from "../src/serverBackup.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const B = JSON.parse(readFileSync(join(root, "packages/protocol/test-vectors/server-backup/vectors.json"), "utf8")) as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const R = JSON.parse(readFileSync(join(root, "packages/protocol/test-vectors/server-restore/vectors.json"), "utf8")) as any;
const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));

describe("server-backup passcode vectors", () => {
  it("derives the passcode key", () => {
    expect(hex(backupPasscodeKek(B.passcode, B.passcodeKdf))).toBe(B.passcodeKekHex);
  });

  it("pins Argon2id at the default parameters", () => {
    expect(hex(backupPasscodeKek(B.defaultParamsKdf.passcode, B.defaultParamsKdf.kdf))).toBe(B.defaultParamsKdf.kekHex);
  });

  it("normalizes passcodes (trim + NFC)", () => {
    for (const n of B.normalize) expect(hex(backupPasscodeKek(n.input, B.passcodeKdf))).toBe(n.kekHex);
  });

  it("generates passcodes from the alphabet", () => {
    const bytes = fromHex(B.generatedPasscode.rngBytesHex);
    let i = 0;
    const rng = (n: number) => {
      const out = bytes.slice(i, i + n);
      i += n;
      return out;
    };
    expect(generateBackupPasscode(rng)).toBe(B.generatedPasscode.passcode);
    expect(generateBackupPasscode()).toMatch(/^[a-km-np-z2-9]{4}(-[a-km-np-z2-9]{4}){4}$/);
  });

  it("applies the passcode rules", () => {
    for (const p of B.passcodeRules.ok) expect(backupPasscodeProblem(p)).toBeNull();
    for (const p of B.passcodeRules.weak) expect(backupPasscodeProblem(p)).not.toBeNull();
  });
});

describe("server-restore vectors", () => {
  const irk = deriveIRK({ seed: fromHex(R.umkSeedHex) });
  it("signs with the IRK from the seed", () => {
    expect(hex(irk.publicKey)).toBe(R.pub);
  });
  it.each(R.cases.map((c: unknown, i: number) => [i, c]))("case #%i", (_i, c) => {
    const k = c as { order: ServerRestoreOrder; canonical: string; signature: string };
    expect(new TextDecoder().decode(serverRestoreCanonicalBytes(k.order))).toBe(k.canonical);
    expect(hex(signServerRestoreOrder(k.order, irk))).toBe(k.signature);
    expect(verifyServerRestoreOrder(k.order, fromHex(k.signature), irk.publicKey)).toBe(true);
    expect(verifyServerRestoreOrder({ ...k.order, bytes: k.order.bytes + 1 }, fromHex(k.signature), irk.publicKey)).toBe(false);
    expect(parseServerRestoreOrder(k.order)).toEqual(k.order);
  });
  it.each(R.invalid.map((c: unknown, i: number) => [i, c]))("refuses invalid #%i", (_i, c) => {
    expect(parseServerRestoreOrder(c)).toBeNull();
    expect(() => serverRestoreCanonicalBytes(c as ServerRestoreOrder)).toThrow();
  });
  it("opens from a pairing order's JSON only for this box and this owner", () => {
    const c = R.cases[0] as { order: ServerRestoreOrder; signature: string };
    const json = JSON.stringify({ request: {}, signature: "00", restore: { order: c.order, signatureHex: c.signature } });
    expect(openRestoreFromPairingJson(json, irk.publicKey, c.order.serverDomain)?.order).toEqual(c.order);
    expect(openRestoreFromPairingJson(json, irk.publicKey, "other.harry.flagship.services")).toBeNull();
    const other = deriveIRK({ seed: new Uint8Array(32).fill(1) });
    expect(openRestoreFromPairingJson(json, other.publicKey, c.order.serverDomain)).toBeNull();
    expect(openRestoreFromPairingJson(JSON.stringify({ request: {}, signature: "00" }), irk.publicKey, c.order.serverDomain)).toBeNull();
    expect(openRestoreFromPairingJson("not json", irk.publicKey, c.order.serverDomain)).toBeNull();
  });
});
