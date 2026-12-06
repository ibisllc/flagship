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
} from "../src/serverBackup.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const B = JSON.parse(readFileSync(join(root, "packages/protocol/test-vectors/server-backup/vectors.json"), "utf8")) as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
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
