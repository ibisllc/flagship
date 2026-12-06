// Regenerates test-vectors/server-backup/vectors.json:
//   npx tsx packages/protocol/tests/genServerBackupVectors.ts
// Every input is fixed, so the output is byte-stable.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bytesToHex } from "@noble/hashes/utils";
import {
  backupPasscodeKek,
  generateBackupPasscode,
  type PasscodeSlot,
} from "../src/serverBackup.js";

const here = dirname(fileURLToPath(import.meta.url));
const fill = (n: number, b: number) => new Uint8Array(n).fill(b);
const seq = (n: number, start: number) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 255);
const counterRng = () => {
  let i = 0;
  return (n: number) => Uint8Array.from({ length: n }, () => (i++ * 37 + 11) & 255);
};

const umkSeed = fill(32, 0x16);
const archiveId = "00112233445566778899aabbccddeeff";
const passcode = "k7qm-2xhd-9twp-4frn-6cyb";
const passcodeKdf: PasscodeSlot["kdf"] = { algo: "argon2id", m: 64, t: 1, p: 1, saltHex: bytesToHex(seq(16, 0x10)) };

const defaultKdf = { algo: "argon2id" as const, m: 65536, t: 3, p: 4, saltHex: bytesToHex(seq(16, 0x60)) };

const backup = {
  about:
    "Passcodes for server backups (docs/server-backup-and-clone.md, pq-suites.md section 31). The passcode slot's KEK = Argon2id v1.3 (NFC(trim(passcode)) as UTF-8, salt, m/t/p, 32 bytes); the v3 slot AAD and file are in test-vectors/server-backup-v3. Generated passcodes: five groups of four, each symbol = alphabet[byte & 31]. Rules: 20+ characters, or 12+ with three of lower/upper/digit/other.",
  alphabet: "abcdefghijkmnpqrstuvwxyz23456789",
  passcode,
  passcodeKdf,
  passcodeKekHex: bytesToHex(backupPasscodeKek(passcode, passcodeKdf)),
  defaultParamsKdf: { passcode, kdf: defaultKdf, kekHex: bytesToHex(backupPasscodeKek(passcode, defaultKdf)) },
  normalize: [
    { input: "  k7qm-2xhd-9twp-4frn-6cyb\n", kekHex: bytesToHex(backupPasscodeKek(passcode, passcodeKdf)) },
    { input: "Café Café Café Café", kekHex: bytesToHex(backupPasscodeKek("Café Café Café Café", passcodeKdf)) },
  ],
  generatedPasscode: { rngBytesHex: bytesToHex(counterRng()(20)), passcode: generateBackupPasscode(counterRng()) },
  passcodeRules: {
    ok: ["k7qm-2xhd-9twp-4frn-6cyb", "Tr0ub4dor&3x", "correct horse battery staple", "aaaaaaaaaaaaaaaaaaaa"],
    weak: ["", "short", "alllowercaseletters", "Abcdefghijkl", "abcdefgh1234", "  Ab1Ab1Ab1  "],
  },
  wrongPasscode: "k7qm-2xhd-9twp-4frn-6cyc",
};

for (const [dir, v] of [
  ["server-backup", backup],
] as const) {
  const p = join(here, "../test-vectors", dir, "vectors.json");
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, `${JSON.stringify(v, null, 2)}\n`);
  console.log(`wrote ${p}`);
}
