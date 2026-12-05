// The TypeScript reader of test-vectors/account-backup-v3 (pq-suites.md §31.1-§31.2). The webapp, Swift, Kotlin and
// Rust readers check the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  DiskBackupError,
  accountBackupRecipient,
  checkAccountBackupRecipient,
  deriveAccountBackupSeed,
  openDiskBackup,
  parseDiskBackup,
  sealDiskBackup,
} from "../src/index.js";
import { hexToBytes } from "../src/webEnvelope.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/account-backup-v3/vectors.json"), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof DiskBackupError) return e.code;
    throw e;
  }
};

describe("account-backup-v3 vectors", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name}`, () => {
      if (c.kind === "recipient") {
        expect(hex(deriveAccountBackupSeed(hexToBytes(c.input.umk)))).toBe(c.output.seed);
        expect(accountBackupRecipient(hexToBytes(c.input.umk))).toEqual({ keyId: c.output.keyId, xwingPub: c.output.xwingPub });
        expect(hex(checkAccountBackupRecipient({ keyId: c.output.keyId, xwingPub: c.output.xwingPub }))).toBe(c.output.xwingPub);
      } else if (c.kind === "seal") {
        const args = { ...c.input, passphrase: hexToBytes(c.input.passphrase), eseed: hexToBytes(c.input.eseed) };
        if (c.expect === "ok") {
          expect(sealDiskBackup(args)).toEqual(c.output.wire);
          expect(parseDiskBackup(c.output.wire)).toEqual(c.output.wire);
        } else expect(code(() => sealDiskBackup(args))).toBe(c.expect);
      } else if (c.kind === "open") {
        const run = () => openDiskBackup({ umk: hexToBytes(c.input.umk), wire: c.input.wire, expect: c.input.expect });
        if (c.expect === "ok") expect(hex(run())).toBe(c.output.passphrase);
        else expect(code(run)).toBe(c.expect);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }

  it("seals with fresh randomness that still opens, and never twice the same", () => {
    const umk = hexToBytes(V.fixtures.umk);
    const args = { recipient: accountBackupRecipient(umk), accountId: V.fixtures.accountId, serverId: V.fixtures.servers.home, umkEpoch: 1, issuedAt: V.now, passphrase: hexToBytes(V.fixtures.passphrase) };
    const a = sealDiskBackup(args);
    const b = sealDiskBackup(args);
    expect(a.sealed).not.toBe(b.sealed);
    expect(hex(openDiskBackup({ umk, wire: b, expect: { accountId: V.fixtures.accountId, serverId: V.fixtures.servers.home } }))).toBe(V.fixtures.passphrase);
  });
});
