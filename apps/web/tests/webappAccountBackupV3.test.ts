/** The webapp's port of the account backup recipient (lib/accountBackupRecipient.js) against test-vectors/account-backup-v3. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  DiskBackupError,
  accountBackupRecipient,
  checkAccountBackupRecipient,
  deriveAccountBackupSeed,
  openDiskBackup,
  parseDiskBackup,
  sealDiskBackup,
} from "../public/webapp/lib/accountBackupRecipient.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/account-backup-v3/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof DiskBackupError) return e.code;
    throw e;
  }
};

describe("webapp account-backup-v3 vectors", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name}`, () => {
      if (c.kind === "recipient") {
        expect(hex(deriveAccountBackupSeed(b(c.input.umk)))).toBe(c.output.seed);
        expect(accountBackupRecipient(b(c.input.umk))).toEqual({ keyId: c.output.keyId, xwingPub: c.output.xwingPub });
        expect(hex(checkAccountBackupRecipient({ keyId: c.output.keyId, xwingPub: c.output.xwingPub }))).toBe(c.output.xwingPub);
      } else if (c.kind === "seal") {
        const args = { ...c.input, passphrase: b(c.input.passphrase), eseed: b(c.input.eseed) };
        if (c.expect === "ok") {
          expect(sealDiskBackup(args)).toEqual(c.output.wire);
          expect(parseDiskBackup(c.output.wire)).toEqual(c.output.wire);
        } else expect(code(() => sealDiskBackup(args))).toBe(c.expect);
      } else if (c.kind === "open") {
        const run = () => openDiskBackup({ umk: b(c.input.umk), wire: c.input.wire, expect: c.input.expect });
        if (c.expect === "ok") expect(hex(run())).toBe(c.output.passphrase);
        else expect(code(run)).toBe(c.expect);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }

  it("seals with fresh randomness that still opens, and never twice the same", () => {
    const umk = b(V.fixtures.umk);
    const args = { recipient: accountBackupRecipient(umk), accountId: V.fixtures.accountId, serverId: V.fixtures.servers.home, umkEpoch: 1, issuedAt: V.now, passphrase: b(V.fixtures.passphrase) };
    const x = sealDiskBackup(args);
    const y = sealDiskBackup(args);
    expect(x.sealed).not.toBe(y.sealed);
    expect(hex(openDiskBackup({ umk, wire: y, expect: { accountId: V.fixtures.accountId, serverId: V.fixtures.servers.home } }))).toBe(V.fixtures.passphrase);
  });
});
