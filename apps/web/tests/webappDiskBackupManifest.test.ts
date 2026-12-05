/** The webapp's port of the disk-backup manifest (lib/diskBackupManifest.js) against test-vectors/disk-backup-manifest. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DiskBackupError } from "../public/webapp/lib/accountBackupRecipient.js";
import {
  diskBackupManifestStatement,
  diskBackupPCommit,
  openVerifiedDiskBackup,
  parseDiskBackupManifest,
  verifyDiskBackupCopy,
} from "../public/webapp/lib/diskBackupManifest.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/disk-backup-manifest/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof DiskBackupError) return (e as DiskBackupError & { code: string }).code;
    throw e;
  }
};

describe("webapp disk-backup-manifest vectors", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name}`, () => {
      if (c.kind === "pcommit") expect(diskBackupPCommit(c.input.serverId, c.input.keyslotGen, b(c.input.passphrase))).toBe(c.output.pCommit);
      else if (c.kind === "sign") {
        expect(Buffer.from(diskBackupManifestStatement(c.output.manifest)).toString("utf8")).toBe(c.output.statement);
        expect(parseDiskBackupManifest(c.output.manifest)).toEqual(c.output.manifest);
      } else if (c.kind === "verify") {
        const run = () => verifyDiskBackupCopy(c.input);
        if (c.expect === "ok") expect(run().manifest.keyslotGen).toBe(c.output.keyslotGen);
        else expect(code(run)).toBe(c.expect);
      } else if (c.kind === "open") {
        const run = () => openVerifiedDiskBackup({ ...c.input, umk: b(c.input.umk) });
        if (c.expect === "ok") expect(hex(run().passphrase)).toBe(c.output.passphrase);
        else expect(code(run)).toBe(c.expect);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
