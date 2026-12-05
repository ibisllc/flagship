// The TypeScript reader of test-vectors/disk-backup-manifest (pq-suites.md §31.2 R2). The webapp, Swift, Kotlin and
// Rust readers check the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  DiskBackupError,
  diskBackupManifestFields,
  diskBackupManifestStatement,
  diskBackupPCommit,
  openVerifiedDiskBackup,
  parseDiskBackupManifest,
  signDiskBackupManifest,
  signDiskBackupManifestWith,
  hybridSign,
  verifyDiskBackupCopy,
} from "../src/index.js";
import { hexToBytes } from "../src/webEnvelope.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/disk-backup-manifest/vectors.json"), "utf8"));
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
const stk = (c: { input: { stkEdSeed: string; stkMldsaXi: string } }) => new Uint8Array([...hexToBytes(c.input.stkEdSeed), ...hexToBytes(c.input.stkMldsaXi)]);

describe("disk-backup-manifest vectors", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name}`, async () => {
      if (c.kind === "pcommit") {
        expect(diskBackupPCommit(c.input.serverId, c.input.keyslotGen, hexToBytes(c.input.passphrase))).toBe(c.output.pCommit);
      } else if (c.kind === "sign") {
        const f = diskBackupManifestFields(c.input.backup, c.input.keyslotGen, hexToBytes(c.input.passphrase), c.input.issuedAt);
        expect(Buffer.from(diskBackupManifestStatement(f)).toString("utf8")).toBe(c.output.statement);
        expect(signDiskBackupManifest(f, stk(c), { deterministic: true })).toEqual(c.output.manifest);
        const viaSigner = await signDiskBackupManifestWith(f, (purpose, m) => hybridSign(stk(c), purpose, m, { deterministic: true }));
        expect(viaSigner).toEqual(c.output.manifest);
        expect(parseDiskBackupManifest(c.output.manifest)).toEqual(c.output.manifest);
      } else if (c.kind === "verify") {
        const run = () => verifyDiskBackupCopy({ head: c.input.head, backup: c.input.backup, manifest: c.input.manifest, expect: c.input.expect });
        if (c.expect === "ok") expect(run().manifest.keyslotGen).toBe(c.output.keyslotGen);
        else expect(code(run)).toBe(c.expect);
      } else if (c.kind === "open") {
        const run = () => openVerifiedDiskBackup({ umk: hexToBytes(c.input.umk), head: c.input.head, backup: c.input.backup, manifest: c.input.manifest, expect: c.input.expect });
        if (c.expect === "ok") expect(hex(run().passphrase)).toBe(c.output.passphrase);
        else expect(code(run)).toBe(c.expect);
      } else throw new Error(`unknown kind ${c.kind}`);
    });
  }
});
