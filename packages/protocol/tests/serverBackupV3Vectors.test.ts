// The TypeScript reader of test-vectors/server-backup-v3 (pq-suites.md §31.3-§31.4, §33.4; P24). The webapp reads the
// same file (apps/web/tests/webappServerBackupV3.test.ts).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  BackupV3Error,
  backupBodyKeyV3,
  backupDataKeyV3,
  backupKeyExposure,
  backupWrapDigest,
  openBackupWithCredential,
  openBackupWithPasscodeV3,
  openBackupWithUmk,
  openRestoreEnvelope,
  parseBackupFileV3,
  replaceAccountWrap,
  restoreEnvelopeDigest,
  rewrapAccountWrap,
  sealBackupFileV3,
  sealBackupWrap,
  sealRestoreEnvelope,
  serializeBackupFileV3,
} from "../src/serverBackupV3.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/server-backup-v3/vectors.json"), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof BackupV3Error) return e.code;
    throw e;
  }
};

describe("server-backup-v3 vectors", () => {
  for (const c of V.cases) {
    it(c.name, () => {
      const i = c.input;
      switch (c.kind) {
        case "keys": {
          expect(h(backupDataKeyV3(unhex(i.contentKey), i.archiveId))).toBe(c.output.dataKey);
          expect(h(backupBodyKeyV3(unhex(i.contentKey), i.archiveId))).toBe(c.output.bodyKey);
          break;
        }
        case "wrap-seal": {
          let out: unknown;
          expect(code(() => {
            out = sealBackupWrap({ ...i, recipientPub: unhex(i.recipientPub), contentKey: unhex(i.contentKey), eseed: unhex(i.eseed) });
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output.wrap);
          break;
        }
        case "file-seal": {
          const f = sealBackupFileV3({ accountId: i.accountId, serverId: i.serverId, archiveId: i.archiveId, contentKey: unhex(i.contentKey), slots: i.slots, body: i.body, nonce: unhex(i.nonce) });
          expect(serializeBackupFileV3(f)).toBe(c.output.text);
          break;
        }
        case "open": {
          let out: { contentKey: string; body: unknown } | undefined;
          expect(code(() => {
            const f = parseBackupFileV3(i.file);
            const o =
              i.via === "umk"
                ? openBackupWithUmk(f, unhex(i.umk), i.expect)
                : i.via === "credential"
                  ? openBackupWithCredential(f, { credId: i.credId, kemBackupSeed: unhex(i.kemBackupSeed) }, i.expect)
                  : openBackupWithPasscodeV3(f, i.passcode);
            out = { contentKey: h(o.contentKey), body: o.body };
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output);
          break;
        }
        case "restore-seal": {
          const env = sealRestoreEnvelope({ ...i, boxKemPub: unhex(i.boxKemPub), contentKey: unhex(i.contentKey), eseed: unhex(i.eseed) });
          expect(env).toBe(c.output.envelope);
          expect(restoreEnvelopeDigest(env)).toBe(c.output.keyEnvelopeDigest);
          break;
        }
        case "restore-open": {
          let out: { contentKey: string; senderId: string } | undefined;
          expect(code(() => {
            const o = openRestoreEnvelope({ ...i, boxKemSeed: unhex(i.boxKemSeed), allowedSender: (s: string) => i.allowedSenders.includes(s) });
            out = { contentKey: h(o.contentKey), senderId: o.senderId };
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output);
          break;
        }
        case "rewrap": {
          let wrap: ReturnType<typeof rewrapAccountWrap> | undefined;
          const f = parseBackupFileV3(i.file);
          expect(code(() => {
            wrap = rewrapAccountWrap({ accountId: i.accountId, serverId: i.serverId, archiveId: i.archiveId, file: f, oldUmk: unhex(i.oldUmk), newRecipient: i.newRecipient, issuedAt: i.issuedAt, eseed: unhex(i.eseed) });
          })).toBe(c.expect);
          if (c.expect === "ok") {
            expect(wrap).toEqual(c.output.wrap);
            expect(backupWrapDigest(wrap!)).toBe(c.output.wrapDigest);
            expect(serializeBackupFileV3(replaceAccountWrap(f, wrap!))).toBe(c.output.file);
          }
          break;
        }
        case "exposure": {
          expect(backupKeyExposure(parseBackupFileV3(i.file), i.madeAt, i.compromiseCommittedAt, i.revokedCredIds)).toEqual(c.output);
          break;
        }
        default:
          throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }
});
