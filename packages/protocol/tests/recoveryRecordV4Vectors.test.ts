// The TypeScript reader of test-vectors/recovery-record-v4 (pq-suites.md §32.1). The recovery surface, Swift and
// Kotlin read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  RecoveryRecordError,
  compareRecoveryWithState,
  openEscrowUmk,
  openEscrowUmks,
  openRecoveryRecordV4,
  recoveryEscrowDigest,
  sealEscrowUmk,
  escrowSealRecipient,
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  recoveryWrapKey,
  sealRecoveryRecordV4,
} from "../src/recoveryRecordV4.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/recovery-record-v4/vectors.json"), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof RecoveryRecordError) return e.code;
    throw e;
  }
};

describe("recovery-record-v4 vectors", () => {
  for (const c of V.cases) {
    it(c.name, () => {
      const i = c.input;
      switch (c.kind) {
        case "derive": {
          let out: { master: string; prfSalt: string } | undefined;
          expect(code(() => {
            const m = recoveryMaster(i.passphrase, i.accountId, i.personId);
            out = { master: h(m), prfSalt: h(recoveryPrfSalt(m)) };
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output);
          break;
        }
        case "recipient":
          expect(recoveryRecipientKeyId(unhex(i.passkeyCredentialId))).toBe(c.output.recipientKeyId);
          break;
        case "seal": {
          let blob = "";
          expect(code(() => { blob = sealRecoveryRecordV4(i.plaintext, unhex(i.prfOut), i.recipientKeyId, unhex(i.nonce)); })).toBe(c.expect);
          if (c.expect === "ok") {
            expect(blob).toBe(c.output.blob);
            expect(h(recoveryWrapKey(unhex(i.prfOut), i.plaintext.accountId, i.plaintext.personId, i.recipientKeyId))).toBe(c.output.wrapKey);
            expect(recoveryEscrowDigest(blob)).toBe(c.output.escrowDigest);
          }
          break;
        }
        case "open": {
          let p: unknown;
          expect(code(() => { p = openRecoveryRecordV4(i.blob, unhex(i.prfOut), i.accountId, i.personId, i.recipientKeyId); })).toBe(c.expect);
          if (c.expect === "ok") expect(p).toEqual(c.output.plaintext);
          break;
        }
        case "umk-seal": {
          const seal = sealEscrowUmk({
            escrowKemPub: unhex(c.output.escrowKemPub), accountId: i.accountId, personId: i.personId, umkEpoch: i.umkEpoch,
            umk: unhex(i.umk), srk: unhex(i.srk), issuedAt: i.issuedAt, eseed: unhex(i.eseed),
          });
          expect(seal).toBe(c.output.seal);
          expect(escrowSealRecipient(seal)).toBe(c.output.escrowKemKeyId);
          break;
        }
        case "umk-open": {
          let out: { umk: string; srk: string } | undefined;
          expect(code(() => {
            const o = openEscrowUmk(unhex(i.escrowKemSeed), i.accountId, i.personId, i.umkEpoch, i.seal);
            out = { umk: h(o.umk), srk: h(o.srk) };
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output);
          break;
        }
        case "umk-open-any": {
          let out: unknown;
          expect(code(() => {
            out = { opened: openEscrowUmks(unhex(i.escrowKemSeed), i.accountId, i.personId, i).map((o) => ({ umkEpoch: o.umkEpoch, umk: h(o.umk), srk: h(o.srk) })) };
          })).toBe(c.expect);
          if (c.expect === "ok") expect(out).toEqual(c.output);
          break;
        }
        case "compare":
          expect(compareRecoveryWithState({ plaintext: i.plaintext, blobHex: i.blob, umk: i.umk ? unhex(i.umk) : null, state: i.state })).toBe(c.expect);
          break;
        default:
          throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }

  it("a v3 plaintext names the version it received", () => {
    const c = V.cases.find((x: { name: string }) => x.name === "open-v3-plaintext");
    try {
      openRecoveryRecordV4(c.input.blob, unhex(c.input.prfOut), c.input.accountId, c.input.personId, c.input.recipientKeyId);
      throw new Error("opened");
    } catch (e) {
      expect((e as RecoveryRecordError).got).toBe("3");
    }
  });
});
