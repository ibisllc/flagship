/** The head-receipt key tool (scripts/head-receipt-key.mjs), with the fixture CA instead of the YubiKey. */
import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hybridSigKeygen, receiptKeyId, receiptKeysFrom } from "@flagship/protocol";
import { addCert, buildStatement, certifyStatement, makeReceiptKey, parseArgs, UsageError } from "./head-receipt-key.mjs";

const fx = (l: string) => createHash("sha256").update(`flagship/q01-fixture/v1|${l}`).digest();
const NOW = 1790000000000;
const caEd = fx("ca/ed");
const caMl = fx("ca/mldsa");
const pin = { keyIds: [receiptKeyId(hybridSigKeygen(caEd, caMl).publicKey)] };
const ed = { pubHex: Buffer.from(ed25519.getPublicKey(caEd)).toString("hex"), sign: async (m: Uint8Array) => ed25519.sign(m, caEd) };

describe("head-receipt-key", () => {
  it("makes a key, states it, certifies it under the pin and lists it once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hrk-"));
    const k = makeReceiptKey();
    writeFileSync(join(dir, "secret"), k.secretHex);
    const s = buildStatement({ "secret-file": join(dir, "secret"), "not-before": String(NOW) });
    expect(s).toMatchObject({ keyId: k.keyId, edPub: k.edPub, notBefore: NOW, notAfter: NOW + 90 * 86_400_000 });
    const cert = await certifyStatement({ statement: s, ed, mldsaSeed: caMl, pin, now: NOW });
    const file = join(dir, "certs.json");
    writeFileSync(file, JSON.stringify({ about: "x", certs: [] }));
    expect(addCert(cert, file)).toBe(1);
    expect(addCert(cert, file)).toBe(1);
    const doc = JSON.parse(readFileSync(file, "utf8"));
    expect(doc.about).toBe("x");
    expect(receiptKeysFrom(doc.certs, pin, NOW).map((x) => x.keyId)).toEqual([k.keyId]);
  });

  it("refuses a certificate the pinned CA did not sign", async () => {
    const s = buildStatement({ "ed-pub": makeReceiptKey().edPub, "mldsa-pub": makeReceiptKey().mldsaPub, "not-before": String(NOW) });
    await expect(certifyStatement({ statement: s, ed, mldsaSeed: caMl, pin: { keyIds: ["00".repeat(32)] }, now: NOW })).rejects.toThrow(/nothing written/);
  });

  it("refuses more than 90 days and bad arguments", () => {
    const k = makeReceiptKey();
    expect(() => buildStatement({ "ed-pub": k.edPub, "mldsa-pub": k.mldsaPub, days: "91" })).toThrow(UsageError);
    expect(() => buildStatement({})).toThrow(UsageError);
    expect(() => parseArgs(["make", "--out"])).toThrow(UsageError);
  });
});
