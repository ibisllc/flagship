// lib/firstRunFlow.ts and Recorder.expectFail: the first-run step log, the passphrase recovery wrap, and the signed
// recovery record the harness writes.
import { randomBytes } from "node:crypto";
import { ed, verifyRecoveryRecord, verifyRecoveryRecordAdmin } from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import { appAccountKeys } from "../lib/fleet.js";
import { Steps, passphraseSecrets, recoveryUpload, unwrapSecret, wrapSecret } from "../lib/firstRunFlow.js";
import { Recorder, SkipError } from "../lib/harness.js";
import { softPasskey } from "../lib/softPasskey.js";

const quiet = () => {
  const r = new Recorder("test");
  r.log = () => {};
  return r;
};

describe("Steps", () => {
  it("names the first failing step in every later step, and runs none of them", async () => {
    const rec = quiet();
    const steps = new Steps(rec);
    let ran = 0;
    expect(await steps.step("one", async () => "a")).toBe("a");
    expect(await steps.step("two", async () => { throw new Error("boom"); })).toBeNull();
    expect(await steps.step("three", async () => { ran++; return "c"; })).toBeNull();
    expect(ran).toBe(0);
    expect(steps.firstFailure).toBe("two");
    expect(rec.results.map((r) => [r.name, r.ok, !!r.skipped])).toEqual([["one", true, false], ["two", false, false], ["three", false, true]]);
    expect(rec.results[2]!.detail).toMatch(/stopped at "two"/);
    expect(steps.summary()).toBe('stopped at "two" after 1 step(s)');
  });
});

describe("Recorder.expectFail", () => {
  it("a failure is an expected failure (with the skips, never a fail); a pass says to drop the mark", async () => {
    const rec = quiet();
    expect(await rec.expectFail("not built yet", "the code lands", async () => { throw new Error("old behaviour"); })).toBe(false);
    expect(await rec.expectFail("built after all", "the code lands", async () => "new behaviour")).toBe(true);
    expect(await rec.expectFail("could not run", "the code lands", async () => { throw new SkipError("no fixture"); })).toBe(false);
    expect(rec.failed).toBe(0);
    expect(rec.xfailed).toBe(1);
    expect(rec.skipped).toBe(2);
    expect(rec.results[0]).toMatchObject({ ok: false, skipped: true, xfail: true });
    expect(rec.results[1]!.detail).toMatch(/^XPASS/);
    expect(rec.results[2]!.xfail).toBeUndefined();
  });
});

describe("recovery through the passphrase", () => {
  it("only the same passphrase unwraps, and the label is bound", () => {
    const secret = new Uint8Array(randomBytes(32));
    const { wrapKey } = passphraseSecrets("correct horse");
    const w = wrapSecret(wrapKey, secret, "umk");
    expect(Buffer.from(unwrapSecret(passphraseSecrets("correct horse").wrapKey, w, "umk"))).toEqual(Buffer.from(secret));
    expect(() => unwrapSecret(passphraseSecrets("wrong horse").wrapKey, w, "umk")).toThrow();
    expect(() => unwrapSecret(wrapKey, w, "admin-root")).toThrow();
    expect(passphraseSecrets("x").wrapKey.equals(passphraseSecrets("x").wrapKey)).toBe(true);
    // Nothing passphrase-derived goes to .com: only the wrap key exists.
    expect(Object.keys(passphraseSecrets("x"))).toEqual(["wrapKey"]);
  });

  it("the record is signed by the IRK the recovered key derives again, and names both ciphertexts", () => {
    const umk = new Uint8Array(randomBytes(32));
    const { irk, aid } = appAccountKeys(umk);
    const adminSeed = new Uint8Array(randomBytes(32));
    const adminRoot = { privateKey: adminSeed, publicKey: ed.getPublicKey(adminSeed) };
    const acct = { username: "gymfirst", keys: { umk, irk, aid, adminRoot } } as never;
    const passkey = softPasskey("gym.flagshipserver.com");
    const up = recoveryUpload(acct, "pass phrase", Buffer.from(adminRoot.publicKey).toString("hex"), passkey);
    expect(up.passkeyAttestationObject).toBe(passkey.attestationObject);
    expect(up.claim.credentialIdHex).toBe(passkey.credentialIdHex);
    expect(JSON.stringify(up.claim)).not.toMatch(/fetchToken|prfSalt/);
    expect(verifyRecoveryRecord(up.claim, Buffer.from(up.signature, "hex"), irk.publicKey)).toBe(true);
    expect(up.claim.adminRoot.change).toBe("replace");
    // .com refuses a record on an admin-pinned account without the admin root's signature (admin-key-required).
    expect(verifyRecoveryRecordAdmin(up.claim, Buffer.from(up.adminSignature!, "hex"), adminRoot.publicKey)).toBe(true);
    expect(recoveryUpload(acct, "pass phrase", "none", passkey).adminSignature).toBeUndefined();
    const back = unwrapSecret(passphraseSecrets("pass phrase").wrapKey, Buffer.from(up.wrappedUmk, "base64"), "umk");
    expect(Buffer.from(appAccountKeys(back).irk.publicKey)).toEqual(Buffer.from(irk.publicKey));
  });
});
