// The webapp's credential port (public/webapp/lib/credential.js) against packages/protocol/test-vectors/credential
// (pq-suites.md §27), plus this browser's own credential: generated, wrapped under a non-extractable key, signing.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import {
  BROWSER_CUSTODY,
  TAG_ENROL_POP,
  credentialFromSecrets,
  credentialId,
  generateBrowserCredential,
  kemConfirm,
  kemConfirmChallenge,
  kemConfirmRespond,
  loadBrowserCredential,
  openBrowserCredential,
  parseCredentialRecord,
  popStatement,
  recordHash,
  saveBrowserCredential,
  signCredential,
  signWithBrowserCredential,
  signWithCheckpointKey,
  verifyCredentialSignature,
  verifyCredentialSignatureAmong,
  verifyEnrolmentProof,
} from "../public/webapp/lib/credential.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const h = (x: Uint8Array) => Buffer.from(x).toString("hex");
const creds = V.fixtures.credentials;

beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

describe("credential vectors (webapp)", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name}`, async () => {
      const i = c.input;
      if (c.kind === "credential-id") {
        expect(credentialId(i.edPub, i.mldsaPub)).toBe(c.output.credId);
        expect(recordHash(i.record)).toBe(c.output.recordHash);
      } else if (c.kind === "record") {
        const p = parseCredentialRecord(i.record);
        expect(p.ok ? "ok" : p.code).toBe(c.expect);
        if (p.ok) expect({ credId: p.credId, recordHash: p.recordHash }).toEqual(c.output);
      } else if (c.kind === "signature") {
        const known = new Map(i.known.map((n: string) => [creds[n].credId, creds[n].record]));
        expect(verifyCredentialSignatureAmong(known, i.purpose, b(i.payload), i.sig)).toBe(c.expect);
      } else if (c.kind === "pop") {
        const transcript = i.transcript === "none" ? null : i.transcript;
        expect(verifyEnrolmentProof({ record: i.record, accountId: i.accountId, challenge: i.challenge, transcript, ssU: b(i.ssU), ssB: i.ssB ? b(i.ssB) : undefined, pop: i.pop, popCheckpoint: i.popCheckpoint, kemConfirm: i.kemConfirm })).toBe(c.expect);
        if (c.expect === "ok") {
          const p = parseCredentialRecord(i.record);
          expect(popStatement(i.accountId, p.credId, p.recordHash, i.challenge, transcript)).toBe(c.output.statement);
          const f = creds[i.credential];
          const resp = kemConfirmRespond({ kemUnlockSeed: b(f.kemUnlockSeed), kemBackupSeed: i.ctB ? b(f.kemBackupSeed) : undefined }, { accountId: i.accountId, credId: p.credId, challenge: i.challenge, recordHash: p.recordHash, ctU: b(i.ctU), ctB: i.ctB ? b(i.ctB) : undefined });
          expect(h(resp)).toBe(c.output.kemConfirm);
        }
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }

  it("reproduces the deterministic signature and the fixture records", async () => {
    const f = creds["admin-phone"];
    const c = V.cases.find((x: { name: string }) => x.name === "sig-ok");
    expect(await signCredential({ edSeed: b(f.edSeed), mldsaSeed: b(f.mldsaXi) }, c.input.purpose, b(c.input.payload), { deterministic: true })).toEqual(c.input.sig);
    const r = f.record;
    const p = await credentialFromSecrets({ edSeed: b(f.edSeed), mldsaSeed: b(f.mldsaXi), kemUnlockSeed: b(f.kemUnlockSeed), kemBackupSeed: b(f.kemBackupSeed), ckptEdSeed: b(f.ckptEdSeed), ckptMldsaSeed: b(f.ckptMldsaXi) }, r.kind, r.custody, r.createdAt, r.uv);
    expect(p.credId).toBe(f.credId);
    expect(p.recordHash).toBe(f.recordHash);
    for (const name of ["pop-ok", "pop-ok-recovery-surface-no-transcript"]) {
      const pc = V.cases.find((x: { name: string }) => x.name === name);
      const g = creds[pc.input.credential];
      const st = parseCredentialRecord(pc.input.record);
      const statement = popStatement(pc.input.accountId, st.credId, st.recordHash, pc.input.challenge, pc.input.transcript === "none" ? null : pc.input.transcript);
      expect(await signWithCheckpointKey({ ckptEdSeed: b(g.ckptEdSeed), ckptMldsaSeed: b(g.ckptMldsaXi) }, TAG_ENROL_POP, new TextEncoder().encode(statement), { deterministic: true })).toEqual(pc.input.popCheckpoint);
    }
  });
});

describe("this browser's credential", () => {
  it("is generated, wrapped under a non-extractable key, and signs", async () => {
    const g = await generateBrowserCredential({ now: () => 1790000000000 });
    expect(g.record.custody).toBe(BROWSER_CUSTODY);
    expect(g.record.kind).toBe("browser");
    expect(g.stored.wrapKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", g.stored.wrapKey)).rejects.toBeTruthy();
    const sig = await signWithBrowserCredential(g.stored, TAG_ENROL_POP, new Uint8Array([1, 2]));
    expect(verifyCredentialSignature(g.record, TAG_ENROL_POP, new Uint8Array([1, 2]), sig)).toBe("ok");
    const accountId = "ab".repeat(16);
    const challenge = "cd".repeat(32);
    const ch = kemConfirmChallenge(g.record);
    const s = await openBrowserCredential(g.stored);
    const confirm = kemConfirmRespond(s, { accountId, credId: g.credId, challenge, recordHash: g.recordHash, ctU: ch.ctU, ctB: ch.ctB });
    expect(h(confirm)).toBe(h(kemConfirm({ accountId, credId: g.credId, challenge, recordHash: g.recordHash, ssU: ch.ssU, ssB: ch.ssB })));
    const pop = await signCredential(s, TAG_ENROL_POP, new TextEncoder().encode(popStatement(accountId, g.credId, g.recordHash, challenge, null)));
    expect(verifyEnrolmentProof({ record: g.record, accountId, challenge, transcript: null, ssU: ch.ssU, ssB: ch.ssB, pop, kemConfirm: confirm })).toBe("ok");
  });

  it("a recovery-surface credential carries a checkpoint key and proves it at enrolment", async () => {
    const g = await generateBrowserCredential({ kind: "key-surface" });
    expect(g.record.uv).toBe("none");
    expect(g.record.checkpointKey).toBeTruthy();
    const s = await openBrowserCredential(g.stored);
    const accountId = "ab".repeat(16);
    const challenge = "cd".repeat(32);
    const ch = kemConfirmChallenge(g.record);
    const confirm = kemConfirmRespond(s, { accountId, credId: g.credId, challenge, recordHash: g.recordHash, ctU: ch.ctU, ctB: ch.ctB });
    const st = new TextEncoder().encode(popStatement(accountId, g.credId, g.recordHash, challenge, null));
    const pop = await signCredential(s, TAG_ENROL_POP, st);
    const popCheckpoint = await signWithCheckpointKey(s, TAG_ENROL_POP, st);
    const base = { record: g.record, accountId, challenge, transcript: null, ssU: ch.ssU, ssB: ch.ssB, pop, kemConfirm: confirm };
    expect(verifyEnrolmentProof({ ...base, popCheckpoint })).toBe("ok");
    expect(verifyEnrolmentProof(base)).toBe("pop-bad-signature");
  });

  it("round-trips through the key-value store", async () => {
    const m = new Map<string, unknown>();
    const kv = { get: async (k: string) => m.get(k), put: async (k: string, v: unknown) => void m.set(k, v) };
    const g = await generateBrowserCredential();
    await saveBrowserCredential("cred", g.stored, kv);
    const back = await loadBrowserCredential("cred", kv);
    expect(verifyCredentialSignature(g.record, TAG_ENROL_POP, new Uint8Array([3]), await signWithBrowserCredential(back, TAG_ENROL_POP, new Uint8Array([3])))).toBe("ok");
    expect(await loadBrowserCredential("none", kv)).toBeNull();
    m.set("old", { v: 0 });
    await expect(loadBrowserCredential("old", kv)).rejects.toMatchObject({ code: "unsupported-version" });
  });

  it("refuses a tampered or foreign stored credential", async () => {
    const g = await generateBrowserCredential();
    const other = await generateBrowserCredential();
    await expect(openBrowserCredential({ ...g.stored, wrapKey: other.stored.wrapKey })).rejects.toBeTruthy();
    await expect(openBrowserCredential({ ...g.stored, v: 2 })).rejects.toMatchObject({ code: "unsupported-version" });
    await expect(openBrowserCredential({ ...g.stored, credId: other.credId })).rejects.toMatchObject({ code: "bad-encoding" });
  });
});
