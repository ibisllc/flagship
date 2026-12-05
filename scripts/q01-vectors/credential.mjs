// Generator for packages/protocol/test-vectors/credential/ (pq-suites.md §27; required cases §26.6.2).
// Run: npx tsc -b packages/protocol && node scripts/q01-vectors.mjs --write credential
// Readers: packages/protocol/tests/credentialVectors.test.ts, rust flagship-crypto tests/credential_vectors.rs,
// installer/unseal-helper internal/credential, apps/web/tests/webappCredential.test.ts, Swift CredentialVectorTests,
// Kotlin CredentialVectorsTest.
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const C = await import(pathToFileURL(join(ROOT, "packages/protocol/dist/credential.js")).href);

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const utf8 = (s) => new TextEncoder().encode(s);

// Kind, custody and uv of each §26.6.1 fixture credential (the label is the weaker half, §27.3, so no fixture is
// `hardware`; `admin-phone-2` stands for a time-window key, which cannot cancel a recovery, O-12).
const FIXTURE_SHAPE = {
  "admin-phone": ["phone", "hardware-wrapped", "per-use"],
  "admin-phone-2": ["phone", "hardware-wrapped", "none"],
  "member-phone": ["phone", "hardware-wrapped", "per-use"],
  browser: ["browser", "software", "none"],
  "key-surface": ["key-surface", "software", "none"],
  watch: ["watch", "hardware-wrapped", "none"],
  share: ["share", "hardware-wrapped", "per-use"],
  stranger: ["phone", "software", "none"],
};
const CKPT_KINDS = new Set(["phone", "key-surface"]);

// An order-8 point of Curve25519 (u-coordinate), small order.
const SMALL_ORDER_X25519 = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";
const ED_IDENTITY = "01" + "00".repeat(31);

export async function generate({ fixtures, fx, now, caseRandom }) {
  const createdAt = now - 60000;
  const secrets = {};
  const creds = {};
  for (const [name, [kind, custody, uv]] of Object.entries(FIXTURE_SHAPE)) {
    const f = { ...fixtures.credentials[name] };
    const s = { edSeed: unhex(f.edSeed), mldsaSeed: unhex(f.mldsaXi), kemUnlockSeed: unhex(f.kemUnlockSeed) };
    if (kind !== "watch") s.kemBackupSeed = unhex(f.kemBackupSeed);
    if (CKPT_KINDS.has(kind)) {
      s.ckptEdSeed = unhex(f.ckptEdSeed);
      s.ckptMldsaSeed = unhex(f.ckptMldsaXi);
    } else {
      delete f.ckptEdSeed;
      delete f.ckptMldsaXi;
    }
    secrets[name] = s;
    const { record, credId, recordHash } = C.credentialFromSecrets(s, kind, custody, createdAt, uv);
    creds[name] = { ...f, record, credId, recordHash };
  }
  const cases = [];
  const add = (c) => cases.push(c);

  // credential-id
  for (const [name, c] of Object.entries(creds)) {
    add({
      name: `id-${name}`,
      kind: "credential-id",
      input: { credential: name, edPub: c.record.edPub, mldsaPub: c.record.mldsaPub, record: c.record },
      expect: "ok",
      output: { credId: c.credId, recordHash: c.recordHash },
    });
  }

  // record
  const rec = (name, record, expect) => {
    const p = C.parseCredentialRecord(record);
    const got = p.ok ? "ok" : p.code;
    if (got !== expect) throw new Error(`record ${name}: got ${got}, want ${expect}`);
    add({ name, kind: "record", input: { record }, expect, ...(p.ok ? { output: { credId: p.credId, recordHash: p.recordHash } } : {}) });
  };
  for (const [name, kind] of [["admin-phone", "phone"], ["watch", "watch"], ["browser", "browser"], ["key-surface", "key-surface"], ["share", "share"]]) {
    rec(`record-${kind}-ok`, creds[name].record, "ok");
  }
  const phone = creds["admin-phone"].record;
  const watch = creds.watch.record;
  rec("record-watch-without-backup-key-ok", { ...watch }, "ok");
  const { kemBackupPub: _drop, ...phoneNoBackup } = phone;
  rec("record-phone-without-backup-key", phoneNoBackup, "bad-encoding");
  rec("record-watch-with-backup-key", { ...watch, kemBackupPub: phone.kemBackupPub }, "bad-encoding");
  rec("record-unknown-kind", { ...phone, kind: "studio" }, "unsupported-version");
  rec("record-v2", { ...phone, v: 2 }, "unsupported-version");
  rec("record-uppercase-hex", { ...phone, edPub: phone.edPub.toUpperCase() }, "bad-encoding");
  rec("record-extra-field", { ...phone, deviceId: "x" }, "bad-encoding");
  const { createdAt: _c, ...noCreated } = phone;
  rec("record-missing-created-at", noCreated, "bad-encoding");
  rec("record-unknown-custody", { ...phone, custody: "tee" }, "bad-encoding");
  rec("record-identity-ed25519", { ...phone, edPub: ED_IDENTITY }, "bad-public-key");
  rec("record-small-order-xwing", { ...phone, kemUnlockPub: phone.kemUnlockPub.slice(0, 2368) + SMALL_ORDER_X25519 }, "bad-public-key");
  const { checkpointKey: _ck, ...phoneNoCkpt } = phone;
  rec("record-phone-without-checkpoint-key", phoneNoCkpt, "bad-encoding");
  rec("record-browser-with-checkpoint-key", { ...creds.browser.record, checkpointKey: phone.checkpointKey }, "bad-encoding");
  rec("record-checkpoint-key-equals-signing-pair", { ...phone, checkpointKey: { edPub: phone.edPub, mldsaPub: phone.mldsaPub } }, "bad-public-key");
  rec("record-checkpoint-key-extra-field", { ...phone, checkpointKey: { ...phone.checkpointKey, x: "00" } }, "bad-encoding");
  rec("record-unknown-uv", { ...phone, uv: "session" }, "bad-encoding");
  const { uv: _uv, ...noUv } = phone;
  rec("record-missing-uv", noUv, "bad-encoding");
  rec("record-mlkem-modulus", { ...phone, kemBackupPub: "ff".repeat(1184) + phone.kemBackupPub.slice(2368) }, "bad-public-key");

  // signature
  const purpose = C.TAG_ENROL_POP;
  const payload = utf8("flagship/q01-credential-vector|signature");
  const known = ["admin-phone", "member-phone", "browser"];
  const knownMap = new Map(known.map((n) => [creds[n].credId, creds[n].record]));
  const sigOf = (name, p = payload) => C.signCredential(secrets[name], purpose, p, { deterministic: true });
  const adminSig = sigOf("admin-phone");
  const memberSig = sigOf("member-phone");
  const sig = (name, sigObj, expect, opts = {}) => {
    const pl = opts.payload ?? payload;
    const got = C.verifyCredentialSignatureAmong(knownMap, purpose, pl, sigObj);
    if (got !== expect) throw new Error(`signature ${name}: got ${got}, want ${expect}`);
    const input = { known, purpose, payload: hex(pl) };
    if (sigObj !== undefined) input.sig = sigObj;
    add({ name, kind: "signature", input, expect, ...(expect === "ok" ? { output: {} } : {}) });
  };
  sig("sig-ok", adminSig, "ok");
  sig("sig-ok-browser", sigOf("browser"), "ok");
  sig("sig-absent", undefined, "signature-missing");
  sig("sig-ed-missing", { cred: adminSig.cred, mldsa: adminSig.mldsa }, "signature-missing");
  sig("sig-mldsa-empty", { ...adminSig, mldsa: "" }, "signature-missing");
  sig("sig-unknown-cred", sigOf("stranger"), "signer-unknown");
  sig("sig-ed-from-other-credential", { ...adminSig, ed: memberSig.ed }, "mixed-credential");
  sig("sig-mldsa-from-other-credential", { ...adminSig, mldsa: memberSig.mldsa }, "mixed-credential");
  sig("sig-both-halves-from-other-credential", { ...memberSig, cred: adminSig.cred }, "bad-signature");
  sig("sig-ed-half-one-byte-short", { ...adminSig, ed: adminSig.ed.slice(0, -2) }, "bad-signature");
  sig("sig-mldsa-half-one-byte-short", { ...adminSig, mldsa: adminSig.mldsa.slice(0, -2) }, "bad-signature");
  const flip = (h, i) => h.slice(0, i) + ((parseInt(h[i], 16) ^ 1).toString(16)) + h.slice(i + 1);
  sig("sig-tampered-ed-half", { ...adminSig, ed: flip(adminSig.ed, 10) }, "mixed-credential");
  sig("sig-tampered-payload", adminSig, "bad-signature", { payload: utf8("flagship/q01-credential-vector|other") });
  sig("sig-uppercase-hex", { ...adminSig, ed: adminSig.ed.toUpperCase() }, "bad-encoding");
  sig("sig-extra-field", { ...adminSig, alg: "x" }, "bad-encoding");

  // pop
  const accountId = fixtures.accountId;
  const pop = (name, credName, opts, expect) => {
    const c = creds[credName];
    const r = caseRandom(name);
    const challenge = r.challenge;
    const transcript = opts.transcript === null ? null : hex(fx(`${name}/transcript`));
    const ch = C.kemConfirmChallenge(c.record, {
      unlock: unhex(caseRandom(`${name}/unlock`).eseed),
      ...(c.record.kemBackupPub ? { backup: unhex(caseRandom(`${name}/backup`).eseed) } : {}),
    });
    const statement = C.popStatement(accountId, c.credId, c.recordHash, challenge, transcript);
    const signedStatement = C.popStatement(
      accountId,
      c.credId,
      opts.signedRecordHash ?? c.recordHash,
      opts.signedChallenge ?? challenge,
      opts.signedTranscript !== undefined ? opts.signedTranscript : transcript,
    );
    const popSig = opts.pop !== undefined ? opts.pop : C.signPop(secrets[opts.signer ?? credName], signedStatement, { deterministic: true });
    let popCheckpoint;
    if (c.record.checkpointKey) {
      if (opts.popCheckpoint === "signing-pair") {
        const s2 = C.signPop(secrets[credName], signedStatement, { deterministic: true });
        popCheckpoint = { ed: s2.ed, mldsa: s2.mldsa };
      } else if (opts.popCheckpoint !== null) {
        popCheckpoint = C.signWithCheckpointKey(secrets[opts.signer ?? credName], C.TAG_ENROL_POP, utf8(signedStatement), { deterministic: true });
      }
    }
    let confirm;
    if (opts.swapSsB) {
      const other = C.kemConfirmChallenge(c.record, { unlock: unhex(caseRandom(`${name}/unlock`).eseed), backup: unhex(caseRandom(`${name}/other`).eseed) });
      confirm = C.kemConfirm({ accountId, credId: c.credId, challenge, recordHash: c.recordHash, ssU: ch.ssU, ssB: other.ssB });
    } else {
      confirm = C.kemConfirmRespond(secrets[credName], { accountId, credId: c.credId, challenge, recordHash: c.recordHash, ctU: ch.ctU, ...(ch.ctB ? { ctB: ch.ctB } : {}) });
    }
    const input = {
      credential: credName,
      record: c.record,
      accountId,
      challenge,
      transcript: transcript ?? "none",
      ctU: hex(ch.ctU),
      ssU: hex(ch.ssU),
      ...(ch.ctB ? { ctB: hex(ch.ctB), ssB: hex(ch.ssB) } : {}),
      kemConfirm: hex(confirm),
    };
    if (popSig !== null) input.pop = popSig;
    if (popCheckpoint !== undefined) input.popCheckpoint = popCheckpoint;
    const got = C.verifyEnrolmentProof({ record: c.record, accountId, challenge, transcript, ssU: ch.ssU, ...(ch.ssB ? { ssB: ch.ssB } : {}), pop: popSig ?? undefined, ...(popCheckpoint !== undefined ? { popCheckpoint } : {}), kemConfirm: confirm });
    if (got !== expect) throw new Error(`pop ${name}: got ${got}, want ${expect}`);
    add({ name, kind: "pop", input, expect, ...(expect === "ok" ? { output: { statement, kemConfirm: hex(confirm) } } : {}) });
  };
  pop("pop-ok", "admin-phone", {}, "ok");
  pop("pop-ok-recovery-surface-no-transcript", "key-surface", { transcript: null }, "ok");
  pop("pop-ok-watch-unlock-key-only", "watch", {}, "ok");
  pop("pop-other-challenge", "member-phone", { signedChallenge: hex(fx("pop-other-challenge/old-challenge")) }, "pop-bad-signature");
  pop("pop-other-transcript", "member-phone", { signedTranscript: hex(fx("pop-other-transcript/old-transcript")) }, "pop-bad-signature");
  pop("pop-other-record", "member-phone", { signedRecordHash: creds["admin-phone-2"].recordHash }, "pop-bad-signature");
  pop("pop-signed-by-other-credential", "member-phone", { signer: "stranger" }, "pop-bad-signature");
  pop("pop-missing", "member-phone", { pop: null }, "signature-missing");
  pop("pop-checkpoint-missing", "member-phone", { popCheckpoint: null }, "pop-bad-signature");
  pop("pop-checkpoint-by-signing-pair", "member-phone", { popCheckpoint: "signing-pair" }, "pop-bad-signature");
  pop("kem-confirm-ssb-swapped", "browser", { swapSsB: true }, "kem-confirm-failed");

  const fixtureOut = {
    accountId,
    createdAt,
    credentials: Object.fromEntries(Object.entries(creds)),
  };
  return {
    set: "credential",
    spec: "pq-suites.md §27",
    generator: "scripts/q01-vectors/credential.mjs",
    about:
      "Per-device hybrid credentials: credential ids and record hashes of the §26.6.1 fixtures (kind, custody and uv per " +
      "fixture as listed; phone and key-surface records carry the checkpoint key), record validation, the §27.2 verification order (signature cases resolve `known` fixture " +
      "names to their records), and the §27.4 proof of possession with its KEM confirmation. Pop cases: the approver " +
      "holds ssU/ssB from its encapsulations (eseeds caseRandom(name + '/unlock'|'/backup')); a port with X-Wing also " +
      "checks that decapsulating ctU/ctB with the fixture's KEM seeds gives them. ML-DSA signatures are deterministic.",
    now,
    fixtures: fixtureOut,
    cases,
  };
}
