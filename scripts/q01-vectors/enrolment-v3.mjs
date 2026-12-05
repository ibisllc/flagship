// Generator of packages/protocol/test-vectors/enrolment-v3 (pq-suites.md §34.4; P06).
// Run: npx tsx scripts/q01-vectors.mjs --write enrolment-v3   (tsx: it imports the TypeScript sources)
// Credentials are P01's fixtures (test-vectors/credential); hops and seals are deterministic.
// Readers: packages/protocol/tests/enrolmentV3Vectors.test.ts, apps/web/tests/webappEnrolmentV3.test.ts, Swift
// EnrolmentV3VectorTests, Kotlin EnrolmentV3VectorsTest.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { signAuthStateBody, sortHopSigs, stateHash, verifyHop, ZERO_HASH } from "../../packages/protocol/src/authState.ts";
import {
  ENROL_SECRET_NAMES,
  EnrolError,
  acceptEnrolResult,
  acceptGrantDelivery,
  grantDelivery,
  deriveSubRoots,
  enrolChallenge,
  enrolProve,
  enrolResult,
  enrolSecretsAllowed,
  enrolSecretsDigest,
  openStoredEnrolSecrets,
  parseEnrolRequest,
  verifyEnrolProof,
} from "../../packages/protocol/src/enrolmentV3.ts";
import { credentialId } from "../../packages/protocol/src/credential.ts";
import { hybridSealKeygen, hybridSigKeygen, mldsa65PublicKey, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";
import { ed25519 } from "@noble/curves/ed25519.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const DAY = 86_400_000;

const umkDerive = (umk, info) => hkdf(sha256, unhex(umk), new Uint8Array(32), new TextEncoder().encode(info), 32);
function roleSigner(edSeedHex, mldsaXiHex) {
  const edPub = hex(ed25519.getPublicKey(unhex(edSeedHex)));
  const mldsaPub = hex(mldsa65PublicKey(unhex(mldsaXiHex)));
  return { id: credentialId(unhex(edPub), unhex(mldsaPub)), edPub, mldsaPub, secret: unhex(edSeedHex + mldsaXiHex) };
}
const pubKey = (s) => ({ id: s.id, edPub: s.edPub, mldsaPub: s.mldsaPub });

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof EnrolError) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, fx, now }) {
  const accountId = F.accountId;
  const p01 = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8")).fixtures.credentials;
  const C = {};
  for (const [n, c] of Object.entries(p01)) {
    const f = F.credentials[n];
    const secrets = { edSeed: unhex(f.edSeed), mldsaSeed: unhex(f.mldsaXi), kemUnlockSeed: unhex(f.kemUnlockSeed) };
    if (c.record.kind !== "watch") secrets.kemBackupSeed = unhex(f.kemBackupSeed);
    C[n] = { record: c.record, credId: c.credId, recordHash: c.recordHash, secrets };
  }
  const homeF = F.servers.home;
  const stk = hybridSigKeygen(unhex(homeF.stkEdSeed), unhex(homeF.stkMldsaXi));
  const boot = hybridSigKeygen(unhex(homeF.bootEdSeed), unhex(homeF.bootMldsaXi));
  const home = {
    serverId: hex(pqKeyId(0x0002, stk.publicKey)),
    domain: "home.q01-fixture.flagship.services",
    stkEd: hex(stk.publicKey.subarray(0, 32)),
    stkMldsa: hex(stk.publicKey.subarray(32)),
    bootKeyId: hex(pqKeyId(0x0002, boot.publicKey)),
    boxKemId: hex(pqKeyId(0x0001, hybridSealKeygen(unhex(homeF.boxKemSeed)).publicKey)),
    custody: "tpm",
    unlockMode: "approve",
  };
  const HOME = home.serverId;
  const ra = roleSigner(F.recoveryAuthorities.ra.edSeed, F.recoveryAuthorities.ra.mldsaXi);
  const proof = roleSigner(hex(umkDerive(F.umk, "flagship/umk-proof/ed25519/v1")), hex(umkDerive(F.umk, "flagship/umk-proof/mldsa65/v1")));
  const rcp = hybridSealKeygen(umkDerive(F.umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  // §26.3.1 R2: the sub-roots come from their own random root (SRK), the wallet key stays a UMK derivation.
  const srk = fx("enrolment-v3/srk");
  const subRoots = Object.fromEntries(Object.entries(deriveSubRoots(srk)).map(([n, v]) => [n, hex(v)]));
  const walletKey = hkdf(sha256, unhex(F.umk), new Uint8Array(0), new TextEncoder().encode("flagship/voucher-wallet/v1"), 32);
  const SECRETS = { umk: unhex(F.umk), srk: Uint8Array.from(srk), wallet: walletKey, ...Object.fromEntries(Object.entries(subRoots).map(([n, v]) => [n, unhex(v)])) };

  // R2 (§28.1): every credential but a share belongs to a person; A founds the account, B is a second admin.
  const PA = F.people.a;
  const PB = F.people.b;
  const PM = F.people.m;
  const PERSON = { "admin-phone": PA, "admin-phone-2": PB, "member-phone": PM, watch: PA, browser: PA, stranger: PM, "key-surface": PA };
  const raF = F.recoveryAuthorities.ra;
  const escrowKem = hybridSealKeygen(unhex(raF.escrowKemSeed)).publicKey;
  const raSet = { ...pubKey(ra), escrowKemPub: hex(escrowKem), escrowKemKeyId: hex(pqKeyId(0x0001, escrowKem)), escrowDigest: raF.escrowDigest };
  const entry = (n, permissions) => ({
    id: C[n].credId,
    kind: C[n].record.kind,
    recordHash: C[n].recordHash,
    custody: C[n].record.custody,
    permissions: [...permissions].sort(),
    person: PERSON[n],
  });
  const sortCreds = (cs) => [...cs].sort((a, b) => (a.id < b.id ? -1 : 1));
  const g1Body = {
    v: 1,
    accountId,
    version: 1,
    prevHash: ZERO_HASH,
    transition: "genesis",
    issuedAt: now - 10 * DAY,
    umkEpoch: 1,
    umkProofKey: pubKey(proof),
    accountBackupRecipient: { keyId: hex(pqKeyId(0x0001, rcp)), xwingPub: hex(rcp) },
    people: [{ id: PA, level: "admin", recovery: raSet }, { id: PB, level: "admin" }, { id: PM, level: "member" }].sort((a, b) => (a.id < b.id ? -1 : 1)),
    recoveryDelaySec: 259200,
    servers: [home],
    credentials: [entry("admin-phone", ["admin", "unlock:*", "wallet"])],
  };
  const admin = C["admin-phone"];
  const credSig = (body, n) => signAuthStateBody(body, "credential", concatSeeds(C[n].secrets), { cred: C[n].credId, deterministic: true });
  const g1 = { body: g1Body, sigs: sortHopSigs([credSig(g1Body, "admin-phone"), signAuthStateBody(g1Body, "recovery-authority", ra.secret, { person: PA, deterministic: true })]), records: [admin.record] };
  const h1 = stateHash(g1Body);
  const changeHop = (n, permissions, signer = "admin-phone") => {
    const body = { ...clone(g1Body), version: 2, prevHash: h1, transition: "change", issuedAt: now - 2 * 60_000, credentials: sortCreds([...g1Body.credentials, entry(n, permissions)]) };
    return { body, sigs: [credSig(body, signer)], records: [C[n].record] };
  };
  const transcript = hex(fx("enrolment-v3/transcript"));
  const cases = [];

  // ── request (step 1) ──
  const reqCase = (name, msg, expect) => {
    const got = code(() => parseEnrolRequest(msg));
    if (got !== expect) throw new Error(`request ${name}: got ${got}, want ${expect}`);
    const out = expect === "ok" ? (() => { const r = parseEnrolRequest(msg); return { credId: r.credId, recordHash: r.recordHash, fingerprint: r.credId.slice(0, 16).match(/.{4}/g).join(" ") }; })() : undefined;
    cases.push({ name, kind: "request", input: { message: msg }, expect, ...(out ? { output: out } : {}) });
  };
  const memberReq = { t: "enrol-request", record: C["member-phone"].record, requested: ["order:apps", "unlock:*"], label: "Kitchen phone" };
  reqCase("request-ok", memberReq, "ok");
  reqCase("request-watch-ok", { t: "enrol-request", record: C.watch.record, requested: [`unlock:${HOME}`], label: "Watch" }, "ok");
  reqCase("request-unsorted", { ...memberReq, requested: ["unlock:*", "order:apps"] }, "bad-encoding");
  reqCase("request-unknown-permission", { ...memberReq, requested: ["order:everything"] }, "bad-encoding");
  reqCase("request-empty-label", { ...memberReq, label: "" }, "bad-encoding");
  reqCase("request-label-65-bytes", { ...memberReq, label: "é".repeat(32) + "x" }, "bad-encoding");
  {
    reqCase("request-bad-record", { ...memberReq, record: { ...C["member-phone"].record, uv: "per-use" } }, "bad-encoding");
  }
  reqCase("request-unknown-type", { ...memberReq, t: "enrol-hello" }, "unsupported-version");
  reqCase("request-extra-field", { ...memberReq, x: 1 }, "bad-encoding");

  // ── proof (steps 2-3) ──
  const challengeFor = (name, n, extra = {}) => {
    const c = C[n];
    const challenge = hex(fx(`${name}/challenge`));
    const eu = Buffer.concat([fx(`${name}/unlock-1`), fx(`${name}/unlock-2`)]);
    const eb = Buffer.concat([fx(`${name}/backup-1`), fx(`${name}/backup-2`)]);
    return enrolChallenge(accountId, c.record, { challenge, eseeds: { unlock: eu, ...(c.record.kemBackupPub ? { backup: eb } : {}) }, ...extra });
  };
  const proofCase = (name, n, expect, mutate = {}) => {
    const c = C[n];
    const ch = challengeFor(name, n);
    const challenge = ch.message.challenge;
    const req = { record: c.record, credId: c.credId, recordHash: c.recordHash };
    let proveMsg = ch.message;
    if (mutate.otherChallenge) proveMsg = { ...ch.message, challenge: hex(fx(`${name}/other`)) };
    if (mutate.otherCiphertext) {
      const eu = Buffer.concat([fx(`${name}/unlock-1`), fx(`${name}/unlock-2`)]);
      proveMsg = enrolChallenge(accountId, c.record, { challenge, eseeds: { unlock: eu, backup: Buffer.concat([fx(`${name}/x-1`), fx(`${name}/x-2`)]) } }).message;
    }
    let p = enrolProve(c.secrets, req, proveMsg, mutate.otherTranscript ? hex(fx(`${name}/other-transcript`)) : transcript, { deterministic: true });
    if (mutate.extraPopCheckpoint) p = { ...p, popCheckpoint: { ed: p.pop.ed, mldsa: p.pop.mldsa } };
    const secretOut = { challenge, ssU: hex(ch.secret.ssU), ...(ch.secret.ssB ? { ssB: hex(ch.secret.ssB) } : {}) };
    const got = verifyEnrolProof(c.record, ch.secret, transcript, p);
    // §27.4 step 4 R2: the challenge is single use; a second proof against it is `replayed`.
    const second = mutate.twice ? verifyEnrolProof(c.record, ch.secret, transcript, p) : undefined;
    const answer = second ?? got;
    if (answer !== expect) throw new Error(`proof ${name}: got ${answer}, want ${expect}`);
    cases.push({
      name,
      kind: "proof",
      input: { credential: n, record: c.record, accountId, transcript, challenge: ch.message, secret: secretOut, proof: p, ...(mutate.twice ? { twice: true } : {}) },
      expect,
      ...(expect === "ok" ? { output: {} } : {}),
    });
  };
  proofCase("proof-ok-member-phone", "member-phone", "ok");
  proofCase("proof-ok-watch", "watch", "ok");
  proofCase("proof-ok-browser", "browser", "ok");
  proofCase("proof-other-challenge", "member-phone", "pop-bad-signature", { otherChallenge: true });
  proofCase("proof-other-transcript", "member-phone", "pop-bad-signature", { otherTranscript: true });
  proofCase("proof-kem-other-ciphertext", "member-phone", "kem-confirm-failed", { otherCiphertext: true });
  proofCase("proof-with-checkpoint-pop", "member-phone", "bad-encoding", { extraPopCheckpoint: true });
  proofCase("proof-second-use-of-a-challenge", "member-phone", "replayed", { twice: true });

  // ── the secret-by-permission matrix (§34.5) ──
  const matrix = (name, kind, permissions) => {
    cases.push({ name, kind: "matrix", input: { kind, permissions: [...permissions].sort() }, expect: "ok", output: { secrets: enrolSecretsAllowed(kind, permissions) } });
  };
  matrix("matrix-admin-phone-everything", "phone", ["admin", "order:apps", "unlock:*", "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet"]);
  matrix("matrix-admin-phone-no-use", "phone", ["admin", "unlock:*"]);
  matrix("matrix-member-phone-apps", "phone", ["order:apps", "use:apps"]);
  matrix("matrix-unlock-only-browser", "browser", [`unlock:${HOME}`]);
  matrix("matrix-browser-defaults", "browser", ["use:apps", "use:directory", "wallet"]);
  matrix("matrix-key-surface-admin", "key-surface", ["admin", "use:apps"]);
  matrix("matrix-watch", "watch", ["unlock:*"]);
  matrix("matrix-share", "share", [`unlock:${HOME}`, "order:apps"]);

  // ── result (step 5) ──
  const RECEIPT_KEY = hex(fx("enrolment-v3/receipt-key"));
  const receiptFor = (version, hash, over = {}) => ({
    v: 1, accountId, version, stateHash: hash, pending: "none", issuedAt: now - 60_000,
    sig: { role: "head-receipt", key: RECEIPT_KEY, ed: hex(fx("enrolment-v3/receipt-ed")), mldsa: hex(fx("enrolment-v3/receipt-mldsa")) }, ...over,
  });
  /** The stand-in for P46 every reader uses: a receipt under the fixture key is taken as verified just now. */
  const verifyReceipt = (r) =>
    r && typeof r === "object" && r.sig?.key === RECEIPT_KEY && r.accountId === accountId
      ? { accountId: r.accountId, version: r.version, stateHash: r.stateHash, pending: r.pending, issuedAt: r.issuedAt, firstVerifiedAt: now, elapsedSinceVerifyMs: 0, verifiedThisBoot: true }
      : "receipt-bad";
  const resultCase = (name, n, permissions, requested, expect, o = {}) => {
    const hop = o.hop ?? changeHop(n, permissions);
    const hops = o.hops ?? [g1, hop];
    const head = hops[hops.length - 1].body;
    const approverName = o.approver ?? "admin-phone";
    const ch = challengeFor(name, n);
    const p = enrolProve(C[n].secrets, { record: C[n].record, credId: C[n].credId, recordHash: C[n].recordHash }, ch.message, transcript, { deterministic: true });
    if (verifyEnrolProof(C[n].record, ch.secret, transcript, p) !== "ok") throw new Error(`result ${name}: proof`);
    const eseeds = Object.fromEntries(ENROL_SECRET_NAMES.map((k) => [k, Buffer.concat([fx(`${name}/${k}-1`), fx(`${name}/${k}-2`)])]));
    let msg = enrolResult({
      hops,
      challenge: ch.secret,
      approver: { credId: C[approverName].credId, secrets: C[approverName].secrets },
      credId: C[n].credId,
      record: C[n].record,
      secrets: SECRETS,
      receipt: o.receipt ?? receiptFor(head.version, stateHash(head)),
      freshness: "fresh",
      channel: transcript,
      issuedAt: now - 60_000,
      eseeds,
      deterministic: true,
    });
    if (o.mutate) msg = o.mutate(clone(msg));
    const target = o.as ?? n;
    const channel = o.channel ?? transcript;
    const run = () =>
      acceptEnrolResult({ message: msg, credId: C[target].credId, recordHash: C[target].recordHash, requested, channel, kemBackupSeed: C[target].secrets.kemBackupSeed, now, verifyReceipt });
    const got = code(run);
    if (got !== expect) throw new Error(`result ${name}: got ${got}, want ${expect}`);
    let output;
    if (expect === "ok") {
      const r = run();
      output = {
        version: r.state.body.version,
        stateHash: r.state.stateHash,
        permissions: r.permissions,
        secrets: Object.fromEntries(Object.entries(r.secrets).map(([k, v]) => [k, hex(v)])),
        stored: r.stored,
      };
    }
    cases.push({ name, kind: "result", input: { credential: target, requested, channel, message: msg }, expect, ...(output ? { output } : {}) });
    return { msg, output };
  };
  const member = resultCase("result-member-phone", "member-phone", ["order:apps", "unlock:*", "use:apps"], ["order:apps", "unlock:*", "use:apps"], "ok");
  resultCase("result-admin-phone-gets-umk-and-srk", "admin-phone-2", ["admin", "unlock:*", "use:apps", "use:directory"], ["admin", "unlock:*", "use:apps", "use:directory"], "ok");
  resultCase("result-watch-one-kem-no-secrets", "watch", [`unlock:${HOME}`], [`unlock:${HOME}`], "ok");
  resultCase("result-unlock-only-browser-no-secrets", "browser", [`unlock:${HOME}`], [`unlock:${HOME}`], "ok");
  resultCase("result-browser-defaults", "browser", ["use:apps", "use:directory", "wallet"], ["use:apps", "use:directory", "wallet"], "ok");
  resultCase("result-narrowed-permissions", "member-phone", ["order:apps"], ["order:apps", "unlock:*"], "ok");
  resultCase("result-permissions-beyond-request", "member-phone", ["order:apps", "unlock:*"], ["order:apps"], "enrol-mismatch");
  resultCase("result-head-lacks-credential", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", { as: "admin-phone-2" });
  {
    // A sub-root the entry is not granted (finding 5): an extra seal is refused even when it opens.
    resultCase("result-extra-secret", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", {
      mutate: (m) => ({ ...m, secrets: clone(member.msg.secrets) }),
    });
  }
  resultCase("result-secret-missing", "member-phone", ["use:apps", "use:directory"], ["use:apps", "use:directory"], "enrol-mismatch", {
    mutate: (m) => ({ ...m, secrets: m.secrets.slice(1) }),
  });
  resultCase("result-secrets-unsorted", "member-phone", ["use:apps", "use:directory"], ["use:apps", "use:directory"], "bad-encoding", {
    mutate: (m) => ({ ...m, secrets: [...m.secrets].reverse() }),
  });
  resultCase("result-secrets-swapped-names", "member-phone", ["use:apps", "use:directory"], ["use:apps", "use:directory"], "enrol-mismatch", {
    // The seals are exchanged but keep the names in order: the delivery digest no longer matches.
    mutate: (m) => ({ ...m, secrets: [{ name: m.secrets[0].name, seal: m.secrets[1].seal }, { name: m.secrets[1].name, seal: m.secrets[0].seal }] }),
  });
  resultCase("result-tampered-seal", "member-phone", ["use:apps"], ["use:apps"], "enrol-mismatch", {
    mutate: (m) => ({ ...m, secrets: [{ name: "visitor-root", seal: m.secrets[0].seal.slice(0, -2) + (m.secrets[0].seal.endsWith("00") ? "01" : "00") }] }),
  });
  resultCase("result-delivery-by-another-credential", "member-phone", ["use:apps"], ["use:apps"], "enrol-mismatch", { approver: "admin-phone-2" });
  resultCase("result-delivery-other-channel", "member-phone", ["use:apps"], ["use:apps"], "enrol-mismatch", { channel: hex(fx("enrolment-v3/other-transcript")) });
  resultCase("result-wrong-genesis-hash", "member-phone", ["order:apps"], ["order:apps"], "auth-state-chain", {
    mutate: (m) => ({ ...m, genesisHash: hex(fx("enrolment-v3/other-genesis")) }),
  });
  resultCase("result-change-signed-by-the-new-device", "member-phone", ["order:apps"], ["order:apps"], "signer-unknown", { hop: changeHop("member-phone", ["order:apps"], "member-phone") });
  resultCase("result-unknown-type", "member-phone", ["order:apps"], ["order:apps"], "unsupported-version", { mutate: (m) => ({ ...m, t: "enrol-done" }) });
  resultCase("result-with-checkpoint", "member-phone", ["order:apps"], ["order:apps"], "bad-encoding", { mutate: (m) => ({ ...m, checkpoint: m.receipt }) });
  resultCase("result-not-from-genesis-short", "member-phone", ["order:apps"], ["order:apps"], "bad-encoding", { mutate: (m) => ({ ...m, hops: m.hops.slice(1) }) });
  // receipts (§26.7): the stand-in verifier above takes a receipt under the fixture key as verified now
  resultCase("result-receipt-bad-key", "member-phone", ["order:apps"], ["order:apps"], "receipt-bad", {
    mutate: (m) => ({ ...m, receipt: { ...m.receipt, sig: { ...m.receipt.sig, key: hex(fx("enrolment-v3/other-key")) } } }),
  });
  resultCase("result-receipt-25h-old", "member-phone", ["order:apps"], ["order:apps"], "auth-state-stale", { mutate: (m) => ({ ...m, receipt: { ...m.receipt, issuedAt: now - 25 * 3_600_000 } }) });
  resultCase("result-receipt-names-the-old-head", "member-phone", ["order:apps"], ["order:apps"], "auth-state-stale", { mutate: (m) => ({ ...m, receipt: receiptFor(1, h1) }) });
  resultCase("result-receipt-names-a-newer-head", "member-phone", ["order:apps"], ["order:apps"], "auth-state-unknown", {
    mutate: (m) => ({ ...m, receipt: receiptFor(3, hex(fx("enrolment-v3/head-3"))) }),
  });

  // ── stored secrets (§31.5): the reader re-verifies the binding before opening ──
  {
    const stored = member.output.stored;
    const head = member.msg.hops[member.msg.hops.length - 1].body;
    const trusted = {
      accountId, credId: C["member-phone"].credId, version: head.version, stateHash: stateHash(head), umkEpoch: head.umkEpoch,
      approver: { credId: admin.credId, edPub: admin.record.edPub, mldsaPub: admin.record.mldsaPub },
    };
    const storedCase = (name, st, tr, expect) => {
      const run = () => openStoredEnrolSecrets(st, tr, C["member-phone"].secrets.kemBackupSeed);
      const got = code(run);
      if (got !== expect) throw new Error(`stored ${name}: got ${got}, want ${expect}`);
      const output = expect === "ok" ? { secrets: Object.fromEntries(Object.entries(run()).map(([k, v]) => [k, hex(v)])) } : undefined;
      cases.push({ name, kind: "stored", input: { credential: "member-phone", stored: st, trusted: tr }, expect, ...(output ? { output } : {}) });
    };
    storedCase("stored-ok", stored, trusted, "ok");
    storedCase("stored-other-state", stored, { ...trusted, stateHash: h1 }, "enrol-mismatch");
    storedCase("stored-other-approver", stored, { ...trusted, approver: { credId: C["admin-phone-2"].credId, edPub: C["admin-phone-2"].record.edPub, mldsaPub: C["admin-phone-2"].record.mldsaPub } }, "enrol-mismatch");
    const other = resultCase("stored-source-browser", "browser", ["use:apps"], ["use:apps"], "ok");
    cases.pop();
    storedCase("stored-substituted-seal", { ...stored, secrets: other.msg.secrets }, trusted, "enrol-mismatch");
    if (enrolSecretsDigest(other.msg.secrets) === enrolSecretsDigest(stored.secrets)) throw new Error("stored: digests collided");
    storedCase("stored-version-2", { ...stored, v: 2 }, trusted, "unsupported-version");
  }

  // ── grant delivery (P28 follow-up, §33.2 step 6): secrets newly allowed by a later `change`, deposited at `.com` ──
  {
    const g2Body = { ...clone(g1Body), version: 2, prevHash: h1, transition: "change", issuedAt: now - 3 * 60_000, credentials: sortCreds([...g1Body.credentials, entry("member-phone", ["order:apps", "unlock:*"])]) };
    const g2 = { body: g2Body, sigs: [credSig(g2Body, "admin-phone")], records: [C["member-phone"].record] };
    const widened = ["order:apps", "unlock:*", "use:apps", "use:calls", "wallet"];
    const g3Body = { ...clone(g2Body), version: 3, prevHash: stateHash(g2Body), issuedAt: now - 2 * 60_000, credentials: sortCreds([g1Body.credentials[0], entry("member-phone", widened)]) };
    const g3 = { body: g3Body, sigs: [credSig(g3Body, "admin-phone")], records: [] };
    const g4Body = { ...clone(g3Body), version: 4, prevHash: stateHash(g3Body), issuedAt: now - 60_000, credentials: [g1Body.credentials[0]] };
    const g4 = { body: g4Body, sigs: [credSig(g4Body, "admin-phone")], records: [] };
    const statesOf = (hops) => {
      const out = [];
      for (const h of hops) {
        const r = verifyHop(out[out.length - 1] ?? null, h, undefined, now);
        if (!r.ok) throw new Error(`grant chain: ${r.code}`);
        out.push(r.state);
      }
      return out;
    };
    const st3 = statesOf([g1, g2, g3]);
    const names = ["thread-seed-root", "visitor-root", "wallet"];
    const eseeds = Object.fromEntries(names.map((k) => [k, Buffer.concat([fx(`grant/${k}-1`), fx(`grant/${k}-2`)])]));
    const delivery = grantDelivery({
      state: st3[2], approver: { credId: admin.credId, secrets: admin.secrets }, credId: C["member-phone"].credId, record: C["member-phone"].record,
      names, secrets: SECRETS, issuedAt: now - 60_000, eseeds, deterministic: true,
    });
    const grantCase = (name, hops, msg, expect) => {
      const states = statesOf(hops);
      const run = () => acceptGrantDelivery({ message: msg, states, entries: hops, head: states[states.length - 1], credId: C["member-phone"].credId, kemBackupSeed: C["member-phone"].secrets.kemBackupSeed, now });
      const got = code(run);
      if (got !== expect) throw new Error(`grant ${name}: got ${got}, want ${expect}`);
      const output = expect === "ok" ? (() => { const r = run(); return { version: r.version, secrets: Object.fromEntries(Object.entries(r.secrets).map(([k, v]) => [k, hex(v)])) }; })() : undefined;
      cases.push({ name, kind: "grant", input: { credential: "member-phone", hops, message: msg }, expect, ...(output ? { output } : {}) });
    };
    grantCase("grant-widened-member-phone", [g1, g2, g3], delivery, "ok");
    grantCase("grant-credential-removed-since", [g1, g2, g3, g4], delivery, "enrol-mismatch");
    grantCase("grant-names-the-state-before", [g1, g2, g3], { ...delivery, version: 2, stateHash: stateHash(g2Body) }, "enrol-mismatch");
    grantCase("grant-approver-not-the-signer", [g1, g2, g3], { ...delivery, approver: C["member-phone"].credId }, "enrol-mismatch");
    grantCase("grant-secret-not-allowed", [g1, g2, g3], { ...delivery, secrets: [...delivery.secrets, { name: "vault-root", seal: delivery.secrets[0].seal }].sort((a, b) => (a.name < b.name ? -1 : 1)) }, "enrol-mismatch");
    grantCase("grant-tampered-seal", [g1, g2, g3], { ...delivery, secrets: [{ ...delivery.secrets[0], seal: delivery.secrets[0].seal.slice(0, -2) + (delivery.secrets[0].seal.endsWith("00") ? "01" : "00") }, ...delivery.secrets.slice(1)] }, "enrol-mismatch");
    grantCase("grant-empty", [g1, g2, g3], { ...delivery, secrets: [] }, "bad-encoding");
    grantCase("grant-unknown-type", [g1, g2, g3], { ...delivery, t: "grant" }, "unsupported-version");
  }

  return {
    set: "enrolment-v3",
    spec: "pq-suites.md §34.4-§34.5, §31.5",
    generator: "scripts/q01-vectors/enrolment-v3.mjs",
    about:
      "Enrolment v3 R2 over a QR pipe v3 channel. Credentials are the credential set's fixtures (records and seeds). " +
      "Kind request: parseEnrolRequest (output credId, recordHash, fingerprint). Kind proof: the admin's check of the new " +
      "device's proof against its own single-use challenge (the KEM confirmation binds ctUnlock/ctBackup; input.twice: " +
      "the same challenge checked a second time, replayed). Kind matrix: §34.5 secrets for a kind and permission list " +
      "(sorted names). Kind result: the new device accepts the enrol-result with its kemBackup seed and input.channel " +
      "(the transcript T); the receipt's signature is a placeholder and every reader stands in for P46 with the same rule: " +
      "a receipt whose sig.key is fixtures.receiptKeyId and whose accountId matches is verified at `now` (firstVerifiedAt = " +
      "now, elapsed 0, this boot), anything else is receipt-bad; output: head version and hash, permissions, the opened " +
      "secrets by name and the stored binding (§31.5). Kind stored: openStoredEnrolSecrets with what the reader trusts. " +
      "Kind grant: acceptGrantDelivery of a later delivery (a widening `change`, or a rotation's re-delivery) after the " +
      "reader verifies input.hops from genesis (states and entries aligned, head = the last state); output version and the " +
      "opened secrets. " +
      "Sub-roots derive from fixtures.srk (§26.3.1), the wallet key and UMK from UMK = 0x51…; seals and signatures are " +
      "deterministic (eseeds from the case name).",
    now,
    fixtures: { accountId, transcript, homeServerId: HOME, srk: hex(srk), subRoots, walletKey: hex(walletKey), umk: F.umk, receiptKeyId: RECEIPT_KEY, hops: { g1 } },
    cases,
  };
}

function concatSeeds(s) {
  return new Uint8Array([...s.edSeed, ...s.mldsaSeed]);
}

