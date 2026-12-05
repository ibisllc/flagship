// Generator of packages/protocol/test-vectors/enrolment-v3 (pq-suites.md §34.4; P06).
// Run: npx tsx scripts/q01-vectors.mjs --write enrolment-v3   (tsx: it imports the TypeScript sources)
// Credentials are P01's fixtures (test-vectors/credential); hops, checkpoints and seals are deterministic.
// Readers: packages/protocol/tests/enrolmentV3Vectors.test.ts, apps/web/tests/webappEnrolmentV3.test.ts, Swift
// EnrolmentV3VectorTests, Kotlin EnrolmentV3VectorsTest.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { signAuthStateBody, signCheckpoint, sortHopSigs, stateHash, ZERO_HASH } from "../../packages/protocol/src/authState.ts";
import {
  EnrolError,
  acceptEnrolResult,
  enrolChallenge,
  enrolProve,
  enrolResult,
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
const HOUR = 3_600_000;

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
    if (c.record.checkpointKey) {
      secrets.ckptEdSeed = unhex(f.ckptEdSeed);
      secrets.ckptMldsaSeed = unhex(f.ckptMldsaXi);
    }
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
  const subRoots = {
    directoryKey: hex(umkDerive(F.umk, "flagship/directory-key/v1")),
    householdKey: hex(umkDerive(F.umk, "flagship/household-key/v2")),
    threadSeedRoot: hex(umkDerive(F.umk, "flagship/thread-seed-root/v1")),
    vaultRoot: hex(umkDerive(F.umk, "flagship/vault-root/v1")),
    visitorRoot: hex(umkDerive(F.umk, "flagship/visitor-root/v1")),
  };
  const walletKey = umkDerive(F.umk, "flagship/voucher-wallet/v1");

  const entry = (n, permissions) => ({
    id: C[n].credId,
    kind: C[n].record.kind,
    recordHash: C[n].recordHash,
    custody: C[n].record.custody,
    permissions: [...permissions].sort(),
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
    recoveryAuthority: pubKey(ra),
    recoveryDelaySec: 259200,
    servers: [home],
    credentials: [entry("admin-phone", ["admin", "checkpoint", "unlock:*", "wallet"])],
  };
  const admin = C["admin-phone"];
  const credSig = (body, n) => signAuthStateBody(body, "credential", concatSeeds(C[n].secrets), { cred: C[n].credId, deterministic: true });
  const g1 = { body: g1Body, sigs: sortHopSigs([credSig(g1Body, "admin-phone"), signAuthStateBody(g1Body, "recovery-authority", ra.secret, { deterministic: true })]), records: [admin.record] };
  const h1 = stateHash(g1Body);
  const changeHop = (n, permissions, signer = "admin-phone") => {
    const body = { ...clone(g1Body), version: 2, prevHash: h1, transition: "change", issuedAt: now - 2 * 60_000, credentials: sortCreds([...g1Body.credentials, entry(n, permissions)]) };
    return { body, sigs: [credSig(body, signer)], records: [C[n].record] };
  };
  const checkpointOf = (hop, over = {}) =>
    signCheckpoint({ accountId, version: hop.body.version, stateHash: stateHash(hop.body), issuedAt: now - 60_000, ...over }, admin.credId, concatCkpt(admin.secrets), { deterministic: true });
  const eseeds = (name) => ({
    subRoots: Buffer.concat([fx(`${name}/subroots-1`), fx(`${name}/subroots-2`)]),
    wallet: Buffer.concat([fx(`${name}/wallet-1`), fx(`${name}/wallet-2`)]),
    umk: Buffer.concat([fx(`${name}/umk-1`), fx(`${name}/umk-2`)]),
  });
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
    const { checkpointKey: _c, ...noCkpt } = C["member-phone"].record;
    reqCase("request-bad-record", { ...memberReq, record: noCkpt }, "bad-encoding");
  }
  reqCase("request-unknown-type", { ...memberReq, t: "enrol-hello" }, "unsupported-version");
  reqCase("request-extra-field", { ...memberReq, x: 1 }, "bad-encoding");

  // ── proof (steps 2-3) ──
  const proofCase = (name, n, expect, mutate = {}) => {
    const c = C[n];
    const challenge = hex(fx(`${name}/challenge`));
    const eu = Buffer.concat([fx(`${name}/unlock-1`), fx(`${name}/unlock-2`)]);
    const eb = Buffer.concat([fx(`${name}/backup-1`), fx(`${name}/backup-2`)]);
    const ch = enrolChallenge(accountId, c.record, { challenge, eseeds: { unlock: eu, ...(c.record.kemBackupPub ? { backup: eb } : {}) } });
    const req = { record: c.record, credId: c.credId, recordHash: c.recordHash };
    let proveMsg = ch.message;
    if (mutate.otherChallenge) proveMsg = { ...ch.message, challenge: hex(fx(`${name}/other`)) };
    if (mutate.otherCiphertext) proveMsg = enrolChallenge(accountId, c.record, { challenge, eseeds: { unlock: eu, backup: Buffer.concat([fx(`${name}/x-1`), fx(`${name}/x-2`)]) } }).message;
    let p = enrolProve(c.secrets, req, proveMsg, mutate.otherTranscript ? hex(fx(`${name}/other-transcript`)) : transcript, { deterministic: true });
    if (mutate.dropCheckpointPop) {
      const { popCheckpoint: _p, ...rest } = p;
      p = rest;
    }
    const got = verifyEnrolProof(c.record, ch.secret, transcript, p);
    if (got !== expect) throw new Error(`proof ${name}: got ${got}, want ${expect}`);
    cases.push({
      name,
      kind: "proof",
      input: {
        credential: n,
        record: c.record,
        accountId,
        transcript,
        challenge: ch.message,
        secret: { challenge, ssU: hex(ch.secret.ssU), ...(ch.secret.ssB ? { ssB: hex(ch.secret.ssB) } : {}) },
        proof: p,
      },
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
  proofCase("proof-without-checkpoint-pop", "member-phone", "pop-bad-signature", { dropCheckpointPop: true });

  // ── result (step 5) ──
  const resultCase = (name, n, permissions, requested, expect, o = {}) => {
    const hop = o.hop ?? changeHop(n, permissions);
    const hops = o.hops ?? [g1, hop];
    let msg = enrolResult({
      hops,
      checkpoint: o.checkpoint ?? checkpointOf(hop),
      approverCredId: o.approver ?? admin.credId,
      credId: C[n].credId,
      record: C[n].record,
      subRoots,
      walletKey,
      umk: unhex(F.umk),
      issuedAt: now - 60_000,
      eseeds: eseeds(name),
    });
    if (o.mutate) msg = o.mutate(clone(msg));
    const target = o.as ?? n;
    const run = () =>
      acceptEnrolResult({ message: msg, credId: C[target].credId, recordHash: C[target].recordHash, requested, kemBackupSeed: C[target].secrets.kemBackupSeed, now });
    const got = code(run);
    if (got !== expect) throw new Error(`result ${name}: got ${got}, want ${expect}`);
    let output;
    if (expect === "ok") {
      const r = run();
      output = {
        version: r.state.body.version,
        stateHash: r.state.stateHash,
        permissions: r.permissions,
        ...(r.subRoots ? { subRoots: r.subRoots } : {}),
        ...(r.walletKey ? { walletKey: hex(r.walletKey) } : {}),
        ...(r.umk ? { umk: hex(r.umk) } : {}),
      };
    }
    cases.push({ name, kind: "result", input: { credential: target, requested, message: msg }, expect, ...(output ? { output } : {}) });
  };
  resultCase("result-member-phone", "member-phone", ["order:apps", "unlock:*"], ["order:apps", "unlock:*"], "ok");
  resultCase("result-admin-phone-gets-umk", "admin-phone-2", ["admin", "checkpoint", "unlock:*"], ["admin", "checkpoint", "unlock:*"], "ok");
  resultCase("result-watch-no-sub-roots", "watch", [`unlock:${HOME}`], [`unlock:${HOME}`], "ok");
  resultCase("result-browser-with-wallet", "browser", ["order:apps", "wallet"], ["order:apps", "wallet"], "ok");
  resultCase("result-narrowed-permissions", "member-phone", ["order:apps"], ["order:apps", "unlock:*"], "ok");
  resultCase("result-permissions-beyond-request", "member-phone", ["order:apps", "unlock:*"], ["order:apps"], "enrol-mismatch");
  resultCase("result-head-lacks-credential", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", { as: "admin-phone-2" });
  resultCase("result-umk-to-a-member", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", {
    mutate: (m) => ({ ...m, umk: m.subRoots }),
  });
  resultCase("result-sub-roots-missing", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", {
    mutate: (m) => {
      delete m.subRoots;
      return m;
    },
  });
  resultCase("result-tampered-seal", "member-phone", ["order:apps"], ["order:apps"], "decrypt-failed", {
    mutate: (m) => ({ ...m, subRoots: m.subRoots.slice(0, -2) + (m.subRoots.endsWith("00") ? "01" : "00") }),
  });
  resultCase("result-sealed-by-another-credential", "member-phone", ["order:apps"], ["order:apps"], "enrol-mismatch", { approver: C.stranger.credId });
  resultCase("result-wrong-genesis-hash", "member-phone", ["order:apps"], ["order:apps"], "auth-state-chain", {
    mutate: (m) => ({ ...m, genesisHash: hex(fx("enrolment-v3/other-genesis")) }),
  });
  {
    const hop = changeHop("member-phone", ["order:apps"]);
    resultCase("result-stale-checkpoint", "member-phone", ["order:apps"], ["order:apps"], "auth-state-stale", { hop, checkpoint: checkpointOf(hop, { issuedAt: now - 25 * HOUR }) });
    resultCase("result-change-signed-by-the-new-device", "member-phone", ["order:apps"], ["order:apps"], "signer-unknown", { hop: changeHop("member-phone", ["order:apps"], "member-phone") });
  }
  resultCase("result-unknown-type", "member-phone", ["order:apps"], ["order:apps"], "unsupported-version", { mutate: (m) => ({ ...m, t: "enrol-done" }) });

  return {
    set: "enrolment-v3",
    spec: "pq-suites.md §34.4",
    generator: "scripts/q01-vectors/enrolment-v3.mjs",
    about:
      "Enrolment v3 over a QR pipe v3 channel. Credentials are the credential set's fixtures (records and seeds). " +
      "Kind request: parseEnrolRequest (output credId, recordHash, fingerprint). Kind proof: the admin's check of " +
      "the new device's proof against its own challenge and ss values with transcript T (a signing port also " +
      "recomputes the proof from the seeds and the challenge: deterministic). Kind result: the new device accepts " +
      "the enrol-result with its kemBackup seed (output: head version and hash, its permissions, the opened " +
      "secrets). Sub-roots, wallet key and UMK derive from UMK = 0x51…; seals are deterministic (eseeds from the " +
      "case name).",
    now,
    fixtures: { accountId, transcript, homeServerId: HOME, subRoots, walletKey: hex(walletKey), umk: F.umk, hops: { g1 } },
    cases,
  };
}

function concatSeeds(s) {
  return new Uint8Array([...s.edSeed, ...s.mldsaSeed]);
}
function concatCkpt(s) {
  return new Uint8Array([...s.ckptEdSeed, ...s.ckptMldsaSeed]);
}
