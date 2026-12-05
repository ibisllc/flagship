// Generator of packages/protocol/test-vectors/boot-unlock-v3 (pq-suites.md §30.3-§30.9; P18).
// Run: npx tsx scripts/q01-vectors.mjs --write boot-unlock-v3   (tsx: it imports the TypeScript sources)
// Readers: packages/protocol/tests/bootUnlockV3Vectors.test.ts, the Go helper (installer/unseal-helper
// internal/bootv3/vectors_test.go) and the Rust boot client (rust/crates/flagship-boot tests/boot_unlock_v3_vectors.rs).
//
// Kinds and how a port runs them:
//   request  verifySecretRequestV3(input.wire, input.bootHybridPub, input.now)           → output { replyKemKeyId }
//   reply    openBootReplyV3 with the set's stkPub, the named projection, input.floor, input.bootNow, the set's live
//            request (nonce, bootKeyId, replyKemSeed) and kBoot                         → output { P }
//            input.consumed: the live request's reply key was claimed and erased: the box answers `replayed`
//            without opening anything (§30.5 step 10, §30.8).
//   lease    verifyAndOpenLeaseV4 with the set's stkPub, the named projection, floor, bootNow, leaseKemSeed, kBoot
//            and a use store holding input.uses for the lease                         → output { P, usesAfter }
import { canonicalJsonBytes } from "../../packages/protocol/src/webEnvelope.ts";
import { credentialId, signCredential } from "../../packages/protocol/src/credential.ts";
import { TAG_UNLOCK_AUTHORITY } from "../../packages/protocol/src/authState.ts";
import {
  BootUnlockV3Error,
  REQUEST_LIFETIME_MS,
  TAG_BOOT_REPLY_V3,
  canonicalBootReplyV3,
  buildBootReplyV3,
  kemKeyId,
  openBootReplyV3,
  sealLeaseV4,
  sigKeyId,
  signSecretRequestV3,
  verifyAndOpenLeaseV4,
  verifySecretRequestV3,
} from "../../packages/protocol/src/bootUnlockV3.ts";
import { hybridSealKeygen, hybridSign, hybridSigKeygen, mldsa65PublicKey } from "../../packages/protocol/src/pqHybrid.ts";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha256";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const DAY = 86_400_000;
const HOUR = 3_600_000;

function attempt(f) {
  try {
    return { expect: "ok", output: f() };
  } catch (e) {
    if (e instanceof BootUnlockV3Error) return { expect: e.code };
    throw e;
  }
}

export async function generate({ fixtures: F, now, caseRandom }) {
  const accountId = F.accountId;
  const S = F.servers.home;
  const stk = hybridSigKeygen(unhex(S.stkEdSeed), unhex(S.stkMldsaXi));
  const serverId = sigKeyId(stk.publicKey);
  const boot = hybridSigKeygen(unhex(S.bootEdSeed), unhex(S.bootMldsaXi));
  const bootKeyId = sigKeyId(boot.publicKey);
  const other = hybridSigKeygen(unhex(F.servers.work.bootEdSeed), unhex(F.servers.work.bootMldsaXi));
  const replyKem = hybridSealKeygen(unhex(S.replyKemSeed)).publicKey;
  const leaseKem = hybridSealKeygen(unhex(S.leaseKemSeed)).publicKey;
  const workLeaseKem = hybridSealKeygen(unhex(F.servers.work.leaseKemSeed)).publicKey;
  const P = unhex(S.P);
  const kBoot = unhex(S.kBoot);
  const share = P.map((b, i) => b ^ kBoot[i]);

  const cred = (n) => {
    const f = F.credentials[n];
    const edPub = hex(ed25519.getPublicKey(unhex(f.edSeed)));
    const mldsaPub = hex(mldsa65PublicKey(unhex(f.mldsaXi)));
    const id = credentialId(unhex(edPub), unhex(mldsaPub));
    const sign = (purpose, payload) => signCredential({ edSeed: unhex(f.edSeed), mldsaSeed: unhex(f.mldsaXi) }, purpose, payload, { deterministic: true });
    return { id, edPub, mldsaPub, sign };
  };
  const C = { admin: cred("admin-phone"), member: cred("member-phone"), surface: cred("key-surface"), browser: cred("browser"), watch: cred("watch"), stranger: cred("stranger") };
  const raF = F.recoveryAuthorities.ra;
  const ra = (() => {
    const edPub = hex(ed25519.getPublicKey(unhex(raF.edSeed)));
    const mldsaPub = hex(mldsa65PublicKey(unhex(raF.mldsaXi)));
    const person = F.people.a;
    const sign = (purpose, payload) => {
      const s = signCredential({ edSeed: unhex(raF.edSeed), mldsaSeed: unhex(raF.mldsaXi) }, purpose, payload, { deterministic: true });
      return { role: "recovery-authority", person, ed: s.ed, mldsa: s.mldsa };
    };
    return { person, id: credentialId(unhex(edPub), unhex(mldsaPub)), edPub, mldsaPub, sign };
  })();

  // §30.3 projections (signed by the STK), version 7, generation 1.
  const projHash = hex(Buffer.alloc(32, 0x7e));
  const row = (c, perm, extra = {}) => ({ id: c.id, edPub: c.edPub, mldsaPub: c.mldsaPub, perm, ...extra });
  const baseBody = (over = {}) => {
    const unlockers = [
      row(C.admin, "unlock"),
      row(C.admin, "restore-unlock"),
      row(C.member, "unlock"),
      row(C.surface, "lease"),
      row(C.surface, "restore-unlock"),
      row(C.watch, "lease", { expiresAt: now - HOUR }),
      row(C.browser, "unlock", { expiresAt: now }),
    ].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : a.perm < b.perm ? -1 : a.perm > b.perm ? 1 : 0));
    return {
      v: 1, accountId, serverId, version: 7, stateHash: projHash, shareGen: 1, shareId: hex(Buffer.alloc(16, 0x51)), issuedAt: now - DAY,
      unlockMode: "lease", unlockers, recoveryAuthorities: [{ person: ra.person, id: ra.id, edPub: ra.edPub, mldsaPub: ra.mldsaPub }], ...over,
    };
  };
  const signProj = (body) => ({ body, sig: hex(hybridSign(stk.secretKey, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body), { deterministic: true })) });
  const projections = {
    main: signProj(baseBody()),
    approve: signProj(baseBody({ unlockMode: "approve" })),
  };

  const live = { nonce: hex(Buffer.alloc(32, 0x4e)), bootKeyId, replyKemSeed: S.replyKemSeed };
  const cases = [];
  const add = (name, kind, input, run) => cases.push({ name, kind, input, ...attempt(run) });

  // ── requests (§30.4) ──
  const reqFields = (over = {}) => ({
    serverDomain: "home.quiet-harbour.flagship.services", bootPubHex: hex(boot.publicKey.subarray(0, 32)), bootKeyId, nonce: live.nonce,
    replyKemPub: hex(replyKem), issuedAt: now - HOUR, expiresAt: now - HOUR + REQUEST_LIFETIME_MS, projVersion: 7, projHash, shareGen: 1, ...over,
  });
  const reqWire = signSecretRequestV3(reqFields(), boot.secretKey, { deterministic: true });
  const request = (name, wire, at = now, pub = boot.publicKey) =>
    add(name, "request", { wire, bootHybridPub: hex(pub), now: at }, () => ({ replyKemKeyId: kemKeyId(unhex(verifySecretRequestV3(wire, pub, at).replyKemPub)) }));
  request("request-ok", reqWire);
  request("request-other-boot-key", reqWire, now, other.publicKey);
  request("request-expired", reqWire, now - HOUR + REQUEST_LIFETIME_MS);
  request("request-from-the-future", reqWire, now - 2 * HOUR);
  request("request-tampered-projection", { ...clone(reqWire), projVersion: 8 });
  request("request-wrong-lifetime", signSecretRequestV3Loose(reqFields({ expiresAt: now + 7 * HOUR }), boot.secretKey));
  request("request-v2", { ...clone(reqWire), v: 2 });

  // ── replies (§30.5) ──
  const reqFor = (over = {}) => ({ bootKeyId, nonce: live.nonce, replyKemPub: hex(replyKem), projVersion: 7, projHash, shareGen: 1, ...over });
  const reply = (name, { kind = "unlock", signer = C.member, signerId, sign, secret, rq, over, issuedAt = now - 60_000 } = {}) =>
    buildReplyCase(name, { kind, signerId: signerId ?? signer.id, sign: sign ?? signer.sign, secret: secret ?? (kind === "unlock" ? share : P), rq: reqFor(rq), over, issuedAt });
  const replies = {};
  function buildReplyCase(name, x) {
    const w = buildBootReplyV3({ kind: x.kind, accountId, serverId, request: x.rq, signer: x.signerId, secret: x.secret, issuedAt: x.issuedAt }, x.sign, unhex(caseRandom(name).eseed));
    replies[name] = w;
    return x.over ? { ...clone(w), ...x.over } : w;
  }
  /** Seals with `sealAs` (another nonce or reply key) and signs the statement the box will rebuild. */
  function forgeReply(name, sealAs) {
    const rq = reqFor();
    const sealedFor = { ...rq, ...sealAs };
    const w = buildBootReplyV3({ kind: "unlock", accountId, serverId, request: sealedFor, signer: C.member.id, secret: share, issuedAt: now - 60_000 }, () => ({}), unhex(caseRandom(name).eseed));
    const statement = canonicalBootReplyV3({
      kind: "unlock", accountId, serverId, bootKeyId, nonce: rq.nonce, replyKemKeyId: kemKeyId(replyKem), signer: C.member.id, authVersion: 7, projHash, shareGen: 1,
      sealedDigest: hex(sha256(unhex(w.sealed))), issuedAt: w.issuedAt,
    });
    return { ...w, sig: C.member.sign(TAG_BOOT_REPLY_V3, statement) };
  }
  const openCase = (name, wire, { projection = "main", floor = 7, at = now, consumed = false } = {}) =>
    add(name, "reply", { reply: wire, projection, floor, bootNow: at, ...(consumed ? { consumed: true } : {}) }, () => {
      if (consumed) throw new BootUnlockV3Error("replayed");
      const r = openBootReplyV3({ reply: wire, projectionFile: projections[projection], stkPub: stk.publicKey, floor, bootNow: at, request: { ...live, replyKemSeed: unhex(live.replyKemSeed) }, kBoot });
      return { P: hex(r.P) };
    });
  openCase("reply-unlock-ok", reply("reply-unlock-ok"));
  openCase("reply-restore-ok", reply("reply-restore-ok", { kind: "restore", signer: C.surface }));
  openCase("reply-restore-by-recovery-authority", reply("reply-restore-by-recovery-authority", { kind: "restore", signerId: `recovery-authority:${ra.person}`, sign: ra.sign }));
  openCase("reply-v2", { ...clone(replies["reply-unlock-ok"]), v: 2 });
  openCase("reply-unknown-kind", { ...clone(replies["reply-unlock-ok"]), kind: "lease" });
  openCase("reply-wrong-server", reply("reply-wrong-server", { over: { serverId: "ab".repeat(32) } }));
  openCase("reply-below-floor", replies["reply-unlock-ok"], { floor: 8 });
  openCase("reply-wrong-signer", reply("reply-wrong-signer", { signer: C.stranger }));
  openCase("reply-revoked-signer", reply("reply-revoked-signer", { signer: C.watch }));
  openCase("reply-expired-at-boot", reply("reply-expired-at-boot", { signer: C.browser }));
  openCase("reply-unlock-without-unlock", reply("reply-unlock-without-unlock", { signer: C.surface }));
  openCase("reply-restore-without-restore-unlock", reply("reply-restore-without-restore-unlock", { kind: "restore", signer: C.member }));
  openCase("reply-unknown-recovery-authority", reply("reply-unknown-recovery-authority", { kind: "restore", signerId: `recovery-authority:${"cd".repeat(16)}`, sign: ra.sign }));
  openCase("reply-older-state", reply("reply-older-state", { rq: { projVersion: 6 } }));
  openCase("reply-other-generation", reply("reply-other-generation", { rq: { shareGen: 2 } }));
  openCase("reply-other-state-hash", reply("reply-other-state-hash", { rq: { projHash: hex(Buffer.alloc(32, 0x01)) } }));
  openCase("reply-signed-by-another", reply("reply-signed-by-another", { signer: C.member, sign: C.admin.sign }));
  openCase("reply-ciphertext-swap", { ...clone(replies["reply-unlock-ok"]), sealed: replies["reply-restore-ok"].sealed });
  // An app that signs the box's statement but seals under another nonce or key (only step 8 can catch it), and an
  // honest reply to another request (its statement names the other nonce: the signature fails first).
  openCase("reply-signed-for-another-request", reply("reply-signed-for-another-request", { rq: { nonce: hex(Buffer.alloc(32, 0x99)) } }));
  openCase("reply-sealed-under-another-nonce", forgeReply("reply-sealed-under-another-nonce", { nonce: hex(Buffer.alloc(32, 0x99)) }));
  openCase("reply-sealed-to-another-key", forgeReply("reply-sealed-to-another-key", { replyKemPub: hex(workLeaseKem) }));
  openCase("reply-replay-after-consume", replies["reply-unlock-ok"], { consumed: true });

  // ── leases (§30.7, §30.9) ──
  const leaseId = hex(Buffer.alloc(16, 0x1e));
  const lease = (name, { signer = C.surface, sign, kemPub = leaseKem, over = {}, sealOver = {} } = {}) => {
    const w = sealLeaseV4(
      { accountId, serverId, leaseKemPub: hex(kemPub), leaseId, shareGen: 1, credId: signer.id, authVersion: 7, projHash, share, issuedAt: now - HOUR, expiresAt: now + 30 * DAY, maxUses: 3, ...sealOver },
      sign ?? signer.sign,
      unhex(caseRandom(name).eseed),
    );
    return { ...w, ...over };
  };
  const leaseCase = (name, wire, { projection = "main", floor = 7, at = now, uses = 0 } = {}) =>
    add(name, "lease", { lease: wire, projection, floor, bootNow: at, uses }, () => {
      const counts = new Map([[leaseId, uses]]);
      const store = { uses: (id) => counts.get(id) ?? 0, consume: (id) => counts.set(id, (counts.get(id) ?? 0) + 1) };
      const r = verifyAndOpenLeaseV4({ lease: wire, projectionFile: projections[projection], stkPub: stk.publicKey, floor, bootNow: at, leaseKemSeed: unhex(S.leaseKemSeed), kBoot, store });
      return { P: hex(r.P), usesAfter: counts.get(leaseId) };
    });
  const leaseOk = lease("lease-ok");
  leaseCase("lease-ok", leaseOk);
  leaseCase("lease-last-use", leaseOk, { uses: 2 });
  leaseCase("lease-exhausted", leaseOk, { uses: 3 });
  leaseCase("lease-v3", { ...clone(leaseOk), v: 3 });
  leaseCase("lease-too-many-uses", { ...clone(leaseOk), maxUses: 17 });
  leaseCase("lease-wrong-server", lease("lease-wrong-server", { over: { serverId: "ab".repeat(32) } }));
  leaseCase("lease-below-floor", leaseOk, { floor: 8 });
  leaseCase("lease-attended-mode", leaseOk, { projection: "approve" });
  leaseCase("lease-other-recipient", lease("lease-other-recipient", { kemPub: workLeaseKem }));
  leaseCase("lease-unknown-issuer", lease("lease-unknown-issuer", { signer: C.stranger }));
  leaseCase("lease-issuer-without-lease", lease("lease-issuer-without-lease", { signer: C.member }));
  leaseCase("lease-issuer-expired-at-boot", lease("lease-issuer-expired-at-boot", { signer: C.watch }));
  leaseCase("lease-older-state", lease("lease-older-state", { sealOver: { authVersion: 6 } }));
  leaseCase("lease-other-generation", lease("lease-other-generation", { sealOver: { shareGen: 2 } }));
  leaseCase("lease-other-state-hash", lease("lease-other-state-hash", { sealOver: { projHash: hex(Buffer.alloc(32, 0x01)) } }));
  leaseCase("lease-uses-raised", { ...clone(leaseOk), maxUses: 16 });
  leaseCase("lease-expired", leaseOk, { at: now + 30 * DAY });
  leaseCase("lease-not-yet-valid", lease("lease-not-yet-valid", { sealOver: { issuedAt: now + HOUR, expiresAt: now + 2 * DAY } }));

  return {
    set: "boot-unlock-v3",
    spec: "pq-suites.md §30.3-§30.9",
    generator: "scripts/q01-vectors/boot-unlock-v3.mjs",
    about:
      "Unlock v3 on the box: the request under the boot hybrid key, the interactive reply (unlock S or restore P) checked in §30.5's order against the /boot projection at bootNow, and the lease through its own verifier with a durable use count (§30.9).",
    now,
    fixtures: {
      accountId,
      serverId,
      stkPub: hex(stk.publicKey),
      bootHybridPub: hex(boot.publicKey),
      kBoot: S.kBoot,
      leaseKemSeed: S.leaseKemSeed,
      live,
      projections,
      // The boot key's seeds and the request-ok fields: a box port signs them deterministically and must produce
      // request-ok's wire byte for byte.
      bootSign: { edSeed: S.bootEdSeed, mldsaXi: S.bootMldsaXi, request: reqFields() },
    },
    cases,
  };
}

/** A request signed without the lifetime check (a box that set its own lifetime), to show the verifier refuses it. */
function signSecretRequestV3Loose(r, bootSecret) {
  const enc = new TextEncoder();
  const replyKemKeyId = kemKeyId(unhex(r.replyKemPub));
  const statement = enc.encode(
    ["flagship/secret-request/v2", r.serverDomain, r.bootPubHex, "unlock-key", r.nonce, replyKemKeyId, r.issuedAt, r.expiresAt, r.projVersion, r.projHash, r.shareGen].join("|"),
  );
  return { v: 3, purpose: "unlock-key", ...r, sig: hex(hybridSign(bootSecret, "flagship/secret-request/v2", statement, { deterministic: true })) };
}
