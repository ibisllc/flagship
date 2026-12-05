// Generator of packages/protocol/test-vectors/auth-state (pq-suites.md §28, §30.3, §32.3; P02).
// Run: npx tsx scripts/q01-vectors.mjs --write auth-state   (tsx: it imports the TypeScript sources)
// Every hop, checkpoint and projection is signed deterministically (ML-DSA rnd = 0^32) from the §26.6.1 fixtures.
import { ed25519 } from "@noble/curves/ed25519.js";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  freshnessDetail,
  holderCheck,
  recoveryStep,
  signAuthStateBody,
  signCheckpoint,
  signUnlockProjection,
  sortHopSigs,
  stateHash,
  unlockProjection,
  verifyCheckpoint,
  verifyHop,
  verifyUnlockProjection,
  ZERO_HASH,
} from "../../packages/protocol/src/authState.ts";
import { credentialId, recordHash } from "../../packages/protocol/src/authStateCredentialStandIn.ts";
import { hybridSealKeygen, hybridSigKeygen, mldsa65PublicKey, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const DAY = 86_400_000;
const HOUR = 3_600_000;

function umkDerive(umkHex, info) {
  return hkdf(sha256, unhex(umkHex), new Uint8Array(32), new TextEncoder().encode(info), 32);
}

function signer(edSeedHex, mldsaXiHex) {
  const edPub = hex(ed25519.getPublicKey(unhex(edSeedHex)));
  const mldsaPub = hex(mldsa65PublicKey(unhex(mldsaXiHex)));
  return { id: credentialId(unhex(edPub), unhex(mldsaPub)), edPub, mldsaPub, secret: unhex(edSeedHex + mldsaXiHex) };
}
const pubKey = (s) => ({ id: s.id, edPub: s.edPub, mldsaPub: s.mldsaPub });

const KINDS = {
  "admin-phone": ["phone", "hardware"],
  "admin-phone-2": ["phone", "hardware-wrapped"],
  "member-phone": ["phone", "hardware-wrapped"],
  browser: ["browser", "software"],
  "key-surface": ["key-surface", "software"],
  watch: ["watch", "hardware-wrapped"],
  share: ["share", "hardware-wrapped"],
  stranger: ["phone", "software"],
};

export async function generate({ fixtures: F, now }) {
  const accountId = F.accountId;
  const C = {};
  for (const [n, f] of Object.entries(F.credentials)) {
    const s = signer(f.edSeed, f.mldsaXi);
    const [kind, custody] = KINDS[n];
    const record = {
      v: 1,
      kind,
      edPub: s.edPub,
      mldsaPub: s.mldsaPub,
      kemUnlockPub: hex(hybridSealKeygen(unhex(f.kemUnlockSeed)).publicKey),
      ...(kind === "watch" ? {} : { kemBackupPub: hex(hybridSealKeygen(unhex(f.kemBackupSeed)).publicKey) }),
      custody,
      createdAt: now - 30 * DAY,
    };
    C[n] = { ...s, record, recordHash: recordHash(record), kind, custody };
  }
  const S = {};
  for (const [n, f] of Object.entries(F.servers)) {
    const stk = hybridSigKeygen(unhex(f.stkEdSeed), unhex(f.stkMldsaXi));
    const boot = hybridSigKeygen(unhex(f.bootEdSeed), unhex(f.bootMldsaXi));
    S[n] = {
      stkSecret: stk.secretKey,
      stkPub: hex(stk.publicKey),
      entry: {
        serverId: hex(pqKeyId(0x0002, stk.publicKey)),
        domain: `${n}.q01-fixture.flagship.services`,
        stkEd: hex(stk.publicKey.subarray(0, 32)),
        stkMldsa: hex(stk.publicKey.subarray(32)),
        bootKeyId: hex(pqKeyId(0x0002, boot.publicKey)),
        boxKemId: hex(pqKeyId(0x0001, hybridSealKeygen(unhex(f.boxKemSeed)).publicKey)),
        custody: n === "home" ? "tpm" : "software",
        unlockMode: n === "home" ? "approve" : "lease",
      },
    };
  }
  const home = S.home.entry.serverId;
  const servers = [S.home.entry, S.work.entry].sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
  const RA = { ra: signer(F.recoveryAuthorities.ra.edSeed, F.recoveryAuthorities.ra.mldsaXi), ra2: signer(F.recoveryAuthorities.ra2.edSeed, F.recoveryAuthorities.ra2.mldsaXi) };
  const umkState = (umk) => {
    const proof = signer(hex(umkDerive(umk, "flagship/umk-proof/ed25519/v1")), hex(umkDerive(umk, "flagship/umk-proof/mldsa65/v1")));
    const rcp = hybridSealKeygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
    return { proof, recipient: { keyId: hex(pqKeyId(0x0001, rcp)), xwingPub: hex(rcp) } };
  };
  const U1 = umkState(F.umk);
  const U2 = umkState(F.umk2);

  // §28.1.1 label, under the directory key of UMK.
  const labelKey = hkdf(sha256, umkDerive(F.umk, "flagship/directory-key/v1"), new Uint8Array(32), new TextEncoder().encode("flagship/credential-label/v1"), 32);
  const label = (credId, name) => {
    const nonce = sha256(new TextEncoder().encode(`label/${credId}`)).subarray(0, 12);
    const aad = new Uint8Array([...unhex(accountId), ...unhex(credId)]);
    return hex(nonce) + hex(gcm(labelKey, nonce, aad).encrypt(new TextEncoder().encode(name)));
  };

  const entry = (n, permissions, extra = {}) => ({ id: C[n].id, kind: C[n].kind, recordHash: C[n].recordHash, custody: C[n].custody, permissions: [...permissions].sort(), ...extra });
  const sortCreds = (cs) => [...cs].sort((a, b) => (a.id < b.id ? -1 : 1));
  const baseBody = (over) => ({
    v: 1,
    accountId,
    version: 1,
    prevHash: ZERO_HASH,
    transition: "genesis",
    issuedAt: now - 10 * DAY,
    umkEpoch: 1,
    umkProofKey: pubKey(U1.proof),
    accountBackupRecipient: U1.recipient,
    recoveryAuthority: pubKey(RA.ra),
    recoveryDelaySec: 259200,
    servers,
    credentials: [],
    ...over,
  });
  const credSig = (body, n) => signAuthStateBody(body, "credential", C[n].secret, { cred: C[n].id, deterministic: true });
  const roleSig = (body, role, s) => signAuthStateBody(body, role, s.secret, { deterministic: true });
  const recordsFor = (body, known) => body.credentials.filter((c) => !known.has(c.recordHash)).map((c) => Object.values(C).find((x) => x.id === c.id).record)
    .sort((a, b) => (credentialId(unhex(a.edPub), unhex(a.mldsaPub)) < credentialId(unhex(b.edPub), unhex(b.mldsaPub)) ? -1 : 1));
  const hopOf = (body, sigs, known, extra = {}) => ({ body, sigs: sortHopSigs(sigs), records: recordsFor(body, known), ...extra });

  // ── the fixture chain ──
  const hops = {};
  const knownAfter = {};
  const g1Body = baseBody({
    credentials: sortCreds([
      entry("admin-phone", ["admin", "checkpoint", "restore-unlock", "unlock:*"], { label: label(C["admin-phone"].id, "Harbour phone") }),
      entry("admin-phone-2", ["admin", `lease:${home}`, "unlock:*"]),
      entry("browser", ["order:apps", `unlock:${home}`]),
    ]),
  });
  hops.g1 = hopOf(g1Body, [credSig(g1Body, "admin-phone"), roleSig(g1Body, "recovery-authority", RA.ra)], new Set());
  const h1 = stateHash(g1Body);
  const known1 = new Set(g1Body.credentials.map((c) => c.recordHash));
  const next = (prevBody, prevHash, over) => ({ ...clone(prevBody), version: prevBody.version + 1, prevHash, transition: "change", issuedAt: prevBody.issuedAt + DAY, ...over });

  const g2Body = next(g1Body, h1, {
    credentials: sortCreds([...g1Body.credentials, entry("member-phone", ["order:apps", "order:members", "unlock:*"]), entry("watch", [`unlock:${home}`], { expiresAt: now + 365 * DAY })]),
  });
  hops.g2 = hopOf(g2Body, [credSig(g2Body, "admin-phone")], known1);
  const h2 = stateHash(g2Body);
  const known2 = new Set(g2Body.credentials.map((c) => c.recordHash));
  const g3Body = next(g2Body, h2, { credentials: g2Body.credentials.filter((c) => c.id !== C["admin-phone-2"].id) });
  hops.g3 = hopOf(g3Body, [credSig(g3Body, "admin-phone")], known2);
  const h3 = stateHash(g3Body);
  const known3 = new Set(g3Body.credentials.map((c) => c.recordHash));
  // admin-phone-2 expires one hour ago.
  const g2eBody = next(g1Body, h1, {
    credentials: sortCreds([...g1Body.credentials.filter((c) => c.id !== C["admin-phone-2"].id), entry("admin-phone-2", ["admin", `lease:${home}`, "unlock:*"], { expiresAt: now - HOUR })]),
  });
  hops.g2e = hopOf(g2eBody, [credSig(g2eBody, "admin-phone")], known1);
  const h2e = stateHash(g2eBody);
  void knownAfter;

  // recovery-replace and umk-rotate from g2.
  const rrBody = next(g2Body, h2, { transition: "recovery-replace", recoveryAuthority: pubKey(RA.ra2), credentials: [entry("key-surface", ["admin", "checkpoint", "restore-unlock"])] });
  hops.rr = hopOf(rrBody, [roleSig(rrBody, "recovery-authority", RA.ra), roleSig(rrBody, "umk-proof", U1.proof)], known2);
  const rr2Body = next(g2Body, h2, { transition: "recovery-replace", recoveryAuthority: pubKey(RA.ra2), credentials: [entry("stranger", ["admin", "checkpoint"])] });
  hops.rr2 = hopOf(rr2Body, [roleSig(rr2Body, "recovery-authority", RA.ra), roleSig(rr2Body, "umk-proof", U1.proof)], known2);
  const urBody = next(g2Body, h2, { transition: "umk-rotate", umkEpoch: 2, umkProofKey: pubKey(U2.proof), accountBackupRecipient: U2.recipient, recoveryAuthority: pubKey(RA.ra2) });

  // ── hop cases ──
  const cases = [];
  const resolveChain = (names) => {
    let st = null;
    for (const n of names) {
      const r = verifyHop(st, hops[n], undefined, now);
      if (!r.ok) throw new Error(`fixture hop ${n}: ${r.code}`);
      st = r.state;
    }
    return st;
  };
  const hopCase = (name, chain, hop, expect) => {
    const prev = resolveChain(chain);
    const h = typeof hop === "string" ? hops[hop] : hop;
    const r = verifyHop(prev, h, undefined, now);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`hop case ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "hop", input: { chain, hop }, expect, ...(r.ok ? { output: { version: r.state.body.version, stateHash: r.state.stateHash } } : {}) });
  };
  const resign = (body, signers, known) => hopOf(body, signers.map((f) => f(body)), known);
  const byAdmin = (b) => credSig(b, "admin-phone");

  hopCase("genesis", [], "g1", "ok");
  hopCase("change-adds-member-phone", ["g1"], "g2", "ok");
  hopCase("change-revokes-admin", ["g1", "g2"], "g3", "ok");
  hopCase("change-sets-expiry", ["g1"], "g2e", "ok");
  hopCase("change-by-non-admin", ["g1"], resign(g2Body, [(b) => credSig(b, "browser")], known1), "auth-state-signers");
  hopCase("genesis-without-recovery-authority", [], resign(g1Body, [byAdmin], new Set()), "auth-state-signers");
  hopCase("genesis-founder-not-admin", [], resign(g1Body, [(b) => credSig(b, "browser"), (b) => roleSig(b, "recovery-authority", RA.ra)], new Set()), "auth-state-signers");
  {
    const b = next(g3Body, h3, { credentials: sortCreds([...g3Body.credentials, entry("stranger", ["order:apps"])]) });
    hopCase("hop-by-revoked-admin", ["g1", "g2", "g3"], resign(b, [(x) => credSig(x, "admin-phone-2")], known3), "signer-unknown");
  }
  {
    const b = next(g2eBody, h2e, { credentials: sortCreds([...g2eBody.credentials, entry("stranger", ["order:apps"])]) });
    hopCase("hop-by-expired-admin", ["g1", "g2e"], resign(b, [(x) => credSig(x, "admin-phone-2")], new Set(g2eBody.credentials.map((c) => c.recordHash))), "signer-unknown");
  }
  hopCase("version-skip", ["g1"], resign({ ...clone(g2Body), version: 3 }, [byAdmin], known1), "auth-state-chain");
  hopCase("wrong-prev-hash", ["g1"], resign({ ...clone(g2Body), prevHash: hex(sha256(new TextEncoder().encode("other"))) }, [byAdmin], known1), "auth-state-chain");
  hopCase("issued-at-not-increasing", ["g1"], resign({ ...clone(g2Body), issuedAt: g1Body.issuedAt }, [byAdmin], known1), "auth-state-chain");
  hopCase("genesis-after-genesis", ["g1"], resign({ ...clone(g2Body), transition: "genesis" }, [byAdmin, (b) => roleSig(b, "recovery-authority", RA.ra)], known1), "auth-state-chain");
  hopCase("issued-in-the-future", ["g1"], resign({ ...clone(g2Body), issuedAt: now + 10 * 60_000 }, [byAdmin], known1), "not-yet-valid");
  hopCase("change-touches-umk-proof-key", ["g1"], resign({ ...clone(g2Body), umkProofKey: pubKey(U2.proof) }, [byAdmin], known1), "auth-state-scope");
  hopCase("change-touches-recipient", ["g1"], resign({ ...clone(g2Body), accountBackupRecipient: U2.recipient }, [byAdmin], known1), "auth-state-scope");
  {
    const b = clone(g2Body);
    b.credentials = b.credentials.map((c) => (c.id === C.browser.id ? { ...c, permissions: ["admin", "order:apps", `unlock:${home}`] } : c));
    hopCase("browser-granted-admin", ["g1"], resign(b, [byAdmin], known1), "auth-state-scope");
    const w = clone(g2Body);
    w.credentials = w.credentials.map((c) => (c.id === C.watch.id ? { ...c, permissions: ["order:apps", `unlock:${home}`] } : c));
    hopCase("watch-granted-order-apps", ["g1"], resign(w, [byAdmin], known1), "auth-state-scope");
    const u = clone(g2Body);
    const ghost = hex(sha256(new TextEncoder().encode("ghost-server")));
    u.credentials = u.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["order:apps", `unlock:${ghost}`] } : c));
    hopCase("permission-names-unknown-server", ["g1"], resign(u, [byAdmin], known1), "auth-state-scope");
    const g = clone(g2Body);
    g.credentials = g.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["order:apps", "order:everything"] } : c));
    hopCase("permission-grammar", ["g1"], resign(g, [byAdmin], known1), "bad-encoding");
  }
  {
    const b = next(g1Body, h1, { credentials: sortCreds([entry("browser", ["order:apps", `unlock:${home}`]), entry("member-phone", ["order:apps", "unlock:*"])]) });
    hopCase("last-admin-removed", ["g1"], resign(b, [byAdmin], known1), "no-admin-left");
  }
  hopCase("custody-below-policy", ["g1"], resign({ ...clone(g2Body), policy: { minCustody: { admin: "hardware" } } }, [byAdmin], known1), "custody-below-policy");
  hopCase("policy-met", ["g1"], resign({ ...clone(g2Body), policy: { minCustody: { checkpoint: "hardware" } } }, [byAdmin], known1), "ok");
  {
    const h = clone(hops.g2);
    h.body.v = 2;
    hopCase("version-2", ["g1"], h, "unsupported-version");
    const t = clone(hops.g2);
    t.body.transition = "merge";
    hopCase("unknown-transition", ["g1"], t, "unsupported-version");
    const m = clone(hops.g2);
    m.records = [];
    hopCase("record-missing", ["g1"], m, "bad-encoding");
    const x = clone(hops.g2);
    x.records[0].createdAt += 1;
    hopCase("record-hash-mismatch", ["g1"], x, "bad-encoding");
    const e = clone(hops.g2);
    e.records.push(clone(C.stranger.record));
    e.records.sort((a, b) => (credentialId(unhex(a.edPub), unhex(a.mldsaPub)) < credentialId(unhex(b.edPub), unhex(b.mldsaPub)) ? -1 : 1));
    hopCase("record-not-named", ["g1"], e, "bad-encoding");
    const o = clone(hops.g2);
    o.body.credentials.reverse();
    hopCase("credentials-unsorted", ["g1"], o, "bad-encoding");
    const u = clone(hops.g2);
    u.body.credentials[0].id = u.body.credentials[0].id.toUpperCase();
    hopCase("uppercase-hex", ["g1"], u, "bad-encoding");
    const k = clone(hops.g2);
    k.body.credentials = k.body.credentials.map((c) => ({ ...c, kind: c.id === C.watch.id ? "studio" : c.kind }));
    hopCase("unknown-credential-kind", ["g1"], k, "unsupported-version");
    const d = clone(hops.g2);
    d.body.recoveryDelaySec = 3600;
    hopCase("recovery-delay-not-72h", ["g1"], d, "bad-encoding");
    const sm = clone(hops.g2);
    delete sm.sigs[0].mldsa;
    hopCase("signature-half-missing", ["g1"], sm, "signature-missing");
    const mx = clone(hops.g2);
    const strangerSig = credSig(g2Body, "stranger");
    mx.sigs[0].ed = strangerSig.ed;
    hopCase("mixed-credential-halves", ["g1"], mx, "mixed-credential");
    const bs = clone(hops.g2);
    bs.sigs[0].ed = strangerSig.ed;
    bs.sigs[0].mldsa = strangerSig.mldsa;
    hopCase("both-halves-from-another-credential", ["g1"], bs, "bad-signature");
  }
  {
    // A record whose Ed25519 key is the identity point: every id and hash consistent, the key invalid.
    const rec = { ...clone(C.stranger.record), edPub: "01" + "00".repeat(31) };
    const id = credentialId(unhex(rec.edPub), unhex(rec.mldsaPub));
    const b = next(g1Body, h1, { credentials: sortCreds([...g1Body.credentials, { id, kind: "phone", recordHash: recordHash(rec), custody: "software", permissions: ["order:apps"] }]) });
    hopCase("identity-ed25519-key", ["g1"], { body: b, sigs: [byAdmin(b)], records: [rec] }, "bad-public-key");
  }
  // umk-rotate.
  hops.ur = hopOf(urBody, [byAdmin(urBody), roleSig(urBody, "umk-proof", U1.proof), roleSig(urBody, "umk-proof-new", U2.proof)], known2);
  hopCase("umk-rotate", ["g1", "g2"], "ur", "ok");
  hopCase("umk-rotate-without-new-proof", ["g1", "g2"], resign(urBody, [byAdmin, (b) => roleSig(b, "umk-proof", U1.proof)], known2), "auth-state-signers");
  hopCase("umk-rotate-keeps-recovery-authority", ["g1", "g2"],
    resign({ ...clone(urBody), recoveryAuthority: pubKey(RA.ra) }, [byAdmin, (b) => roleSig(b, "umk-proof", U1.proof), (b) => roleSig(b, "umk-proof-new", U2.proof)], known2), "auth-state-scope");
  hopCase("umk-proof-key-signs-a-change", ["g1"], resign(g2Body, [(b) => roleSig(b, "umk-proof", U1.proof)], known1), "auth-state-signers");
  // recovery-replace (stateless verifier: accepted; the delay is the holder's, §32.3).
  hopCase("recovery-replace", ["g1", "g2"], { ...clone(hops.rr), rp3: `rp3.${now + HOUR}.${"ab".repeat(32)}` }, "ok");
  hopCase("recovery-replace-touches-servers", ["g1", "g2"],
    resign({ ...clone(rrBody), servers: [S.home.entry] }, [(b) => roleSig(b, "recovery-authority", RA.ra), (b) => roleSig(b, "umk-proof", U1.proof)], known2), "auth-state-scope");
  hopCase("recovery-replace-signed-by-new-authority", ["g1", "g2"],
    resign(rrBody, [(b) => roleSig(b, "recovery-authority", RA.ra2), (b) => roleSig(b, "umk-proof", U1.proof)], known2), "bad-signature");
  hopCase("rp3-on-a-change", ["g1"], { ...clone(hops.g2), rp3: `rp3.${now}.${"ab".repeat(32)}` }, "bad-encoding");

  // ── freshness (§28.7) ──
  const head2 = resolveChain(["g1", "g2"]);
  const cp = (n, over = {}) => signCheckpoint({ accountId, version: 2, stateHash: h2, issuedAt: now - 60_000, ...over }, C[n].id, C[n].secret, { deterministic: true });
  const freshCase = (name, checkpoints, command, expect) => {
    const got = freshnessDetail(head2, checkpoints, now, command);
    const want = expect === "ok" ? "fresh" : expect;
    if (got !== want) throw new Error(`freshness case ${name}: got ${got}, want ${want}`);
    cases.push({ name, kind: "freshness", input: { head: ["g1", "g2"], checkpoints, ...(command ? { command } : {}) }, expect, ...(expect === "ok" ? { output: { result: "fresh" } } : {}) });
  };
  freshCase("checkpoint-23h-names-head", [cp("admin-phone", { issuedAt: now - 23 * HOUR })], undefined, "ok");
  freshCase("checkpoint-25h", [cp("admin-phone", { issuedAt: now - 25 * HOUR })], undefined, "auth-state-stale");
  freshCase("checkpoint-names-newer-version", [cp("admin-phone", { version: 3, stateHash: hex(sha256(new TextEncoder().encode("newer"))) })], undefined, "needs-fetch");
  freshCase("needs-fetch-wins-over-fresh", [cp("admin-phone"), cp("admin-phone", { version: 3, stateHash: hex(sha256(new TextEncoder().encode("newer"))) })], undefined, "needs-fetch");
  freshCase("checkpoint-by-browser", [cp("browser")], undefined, "permission-denied");
  freshCase("checkpoint-by-member-phone", [cp("member-phone")], undefined, "permission-denied");
  freshCase("checkpoint-by-stranger", [cp("stranger")], undefined, "signer-unknown");
  freshCase("admin-command-is-its-own-checkpoint", [], { signer: C["admin-phone"].id, issuedAt: now - 60_000 }, "ok");
  freshCase("admin-command-over-24h", [], { signer: C["admin-phone"].id, issuedAt: now - 25 * HOUR }, "auth-state-stale");
  freshCase("member-command-is-not-a-checkpoint", [], { signer: C["member-phone"].id, issuedAt: now - 60_000 }, "auth-state-stale");
  freshCase("stale-checkpoint-and-admin-command", [cp("admin-phone", { issuedAt: now - 25 * HOUR })], { signer: C["admin-phone"].id, issuedAt: now - 60_000 }, "ok");
  freshCase("checkpoint-10-min-ahead", [cp("admin-phone", { issuedAt: now + 10 * 60_000 })], undefined, "not-yet-valid");
  freshCase("no-checkpoint", [], undefined, "auth-state-stale");
  freshCase("checkpoint-names-older-version", [cp("admin-phone", { version: 1, stateHash: h1 })], undefined, "auth-state-stale");
  freshCase("checkpoint-other-hash-at-head", [cp("admin-phone", { stateHash: hex(sha256(new TextEncoder().encode("fork"))) })], undefined, "auth-state-fork");
  {
    const t = cp("admin-phone");
    t.sig.mldsa = cp("stranger").sig.mldsa;
    freshCase("checkpoint-mixed-halves", [t], undefined, "mixed-credential");
    const v = { ...cp("admin-phone"), v: 2 };
    freshCase("checkpoint-version-2", [v], undefined, "unsupported-version");
  }
  if (verifyCheckpoint(head2, cp("admin-phone"), now) !== "ok") throw new Error("checkpoint self-check");

  // ── recovery (§32.3) ──
  const rrHash = stateHash(rrBody);
  const rr2Hash = stateHash(rr2Body);
  const rec = (state, firstSeenAt, hopName = "rr") => ({
    proposalHash: hopName === "rr" ? rrHash : rr2Hash,
    baseVersion: 2,
    baseHash: h2,
    hop: hopName,
    firstSeenAt,
    effectAt: firstSeenAt + 259200 * 1000,
    state,
  });
  const recCase = (name, head, record, event, expect, wantState) => {
    const st = resolveChain(head);
    const real = record && { ...record, hop: hops[record.hop] };
    const ev = event.type === "proposal" ? { ...event, hop: hops[event.hop] } : event;
    const r = recoveryStep(real, st, ev, now);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`recovery case ${name}: got ${got}, want ${expect}`);
    let output;
    if (r.ok) {
      const { hop: h, ...rest } = r.record ?? {};
      output = { record: r.record ? { ...rest, hop: h === hops.rr ? "rr" : "rr2" } : null, accept: !!r.accept };
      if (wantState && r.record?.state !== wantState) throw new Error(`recovery case ${name}: state ${r.record?.state}`);
    }
    cases.push({ name, kind: "recovery", input: { head, record, event }, expect, ...(output ? { output } : {}) });
  };
  recCase("proposal-starts-pending", ["g1", "g2"], null, { type: "proposal", hop: "rr" }, "ok", "pending");
  recCase("tick-before-delay", ["g1", "g2"], rec("pending", now - HOUR), { type: "tick" }, "ok", "pending");
  recCase("tick-after-delay-effective", ["g1", "g2"], rec("pending", now - 259200 * 1000 - 1), { type: "tick" }, "ok", "effective");
  recCase("tick-at-effect-time", ["g1", "g2"], rec("pending", now - 259200 * 1000), { type: "tick" }, "ok", "effective");
  recCase("cancel-pending", ["g1", "g2"], rec("pending", now - HOUR), { type: "cancel", proposalHash: rrHash }, "ok", "cancelled");
  recCase("competing-proposal", ["g1", "g2"], rec("pending", now - HOUR), { type: "proposal", hop: "rr2" }, "recovery-pending");
  recCase("cancel-with-nothing-pending", ["g1", "g2"], null, { type: "cancel", proposalHash: rrHash }, "recovery-not-pending");
  recCase("cancel-names-another-proposal", ["g1", "g2"], rec("pending", now - HOUR), { type: "cancel", proposalHash: rr2Hash }, "recovery-not-pending");
  recCase("cancel-after-effective", ["g1", "g2"], rec("effective", now - 4 * DAY), { type: "cancel", proposalHash: rrHash }, "recovery-effective");
  recCase("cancel-after-cancel", ["g1", "g2"], rec("cancelled", now - HOUR), { type: "cancel", proposalHash: rrHash }, "recovery-not-pending");
  recCase("admin-change-voids", ["g1", "g2"], rec("pending", now - HOUR), { type: "hop", transition: "change" }, "ok", "void");
  recCase("umk-rotate-voids", ["g1", "g2"], rec("pending", now - HOUR), { type: "hop", transition: "umk-rotate" }, "ok", "void");
  recCase("restart-mid-delay-keeps-effect-time", ["g1", "g2"], rec("pending", now - 2 * HOUR), { type: "proposal", hop: "rr" }, "ok", "pending");
  recCase("proposal-on-another-base", ["g1"], null, { type: "proposal", hop: "rr" }, "auth-state-chain");
  recCase("new-proposal-after-cancel", ["g1", "g2"], rec("cancelled", now - HOUR), { type: "proposal", hop: "rr2" }, "ok", "pending");

  // ── holder (§28.5) ──
  const holderCase = (name, floor, offered, accepted, expect) => {
    const r = holderCheck(floor, offered, accepted ? new Map(Object.entries(accepted).map(([k, v]) => [Number(k), v])) : undefined);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`holder case ${name}: got ${got}`);
    cases.push({ name, kind: "holder", input: { floor, offered, ...(accepted ? { accepted } : {}) }, expect, ...(r.ok ? { output: { result: r.result } } : {}) });
  };
  holderCase("rollback-below-floor", { version: 3, stateHash: h3 }, { version: 2, stateHash: h2 }, undefined, "auth-state-rollback");
  holderCase("fork-at-floor", { version: 3, stateHash: h3 }, { version: 3, stateHash: h2 }, undefined, "auth-state-fork");
  holderCase("fork-below-floor-known", { version: 3, stateHash: h3 }, { version: 2, stateHash: h2e }, { 2: h2 }, "auth-state-fork");
  holderCase("same-head", { version: 3, stateHash: h3 }, { version: 3, stateHash: h3 }, undefined, "ok");
  holderCase("advance", { version: 3, stateHash: h3 }, { version: 4, stateHash: h1 }, undefined, "ok");
  holderCase("first-head", null, { version: 1, stateHash: h1 }, undefined, "ok");

  // ── /boot projection (§30.3) ──
  const projCase = (name, server, file, floor, expect, derive) => {
    const st = head2;
    const stkPub = S[server].stkPub;
    const r = verifyUnlockProjection(file, unhex(stkPub), floor);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`projection case ${name}: got ${got}`);
    let output;
    if (r.ok) {
      const body = unlockProjection(st, S[server].entry.serverId, derive);
      if (JSON.stringify(body) !== JSON.stringify(file.body)) throw new Error(`projection case ${name}: derivation differs`);
      output = { body };
    }
    cases.push({ name, kind: "projection", input: { head: ["g1", "g2"], serverId: S[server].entry.serverId, ...derive, stkPub, floor, file }, expect, ...(output ? { output } : {}) });
  };
  const derive = (s) => ({ shareGen: 1, shareId: hex(sha256(new TextEncoder().encode(`${s}/share-id`)).subarray(0, 16)), issuedAt: now - 60_000 });
  const projFile = (s, mutate = (b) => b) => signUnlockProjection(mutate(unlockProjection(head2, S[s].entry.serverId, derive(s))), S[s].stkSecret, { deterministic: true });
  const homeFile = projFile("home");
  projCase("projection-home", "home", homeFile, 2, "ok", derive("home"));
  projCase("projection-work", "work", projFile("work"), 1, "ok", derive("work"));
  projCase("projection-below-floor", "home", homeFile, 3, "unlock-below-floor", derive("home"));
  {
    const t = clone(homeFile);
    t.sig = (t.sig[0] === "0" ? "1" : "0") + t.sig.slice(1);
    projCase("projection-tampered-signature", "home", t, 2, "bad-signature", derive("home"));
    projCase("projection-signed-by-another-server", "home", projFile("work", (b) => ({ ...b, serverId: S.home.entry.serverId })), 2, "bad-signature", derive("home"));
    projCase("projection-version-2", "home", projFile("home", (b) => ({ ...b, v: 2 })), 2, "unsupported-version", derive("home"));
    projCase("projection-unsorted", "home", projFile("home", (b) => ({ ...b, unlockers: [...b.unlockers].reverse() })), 2, "bad-encoding", derive("home"));
  }

  return {
    set: "auth-state",
    spec: "pq-suites.md §28 (also §30.3 projection, §32.3 recovery)",
    generator: "scripts/q01-vectors/auth-state.mjs",
    about:
      "Authorization-state hops (kind hop: verify `hop` after the chain `input.chain` of fixture hops, each verified from genesis; output version and stateHash), the 24-hour rule (kind freshness: freshnessDetail of the head named by input.head with input.checkpoints and an already-verified input.command; ok means fresh), the recovery-replace machine (kind recovery: recoveryStep; hop names refer to fixtures.hops; output.record omits nothing but the hop, given by name), the holder floor rule (kind holder) and the /boot unlock projection (kind projection: verify input.file under input.stkPub against input.floor; on ok, derive the body from the head and compare). Clients (webapp, Swift, Kotlin) check hop, freshness, recovery and holder; the box ports (Rust) check every kind; Go (premount) checks projection only. All times are against `now`.",
    now,
    fixtures: {
      accountId,
      credentials: Object.fromEntries(Object.entries(C).map(([n, c]) => [n, { id: c.id, recordHash: c.recordHash }])),
      servers: Object.fromEntries(Object.entries(S).map(([n, s]) => [n, { serverId: s.entry.serverId, stkPub: s.stkPub }])),
      stateHashes: { g1: h1, g2: h2, g3: h3, g2e: h2e, rr: rrHash, rr2: rr2Hash },
      hops,
    },
    cases,
  };
}
