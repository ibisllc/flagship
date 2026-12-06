// Generator of packages/protocol/test-vectors/auth-state (pq-suites.md §28, §26.7.3, §30.3, §32.2-§32.6; P02R).
// Run: npx tsx scripts/q01-vectors.mjs --write auth-state   (tsx: it imports the TypeScript sources)
// Every hop, delta, cancel and projection is signed deterministically (ML-DSA rnd = 0^32) from the §26.6.1 fixtures.
import { ed25519 } from "@noble/curves/ed25519.js";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  activeUnlockers,
  applyRecoveryDelta,
  decisionFields,
  effectiveHead,
  holderCheck,
  hopTouchesPerson,
  receiptFreshness,
  recoveryStep,
  signAuthStateBody,
  signRecoveryCancel,
  signUnlockProjection,
  sortHopSigs,
  stateHash,
  unlockProjection,
  verifyHop,
  verifyProposal,
  verifyRecoveryCancel,
  verifyUnlockProjection,
  ZERO_HASH,
  applyServerJoin,
  serverJoinMessage,
} from "../../packages/protocol/src/authState.ts";
import { buildServerJoinHop, deriveJoinKey, reserveJoinSlots, withoutJoinSlot } from "../../packages/protocol/src/serverJoin.ts";
import { credentialId, recordHash } from "../../packages/protocol/src/credential.ts";
import { hybridSealKeygen, hybridSign, hybridSigKeygen, mldsa65PublicKey, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const DAY = 86_400_000;
const HOUR = 3_600_000;
const DELAY = 259_200_000;
const RP3 = "rp3.0123456789abcdef.1790003600000.ab";

function umkDerive(umkHex, info) {
  return hkdf(sha256, unhex(umkHex), new Uint8Array(32), new TextEncoder().encode(info), 32);
}

function signer(edSeedHex, mldsaXiHex) {
  const edPub = hex(ed25519.getPublicKey(unhex(edSeedHex)));
  const mldsaPub = hex(mldsa65PublicKey(unhex(mldsaXiHex)));
  return { id: credentialId(unhex(edPub), unhex(mldsaPub)), edPub, mldsaPub, secret: unhex(edSeedHex + mldsaXiHex) };
}
const pubKey = (s) => ({ id: s.id, edPub: s.edPub, mldsaPub: s.mldsaPub });
const byId = (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
const recId = (r) => credentialId(unhex(r.edPub), unhex(r.mldsaPub));
const withoutKey = (o, k) => {
  const c = { ...o };
  delete c[k];
  return c;
};

// Kind and custody (R2: no uv, no checkpoint key; nothing rests on custody).
const KINDS = {
  "admin-phone": ["phone", "hardware-wrapped"],
  "admin-phone-2": ["phone", "software"],
  "member-phone": ["phone", "hardware-wrapped"],
  browser: ["browser", "software"],
  "key-surface": ["key-surface", "software"],
  watch: ["watch", "hardware-wrapped"],
  share: ["share", "hardware-wrapped"],
  stranger: ["phone", "software"],
};

export async function generate({ fixtures: F, now }) {
  const accountId = F.accountId;
  const PA = F.people.a;
  const PB = F.people.b;
  const PM = F.people.m;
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
  const work = S.work.entry.serverId;
  const servers = [S.home.entry, S.work.entry].sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
  // Recovery factor sets (§28.1 R2): authority + escrow KEM key + record digest.
  const RA = {};
  for (const n of ["ra", "ra2", "ra3"]) {
    const f = F.recoveryAuthorities[n];
    const s = signer(f.edSeed, f.mldsaXi);
    const kem = hybridSealKeygen(unhex(f.escrowKemSeed)).publicKey;
    RA[n] = { ...s, set: { ...pubKey(s), escrowKemPub: hex(kem), escrowKemKeyId: hex(pqKeyId(0x0001, kem)), escrowDigest: f.escrowDigest } };
  }
  const umkState = (umk) => {
    const proof = signer(hex(umkDerive(umk, "flagship/umk-proof/ed25519/v1")), hex(umkDerive(umk, "flagship/umk-proof/mldsa65/v1")));
    const rcp = hybridSealKeygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
    return { proof, recipient: { keyId: hex(pqKeyId(0x0001, rcp)), xwingPub: hex(rcp) } };
  };
  const U1 = umkState(F.umk);
  const U2 = umkState(F.umk2);

  // §28.1.1 label, under a fixture directory key (a public dummy derived from UMK; sub-roots come from their own
  // random root in 0.5, §26.3.1, and nothing here depends on how the label key is made).
  const labelKey = hkdf(sha256, umkDerive(F.umk, "flagship/directory-key/v1"), new Uint8Array(32), new TextEncoder().encode("flagship/credential-label/v1"), 32);
  const label = (credId, name) => {
    const nonce = sha256(new TextEncoder().encode(`label/${credId}`)).subarray(0, 12);
    const aad = new Uint8Array([...unhex(accountId), ...unhex(credId)]);
    return hex(nonce) + hex(gcm(labelKey, nonce, aad).encrypt(new TextEncoder().encode(name)));
  };

  const entry = (n, person, permissions, extra = {}) => ({
    id: C[n].id, kind: C[n].kind, recordHash: C[n].recordHash, custody: C[n].custody, permissions: [...permissions].sort(),
    ...(person ? { person } : {}), ...extra,
  });
  const sortCreds = (cs) => [...cs].sort(byId);
  const person = (id, level, recovery) => ({ id, level, ...(recovery ? { recovery } : {}) });
  const sortPeople = (ps) => [...ps].sort(byId);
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
    people: [],
    recoveryDelaySec: 259200,
    servers,
    credentials: [],
    ...over,
  });
  const credSig = (body, n) => signAuthStateBody(body, "credential", C[n].secret, { cred: C[n].id, deterministic: true });
  const roleSig = (body, role, s, p) => signAuthStateBody(body, role, s.secret, { person: p, deterministic: true });
  const recordsFor = (entries, known) => entries.filter((c) => !known.has(c.recordHash)).map((c) => Object.values(C).find((x) => x.id === c.id).record)
    .sort((a, b) => (recId(a) < recId(b) ? -1 : 1));
  const hopOf = (body, sigs, known, extra = {}) => ({ body, sigs: sortHopSigs(sigs), records: recordsFor(body.credentials, known), ...extra });
  const knownOf = (body) => new Set(body.credentials.map((c) => c.recordHash));
  const next = (prevBody, over) => ({ ...clone(prevBody), version: prevBody.version + 1, prevHash: stateHash(prevBody), transition: "change", issuedAt: prevBody.issuedAt + DAY, ...over });

  // ── the fixture chain ──
  // g1 genesis: person A (admin, factors ra) founds it; B is a second admin without factors; M a member person.
  const hops = {};
  const g1Body = baseBody({
    people: sortPeople([person(PA, "admin", RA.ra.set), person(PB, "admin"), person(PM, "member")]),
    credentials: sortCreds([
      entry("admin-phone", PA, ["admin", "restore-unlock", "unlock:*", "use:apps", "use:directory"], { label: label(C["admin-phone"].id, "Harbour phone") }),
      entry("admin-phone-2", PB, ["admin", `lease:${home}`, "unlock:*"]),
      entry("browser", PA, ["order:apps", `unlock:${home}`]),
    ]),
  });
  hops.g1 = hopOf(g1Body, [credSig(g1Body, "admin-phone"), roleSig(g1Body, "recovery-authority", RA.ra, PA)], new Set());
  // g2: a member phone for M and a watch for A.
  const g2Body = next(g1Body, {
    credentials: sortCreds([...g1Body.credentials, entry("member-phone", PM, ["order:apps", "order:members", "unlock:*"]), entry("watch", PA, [`unlock:${home}`], { expiresAt: now + 365 * DAY })]),
  });
  hops.g2 = hopOf(g2Body, [credSig(g2Body, "admin-phone")], knownOf(g1Body));
  // g2b: B's admin phone sets B's own factors at once (`recovery-authority-new`, §32.1).
  const g2bBody = next(g2Body, { people: sortPeople([person(PA, "admin", RA.ra.set), person(PB, "admin", RA.ra2.set), person(PM, "member")]) });
  hops.g2b = hopOf(g2bBody, [credSig(g2bBody, "admin-phone-2"), roleSig(g2bBody, "recovery-authority-new", RA.ra2, PB)], knownOf(g2Body));
  // g3: A revokes B's admin phone.
  const g3Body = next(g2Body, { credentials: g2Body.credentials.filter((c) => c.id !== C["admin-phone-2"].id) });
  hops.g3 = hopOf(g3Body, [credSig(g3Body, "admin-phone")], knownOf(g2Body));
  // g2e: B's admin phone expires one hour ago.
  const g2eBody = next(g1Body, {
    credentials: sortCreds([...g1Body.credentials.filter((c) => c.id !== C["admin-phone-2"].id), entry("admin-phone-2", PB, ["admin", `lease:${home}`, "unlock:*"], { expiresAt: now - HOUR })]),
  });
  hops.g2e = hopOf(g2eBody, [credSig(g2eBody, "admin-phone")], knownOf(g1Body));
  const H = {};
  for (const k of ["g1", "g2", "g2b", "g3", "g2e"]) H[k] = stateHash(hops[k].body);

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
  const k1 = knownOf(g1Body);
  const k2 = knownOf(g2Body);
  const k2b = knownOf(g2bBody);
  const B2b = ["g1", "g2", "g2b"];

  // ── hop cases (§28.3) ──
  hopCase("genesis", [], "g1", "ok");
  hopCase("change-adds-member-phone", ["g1"], "g2", "ok");
  hopCase("change-sets-own-factors", ["g1", "g2"], "g2b", "ok");
  hopCase("change-revokes-admin", ["g1", "g2"], "g3", "ok");
  hopCase("change-sets-expiry", ["g1"], "g2e", "ok");
  hopCase("change-by-non-admin", ["g1"], resign(g2Body, [(b) => credSig(b, "browser")], k1), "auth-state-signers");
  {
    // §28.3 self-removal (P28 follow-up): any credential may sign the change that removes only itself.
    const without = (b, n) => next(b, { credentials: b.credentials.filter((c) => c.id !== C[n].id) });
    hopCase("member-removes-itself", ["g1", "g2"], resign(without(g2Body, "member-phone"), [(b) => credSig(b, "member-phone")], k2), "ok");
    hopCase("browser-removes-itself", ["g1"], resign(without(g1Body, "browser"), [(b) => credSig(b, "browser")], k1), "ok");
    hopCase("watch-removes-itself", ["g1", "g2"], resign(without(g2Body, "watch"), [(b) => credSig(b, "watch")], k2), "ok");
    hopCase("member-removes-another", ["g1", "g2"], resign(without(g2Body, "watch"), [(b) => credSig(b, "member-phone")], k2), "auth-state-signers");
    const more = without(g2Body, "member-phone");
    more.credentials = more.credentials.map((c) => (c.id === C.browser.id ? { ...c, permissions: ["order:apps"] } : c));
    hopCase("member-removes-itself-and-edits-another", ["g1", "g2"], resign(more, [(b) => credSig(b, "member-phone")], k2), "auth-state-signers");
    hopCase("last-admin-removes-itself", ["g1", "g2", "g3"], resign(without(g3Body, "admin-phone"), [byAdmin], knownOf(g3Body)), "no-admin-left");
  }
  hopCase("genesis-without-recovery-authority", [], resign(g1Body, [byAdmin], new Set()), "auth-state-signers");
  // [P48] The founder may start with no factor set: then only its credential signs.
  {
    const bare = clone(g1Body);
    delete bare.people.find((p) => p.id === PA).recovery;
    hopCase("genesis-without-factors", [], resign(bare, [byAdmin], new Set()), "ok");
    hopCase("genesis-without-factors-with-recovery-signature", [], resign(bare, [byAdmin, (x) => roleSig(x, "recovery-authority", RA.ra, PA)], new Set()), "auth-state-signers");
  }
  hopCase("genesis-founder-not-admin", [], resign(g1Body, [(b) => credSig(b, "browser"), (b) => roleSig(b, "recovery-authority", RA.ra, PA)], new Set()), "auth-state-signers");
  {
    // The founder's authority must be the founder's own person's, and nobody else's factors are set at genesis.
    const b = baseBody({ people: sortPeople([person(PA, "admin"), person(PB, "admin", RA.ra2.set), person(PM, "member")]), credentials: g1Body.credentials });
    hopCase("genesis-authority-of-another-person", [], resign(b, [byAdmin, (x) => roleSig(x, "recovery-authority", RA.ra2, PB)], new Set()), "auth-state-signers");
    const two = baseBody({ people: sortPeople([person(PA, "admin", RA.ra.set), person(PB, "admin", RA.ra2.set), person(PM, "member")]), credentials: g1Body.credentials });
    hopCase("genesis-sets-another-persons-factors", [], resign(two, [byAdmin, (x) => roleSig(x, "recovery-authority", RA.ra, PA)], new Set()), "auth-state-scope");
  }
  {
    // §28.3 R2: only the signer's own person's factors; setting them needs the new authority's signature too.
    hopCase("change-sets-own-factors-without-new-authority", ["g1", "g2"], resign(g2bBody, [(b) => credSig(b, "admin-phone-2")], k2), "auth-state-signers");
    hopCase("change-touches-another-persons-factors", ["g1", "g2"], resign(g2bBody, [byAdmin], k2), "auth-state-scope");
    hopCase("change-sets-another-persons-factors-with-their-authority", ["g1", "g2"],
      resign(g2bBody, [byAdmin, (b) => roleSig(b, "recovery-authority-new", RA.ra2, PB)], k2), "auth-state-signers");
    const off = next(g2Body, { people: sortPeople([person(PA, "admin"), person(PB, "admin"), person(PM, "member")]) });
    hopCase("change-removes-own-factors", ["g1", "g2"], resign(off, [byAdmin], k2), "ok");
    const rep = next(g2bBody, { people: sortPeople([person(PA, "admin", RA.ra3.set), person(PB, "admin", RA.ra2.set), person(PM, "member")]) });
    hopCase("change-replaces-own-factors", B2b, resign(rep, [byAdmin, (b) => roleSig(b, "recovery-authority-new", RA.ra3, PA)], k2b), "ok");
    hopCase("change-replaces-own-factors-signed-by-old-authority", B2b, resign(rep, [byAdmin, (b) => roleSig(b, "recovery-authority-new", RA.ra, PA)], k2b), "bad-signature");
    const demote = next(g2bBody, { people: sortPeople([person(PA, "admin", RA.ra.set), person(PB, "member", RA.ra2.set), person(PM, "member")]),
      credentials: g2bBody.credentials.filter((c) => c.id !== C["admin-phone-2"].id) });
    hopCase("member-person-with-factors", B2b, resign(demote, [byAdmin], k2b), "auth-state-scope");
    const rmB = next(g2bBody, { people: sortPeople([person(PA, "admin", RA.ra.set), person(PM, "member")]),
      credentials: g2bBody.credentials.filter((c) => c.id !== C["admin-phone-2"].id) });
    hopCase("change-removes-a-person-with-their-factors", B2b, resign(rmB, [byAdmin], k2b), "ok");
    const newP = next(g2Body, { people: sortPeople([...g2Body.people, person("ab".repeat(16), "admin", RA.ra3.set)]) });
    hopCase("change-adds-a-person-with-factors", ["g1", "g2"], resign(newP, [byAdmin], k2), "auth-state-scope");
  }
  {
    const adminInMember = clone(g2Body);
    adminInMember.credentials = adminInMember.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["admin", "order:apps", "unlock:*"] } : c));
    hopCase("admin-credential-of-a-member-person", ["g1"], resign(adminInMember, [byAdmin], k1), "auth-state-scope");
    const noPerson = clone(g2Body);
    noPerson.credentials = noPerson.credentials.map((c) => (c.id === C["member-phone"].id ? withoutKey(c, "person") : c));
    hopCase("credential-without-person", ["g1"], resign(noPerson, [byAdmin], k1), "bad-encoding");
    const ghost = clone(g2Body);
    ghost.credentials = ghost.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, person: "cd".repeat(16) } : c));
    hopCase("credential-of-an-unknown-person", ["g1"], resign(ghost, [byAdmin], k1), "auth-state-scope");
    const pu = clone(g2Body);
    pu.people = [...pu.people].reverse();
    hopCase("people-unsorted", ["g1"], resign(pu, [byAdmin], k1), "bad-encoding");
  }
  {
    const b = next(g3Body, { credentials: sortCreds([...g3Body.credentials, entry("stranger", PB, ["order:apps"])]) });
    hopCase("hop-by-revoked-admin", ["g1", "g2", "g3"], resign(b, [(x) => credSig(x, "admin-phone-2")], knownOf(g3Body)), "signer-unknown");
  }
  {
    // §28.11 historical validation: expiry is judged at the hop's own issuedAt, never at the verifier's clock.
    const k2e = knownOf(g2eBody);
    const late = next(g2eBody, { issuedAt: now - HOUR / 2, credentials: sortCreds([...g2eBody.credentials, entry("stranger", PB, ["order:apps"])]) });
    hopCase("hop-by-admin-expired-before-the-hop", ["g1", "g2e"], resign(late, [(x) => credSig(x, "admin-phone-2")], k2e), "signer-unknown");
    const early = next(g2eBody, { credentials: sortCreds([...g2eBody.credentials, entry("stranger", PB, ["order:apps"])]) });
    hopCase("hop-by-admin-expired-after-the-hop", ["g1", "g2e"], resign(early, [(x) => credSig(x, "admin-phone-2")], k2e), "ok");
  }
  hopCase("version-skip", ["g1"], resign({ ...clone(g2Body), version: 3 }, [byAdmin], k1), "auth-state-chain");
  hopCase("wrong-prev-hash", ["g1"], resign({ ...clone(g2Body), prevHash: hex(sha256(new TextEncoder().encode("other"))) }, [byAdmin], k1), "auth-state-chain");
  hopCase("issued-at-not-increasing", ["g1"], resign({ ...clone(g2Body), issuedAt: g1Body.issuedAt }, [byAdmin], k1), "auth-state-chain");
  hopCase("genesis-after-genesis", ["g1"], resign({ ...clone(g2Body), transition: "genesis" }, [byAdmin, (b) => roleSig(b, "recovery-authority", RA.ra, PA)], k1), "auth-state-chain");
  hopCase("issued-in-the-future", ["g1"], resign({ ...clone(g2Body), issuedAt: now + 10 * 60_000 }, [byAdmin], k1), "not-yet-valid");
  hopCase("change-touches-umk-proof-key", ["g1"], resign({ ...clone(g2Body), umkProofKey: pubKey(U2.proof) }, [byAdmin], k1), "auth-state-scope");
  hopCase("change-touches-recipient", ["g1"], resign({ ...clone(g2Body), accountBackupRecipient: U2.recipient }, [byAdmin], k1), "auth-state-scope");
  {
    const b = clone(g2Body);
    b.credentials = b.credentials.map((c) => (c.id === C.browser.id ? { ...c, permissions: ["admin", "order:apps", `unlock:${home}`] } : c));
    hopCase("browser-granted-admin", ["g1"], resign(b, [byAdmin], k1), "auth-state-scope");
    const w = clone(g2Body);
    w.credentials = w.credentials.map((c) => (c.id === C.watch.id ? { ...c, permissions: ["order:apps", `unlock:${home}`] } : c));
    hopCase("watch-granted-order-apps", ["g1"], resign(w, [byAdmin], k1), "auth-state-scope");
    const wu = clone(g2Body);
    wu.credentials = wu.credentials.map((c) => (c.id === C.watch.id ? { ...c, permissions: [`unlock:${home}`, "use:apps"] } : c));
    hopCase("watch-granted-use-apps", ["g1"], resign(wu, [byAdmin], k1), "auth-state-scope");
    const u = clone(g2Body);
    const ghostServer = hex(sha256(new TextEncoder().encode("ghost-server")));
    u.credentials = u.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["order:apps", `unlock:${ghostServer}`] } : c));
    hopCase("permission-names-unknown-server", ["g1"], resign(u, [byAdmin], k1), "auth-state-scope");
    const g = clone(g2Body);
    g.credentials = g.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["order:apps", "order:everything"] } : c));
    hopCase("permission-grammar", ["g1"], resign(g, [byAdmin], k1), "bad-encoding");
  }
  {
    const add = (e) => next(g1Body, { credentials: sortCreds([...g1Body.credentials, e]) });
    hopCase("share-with-servers", ["g1"], resign(add(entry("share", null, ["order:apps", "order:lifecycle", `unlock:${home}`], { servers: [home] })), [byAdmin], k1), "ok");
    hopCase("share-with-a-person", ["g1"], resign(add(entry("share", PB, ["order:apps"], { servers: [home] })), [byAdmin], k1), "bad-encoding");
    hopCase("share-unlock-outside-its-servers", ["g1"], resign(add(entry("share", null, ["order:apps", `unlock:${work}`], { servers: [home] })), [byAdmin], k1), "auth-state-scope");
    hopCase("share-without-servers", ["g1"], resign(add(entry("share", null, ["order:apps"])), [byAdmin], k1), "bad-encoding");
    hopCase("share-servers-unknown-server", ["g1"], resign(add(entry("share", null, ["order:apps"], { servers: [hex(sha256(new TextEncoder().encode("ghost-server")))] })), [byAdmin], k1), "auth-state-scope");
    hopCase("servers-on-a-phone", ["g1"], resign(add(entry("member-phone", PM, ["order:apps"], { servers: [home] })), [byAdmin], k1), "bad-encoding");
    hopCase("member-phone-granted-wallet", ["g1"], resign(add(entry("member-phone", PM, ["order:apps", "wallet"])), [byAdmin], k1), "ok");
    hopCase("watch-granted-wallet", ["g1"], resign(add(entry("watch", PA, [`unlock:${home}`, "wallet"])), [byAdmin], k1), "auth-state-scope");
    const bc = clone(g2Body);
    bc.credentials = bc.credentials.map((c) => (c.id === C["member-phone"].id ? { ...c, permissions: ["checkpoint", "order:apps", "unlock:*"] } : c));
    hopCase("checkpoint-permission-is-gone", ["g1"], resign(bc, [byAdmin], k1), "bad-encoding");
  }
  {
    const b = next(g1Body, { credentials: sortCreds([entry("browser", PA, ["order:apps", `unlock:${home}`]), entry("member-phone", PM, ["order:apps", "unlock:*"])]) });
    hopCase("last-admin-removed", ["g1"], resign(b, [byAdmin], k1), "no-admin-left");
  }

  // ── §28.12 the reserved slot and the server join ──
  {
    const seedOf = (l) => sha256(new TextEncoder().encode(`flagship/q01-fixture/v1|${l}`));
    const box = (n, name, unlockMode) => {
      const stk = hybridSigKeygen(seedOf(`${n}/stk-ed`), seedOf(`${n}/stk-mldsa`));
      const boot = hybridSigKeygen(seedOf(`${n}/boot-ed`), seedOf(`${n}/boot-mldsa`));
      return {
        sign: (m) => hybridSign(stk.secretKey, "flagship/server-join/v1", m, { deterministic: true }),
        entry: {
          serverId: hex(pqKeyId(0x0002, stk.publicKey)),
          domain: `${name}.q01-fixture.flagship.services`,
          stkEd: hex(stk.publicKey.subarray(0, 32)),
          stkMldsa: hex(stk.publicKey.subarray(32)),
          bootKeyId: hex(pqKeyId(0x0002, boot.publicKey)),
          boxKemId: hex(pqKeyId(0x0001, hybridSealKeygen(seedOf(`${n}/box-kem`)).publicKey)),
          custody: "software",
          unlockMode,
        },
      };
    };
    const secret = seedOf("join/secret");
    const secret2 = seedOf("join/secret-2");
    const den = box("den", "den", "lease");
    const twin = box("den-twin", "den", "lease");
    const home2 = box("home-new", "home", "approve");
    const denDomain = den.entry.domain;
    const homeDomain = S.home.entry.domain;
    const adminId = C["admin-phone"].id;
    const reserve = (prev, domain, sec, unlockMode, over = {}, issuedAt = prev.issuedAt + DAY) => {
      const slots = reserveJoinSlots(prev, { domain, enrolKey: deriveJoinKey(sec).pub, expiresAt: issuedAt + HOUR * 6, unlockMode, signer: adminId }, issuedAt)
        .map((x) => (x.domain === domain ? { ...x, ...over } : x));
      return next(prev, { slots, issuedAt });
    };
    // r1: A's admin phone reserves a new server "den" (unattended); j1: den fills it.
    const r1Body = reserve(g1Body, denDomain, secret, "lease");
    hops.r1 = hopOf(r1Body, [byAdmin(r1Body)], k1);
    const joinHop = (head, b, sec, at) => buildServerJoinHop(head, b.entry, sec, b.sign, at, { deterministic: true });
    const joinAt = r1Body.issuedAt + HOUR;
    hops.j1 = await joinHop(r1Body, den, secret, joinAt);
    // r2/j2: the owner rebuilds "home": the old key leaves the state only when the new box joins.
    const r2Body = reserve(g1Body, homeDomain, secret2, "approve");
    hops.r2 = hopOf(r2Body, [byAdmin(r2Body)], k1);
    hops.j2 = await joinHop(r2Body, home2, secret2, r2Body.issuedAt + HOUR);
    for (const k of ["r1", "j1", "r2", "j2"]) H[k] = stateHash(hops[k].body);

    hopCase("join-slot-reserved", ["g1"], "r1", "ok");
    hopCase("server-join", ["g1", "r1"], "j1", "ok");
    hopCase("server-join-replaces", ["g1", "r2"], "j2", "ok");
    // One recipe, two machines: whichever hop lands first, the other one is refused for good.
    const twinHop = await joinHop(r1Body, twin, secret, joinAt);
    hopCase("server-join-twin-alone", ["g1", "r1"], twinHop, "ok");
    hopCase("server-join-twin-after-first", ["g1", "r1", "j1"], twinHop, "auth-state-chain");
    {
      // Rebuilt on the head after the first fill, the second machine finds no slot.
      const after = hops.j1.body;
      const body = { ...clone(after), version: after.version + 1, prevHash: stateHash(after), transition: "server-join", issuedAt: after.issuedAt + HOUR };
      body.servers = [...body.servers.filter((x) => x.domain !== denDomain), twin.entry].sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
      body.credentials = twinHop.body.credentials;
      hopCase("server-join-second-fill", ["g1", "r1", "j1"], { body, sigs: twinHop.sigs, records: [] }, "slot-unavailable");
    }
    const k = knownOf(r1Body);
    const revoked = withoutJoinSlot(r1Body, denDomain);
    const rv = next(r1Body, { ...revoked, version: r1Body.version + 1, prevHash: stateHash(r1Body), issuedAt: r1Body.issuedAt + 60_000 });
    delete rv.slots;
    hops.r1x = hopOf(rv, [byAdmin(rv)], k);
    H.r1x = stateHash(rv);
    hopCase("join-slot-revoked", ["g1", "r1"], "r1x", "ok");
    {
      const stale = { ...clone(hops.j1.body), version: rv.version + 1, prevHash: stateHash(rv), issuedAt: rv.issuedAt + 60_000 };
      hopCase("server-join-after-revoke", ["g1", "r1", "r1x"], { body: stale, sigs: hops.j1.sigs, records: [] }, "slot-unavailable");
    }
    {
      // A join the reservation does not allow, signed correctly by the box and the slot key.
      const signJoin = (body, sec, b) => ({
        body,
        sigs: sortHopSigs([
          { role: "join-slot", ...halfSig(hybridSign(deriveJoinKey(sec).secretKey, "flagship/server-join/v1", serverJoinMessage("slot", accountId, stateHash(body)), { deterministic: true })) },
          { role: "server", ...halfSig(b.sign(serverJoinMessage("server", accountId, stateHash(body)))) },
        ]),
        records: [],
      });
      const halfSig = (sig) => ({ ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) });
      const good = applyServerJoin(r1Body, den.entry, joinAt);
      hopCase("server-join-wrong-slot-key", ["g1", "r1"], signJoin(good, secret2, den), "bad-signature");
      hopCase("server-join-not-signed-by-its-stk", ["g1", "r1"], signJoin(good, secret, twin), "bad-signature");
      {
        const h = signJoin(good, secret, den);
        hopCase("server-join-without-server-signature", ["g1", "r1"], { ...h, sigs: h.sigs.filter((x) => x.role === "join-slot") }, "auth-state-signers");
        hopCase("server-join-with-admin-signature", ["g1", "r1"], { ...h, sigs: sortHopSigs([...h.sigs.filter((x) => x.role === "server"), byAdmin(good)]) }, "auth-state-signers");
        const swapped = { ...h, sigs: sortHopSigs(h.sigs.map((x) => ({ ...x, role: x.role === "server" ? "join-slot" : "server" }))) };
        hopCase("server-join-roles-swapped", ["g1", "r1"], swapped, "bad-signature");
      }
      const grant = clone(good);
      grant.credentials = grant.credentials.map((c) => (c.id === C.browser.id ? { ...c, permissions: [...c.permissions, `unlock:${den.entry.serverId}`].sort() } : c));
      hopCase("server-join-grants-more", ["g1", "r1"], signJoin(grant, secret, den), "auth-state-scope");
      const mode = applyServerJoin(r1Body, { ...den.entry, unlockMode: "approve" }, joinAt);
      hopCase("server-join-unlock-mode-differs", ["g1", "r1"], signJoin(mode, secret, den), "auth-state-scope");
      const late = applyServerJoin(r1Body, den.entry, r1Body.slots[0].expiresAt + 1);
      hopCase("server-join-after-expiry", ["g1", "r1"], signJoin(late, secret, den), "expired");
      // The reserving credential lost `admin` before the fill: the slot is void.
      const demoted = next(r1Body, {
        credentials: r1Body.credentials.map((c) => (c.id === adminId ? { ...c, permissions: ["unlock:*"] } : c)),
        issuedAt: r1Body.issuedAt + 60_000,
      });
      hops.r1d = hopOf(demoted, [credSig(demoted, "admin-phone-2")], k);
      H.r1d = stateHash(demoted);
      hopCase("server-join-reserver-not-admin", ["g1", "r1", "r1d"], signJoin(applyServerJoin(demoted, den.entry, demoted.issuedAt + 60_000), secret, den), "permission-denied");
    }
    const bad = (over, sec = secret) => {
      const b = reserve(g1Body, denDomain, sec, "lease", over);
      return hopOf(b, [byAdmin(b)], k1);
    };
    hopCase("join-slot-for-another-signer", ["g1"], bad({ by: C["admin-phone-2"].id }), "auth-state-scope");
    hopCase("join-slot-too-long", ["g1"], bad({ expiresAt: g1Body.issuedAt + 3 * DAY }), "auth-state-scope");
    hopCase("join-slot-already-expired", ["g1"], bad({ expiresAt: g1Body.issuedAt }), "auth-state-scope");
    hopCase("join-slot-replaces-nothing", ["g1"], bad({ replaces: work }), "auth-state-scope");
    {
      const b = reserve(g1Body, homeDomain, secret, "approve");
      delete b.slots[0].replaces;
      hopCase("join-slot-over-a-server-without-replaces", ["g1"], hopOf(b, [byAdmin(b)], k1), "auth-state-scope");
      hopCase("join-slot-by-non-admin", ["g1"], hopOf(r1Body, [credSig(r1Body, "browser")], k1), "auth-state-signers");
      const empty = next(g1Body, { slots: [] });
      hopCase("join-slots-empty", ["g1"], hopOf(empty, [byAdmin(empty)], k1), "bad-encoding");
      const gen = { ...clone(g1Body), slots: r1Body.slots };
      hopCase("genesis-with-a-join-slot", [], hopOf(gen, [credSig(gen, "admin-phone"), roleSig(gen, "recovery-authority", RA.ra, PA)], new Set()), "auth-state-scope");
    }
  }
  // ── §28.13 (P29c): what a `change` may do to the server list ──
  {
    const flip = (body, id, unlockMode) => ({ ...body, servers: body.servers.map((x) => (x.serverId === id ? { ...x, unlockMode } : x)) });
    const dropLease = (body, id) => ({
      ...body,
      credentials: body.credentials.map((c) => ({ ...c, permissions: c.permissions.filter((p) => p !== `lease:${id}`) })),
    });
    const addLease = (body, credId, id) => ({
      ...body,
      credentials: sortCreds(body.credentials.map((c) => (c.id === credId ? { ...c, permissions: [...c.permissions, `lease:${id}`].sort() } : c))),
    });
    // work is unattended; nobody holds a lease for it in g1: the kill switch needs nothing else.
    const toApprove = flip(next(g1Body, {}), work, "approve");
    hopCase("server-mode-to-approve", ["g1"], resign(toApprove, [byAdmin], k1), "ok");
    // A lease holder left behind would keep a way to start the server unattended.
    const heldBody = addLease(next(g1Body, {}), C["admin-phone"].id, work);
    hops.m0 = hopOf(heldBody, [byAdmin(heldBody)], k1);
    H.m0 = stateHash(heldBody);
    const keepsLease = flip(next(heldBody, {}), work, "approve");
    hopCase("server-mode-to-approve-keeps-a-lease-holder", ["g1", "m0"], resign(keepsLease, [byAdmin], knownOf(heldBody)), "auth-state-scope");
    hopCase("server-mode-to-approve-drops-the-lease-holder", ["g1", "m0"], resign(dropLease(flip(next(heldBody, {}), work, "approve"), work), [byAdmin], knownOf(heldBody)), "ok");
    // The admin's consent to unattended starts: only the signer's own credential gains the lease.
    const toLease = flip(next(g1Body, {}), home, "lease");
    hopCase("server-mode-to-lease", ["g1"], resign(addLease(toLease, C["admin-phone"].id, home), [byAdmin], k1), "ok");
    hopCase("server-mode-to-lease-for-another-credential", ["g1"], resign(addLease(toLease, C.browser.id, home), [byAdmin], k1), "auth-state-scope");
    hopCase("server-mode-to-lease-for-an-existing-holder", ["g1"], resign(toLease, [byAdmin], k1), "ok");
    // A change never adds a server or alters one's keys.
    const swapKeys = next(g1Body, {});
    swapKeys.servers = swapKeys.servers.map((x) => (x.serverId === work ? { ...x, stkEd: S.home.entry.stkEd } : x));
    hopCase("server-keys-changed-by-a-change", ["g1"], resign(swapKeys, [byAdmin], k1), "bad-encoding");
    const swapBoot = next(g1Body, {});
    swapBoot.servers = swapBoot.servers.map((x) => (x.serverId === work ? { ...x, bootKeyId: S.home.entry.bootKeyId } : x));
    hopCase("server-boot-key-changed-by-a-change", ["g1"], resign(swapBoot, [byAdmin], k1), "auth-state-scope");
    const sd = (l) => sha256(new TextEncoder().encode(`flagship/q01-fixture/v1|added-by-change/${l}`));
    const stk = hybridSigKeygen(sd("ed"), sd("mldsa"));
    const stranger = {
      ...S.work.entry,
      serverId: hex(pqKeyId(0x0002, stk.publicKey)),
      domain: "added.q01-fixture.flagship.services",
      stkEd: hex(stk.publicKey.subarray(0, 32)),
      stkMldsa: hex(stk.publicKey.subarray(32)),
    };
    const added = next(g1Body, { servers: [...g1Body.servers, stranger].sort((a, b) => (a.serverId < b.serverId ? -1 : 1)) });
    hopCase("server-added-by-a-change", ["g1"], resign(added, [byAdmin], k1), "auth-state-scope");
  }
  hopCase("custody-below-policy", ["g1"], resign({ ...clone(g2Body), policy: { minCustody: { admin: "hardware" } } }, [byAdmin], k1), "custody-below-policy");
  hopCase("policy-met", ["g1"], resign({ ...clone(g2Body), policy: { minCustody: { "order:members": "hardware-wrapped" } } }, [byAdmin], k1), "ok");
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
    e.records.sort((a, b) => (recId(a) < recId(b) ? -1 : 1));
    hopCase("record-not-named", ["g1"], e, "bad-encoding");
    // §26.8 deterministic delivery: a record S_prev already names is never carried again, whoever reads the hop.
    const rp = clone(hops.g2);
    rp.records.push(clone(C["admin-phone"].record));
    rp.records.sort((a, b) => (recId(a) < recId(b) ? -1 : 1));
    hopCase("record-already-in-prev-state", ["g1"], rp, "bad-encoding");
    // §26.8 caps: at most 3 signatures per hop.
    const cs = clone(hops.g2);
    cs.sigs = sortHopSigs(["admin-phone", "admin-phone-2", "browser", "member-phone"].map((n) => credSig(g2Body, n)));
    hopCase("too-many-signatures", ["g1"], cs, "bad-encoding");
    const sh = clone(hops.g2);
    sh.sigs[0].ed = sh.sigs[0].ed.toUpperCase();
    hopCase("signature-half-uppercase", ["g1"], sh, "bad-encoding");
    const sl = clone(hops.g2);
    sl.sigs[0].ed = sl.sigs[0].ed.slice(0, -2);
    hopCase("signature-half-short", ["g1"], sl, "bad-signature");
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
    const ra = clone(hops.g1);
    ra.body.recoveryAuthority = pubKey(RA.ra);
    hopCase("r1-recovery-authority-field", [], ra, "bad-encoding");
  }
  {
    // §26.8: a hop given as wire text with a duplicate member is refused before any native parser collapses it.
    const text = JSON.stringify(hops.g2);
    const dup = text.replace('{"body":{', '{"body":{"version":9,');
    const r = verifyHop(resolveChain(["g1"]), dup, undefined, now);
    if (r.ok || r.code !== "bad-encoding") throw new Error("hop-duplicate-member self-check");
    cases.push({ name: "hop-duplicate-member", kind: "hop", input: { chain: ["g1"], hopJson: dup }, expect: "bad-encoding" });
    const okr = verifyHop(resolveChain(["g1"]), text, undefined, now);
    if (!okr.ok) throw new Error("hop-text self-check");
    cases.push({ name: "hop-as-text", kind: "hop", input: { chain: ["g1"], hopJson: text }, expect: "ok", output: { version: okr.state.body.version, stateHash: okr.state.stateHash } });
  }
  {
    // A record whose Ed25519 key is the identity point: every id and hash consistent, the key invalid.
    const rec = { ...clone(C.stranger.record), edPub: "01" + "00".repeat(31) };
    const id = credentialId(unhex(rec.edPub), unhex(rec.mldsaPub));
    const b = next(g1Body, { credentials: sortCreds([...g1Body.credentials, { id, kind: "phone", recordHash: recordHash(rec), custody: "software", permissions: ["order:apps"], person: PM }]) });
    hopCase("identity-ed25519-key", ["g1"], { body: b, sigs: [byAdmin(b)], records: [rec] }, "bad-public-key");
  }
  // umk-rotate (§28.3): people and their factor sets stay; only the UMK seals change.
  const urBody = next(g2Body, { transition: "umk-rotate", umkEpoch: 2, umkProofKey: pubKey(U2.proof), accountBackupRecipient: U2.recipient });
  hops.ur = hopOf(urBody, [byAdmin(urBody), roleSig(urBody, "umk-proof", U1.proof), roleSig(urBody, "umk-proof-new", U2.proof)], k2);
  const urSigners = [byAdmin, (b) => roleSig(b, "umk-proof", U1.proof), (b) => roleSig(b, "umk-proof-new", U2.proof)];
  hopCase("umk-rotate", ["g1", "g2"], "ur", "ok");
  hopCase("umk-rotate-without-new-proof", ["g1", "g2"], resign(urBody, [byAdmin, (b) => roleSig(b, "umk-proof", U1.proof)], k2), "auth-state-signers");
  hopCase("umk-rotate-changes-people", ["g1", "g2"],
    resign({ ...clone(urBody), people: sortPeople([person(PA, "admin", RA.ra3.set), person(PB, "admin"), person(PM, "member")]) }, urSigners, k2), "auth-state-scope");
  hopCase("umk-proof-key-signs-a-change", ["g1"], resign(g2Body, [(b) => roleSig(b, "umk-proof", U1.proof)], k1), "auth-state-signers");
  // recovery-retire (§28.3 R2): one person's factor set removed by an admin person's authority + the UMK proof key.
  const retireOf = (prevBody, removed) => next(prevBody, {
    transition: "recovery-retire",
    people: prevBody.people.map((p) => (p.id === removed ? withoutKey(p, "recovery") : p)),
  });
  const retireA = retireOf(g2bBody, PA);
  hops.retireA = hopOf(retireA, [roleSig(retireA, "recovery-authority", RA.ra, PA), roleSig(retireA, "umk-proof", U1.proof)], k2b);
  hopCase("recovery-retire-own-factors", B2b, { ...clone(hops.retireA), rp3: RP3 }, "ok");
  hopCase("recovery-retire-another-persons-factors-at-a-cancel", B2b,
    resign(retireA, [(b) => roleSig(b, "recovery-authority", RA.ra2, PB), (b) => roleSig(b, "umk-proof", U1.proof)], k2b), "ok");
  {
    const both = next(g2bBody, { transition: "recovery-retire", people: sortPeople([person(PA, "admin"), person(PB, "admin"), person(PM, "member")]) });
    hopCase("recovery-retire-two-sets", B2b, resign(both, [(b) => roleSig(b, "recovery-authority", RA.ra, PA), (b) => roleSig(b, "umk-proof", U1.proof)], k2b), "auth-state-scope");
    const more = { ...clone(retireA), credentials: retireA.credentials.filter((c) => c.id !== C.browser.id) };
    hopCase("recovery-retire-also-revokes", B2b, resign(more, [(b) => roleSig(b, "recovery-authority", RA.ra, PA), (b) => roleSig(b, "umk-proof", U1.proof)], k2b), "auth-state-scope");
    const byB = retireOf(g2Body, PA);
    hopCase("recovery-retire-by-a-person-without-factors", ["g1", "g2"],
      resign(byB, [(b) => roleSig(b, "recovery-authority", RA.ra2, PB), (b) => roleSig(b, "umk-proof", U1.proof)], k2), "recovery-retired");
    hopCase("recovery-retire-without-umk-proof", B2b, resign(retireA, [(b) => roleSig(b, "recovery-authority", RA.ra, PA)], k2b), "auth-state-signers");
    hopCase("recovery-retire-by-an-admin-device", B2b, resign(retireA, [byAdmin], k2b), "auth-state-signers");
  }
  hopCase("rp3-on-a-change", ["g1"], { ...clone(hops.g2), rp3: RP3 }, "bad-encoding");

  // ── recovery-replace proposals (§28.3 R2 delta, §32.2) ──
  const deltaHop = (d, raKey, raPerson, umkKey = U1.proof, known = k2b) => {
    const sigs = [signAuthStateBody(d, "recovery-authority", raKey.secret, { person: raPerson, deterministic: true }), signAuthStateBody(d, "umk-proof", umkKey.secret, { deterministic: true })];
    return { body: d, sigs: sortHopSigs(sigs), records: recordsFor(d.add, known) };
  };
  const delta = (over) => ({
    v: 1,
    accountId,
    transition: "recovery-replace",
    issuedAt: now - 4 * DAY,
    baseVersion: 3,
    baseHash: H.g2b,
    person: PA,
    add: [entry("key-surface", PA, ["admin", "restore-unlock", "unlock:*"])],
    remove: [C["admin-phone"].id],
    ...over,
  });
  // rrA: A gets access back on base g2b (issued 4 days ago: its effect is a day old). rrNow: the same, issued now.
  hops.rrA = deltaHop(delta({}), RA.ra, PA);
  hops.rrNow = deltaHop(delta({ issuedAt: now - 60_000 }), RA.ra, PA);
  hops.rrB = deltaHop(delta({ issuedAt: now - 60_000, person: PB, add: [entry("stranger", PB, ["admin"])], remove: [C["admin-phone-2"].id] }), RA.ra2, PB);
  hops.rrA3 = deltaHop(delta({ issuedAt: now - 60_000, recovery: RA.ra3.set }), RA.ra, PA);
  const base2b = resolveChain(B2b);
  const P = {};
  for (const n of ["rrA", "rrNow", "rrB", "rrA3"]) {
    const r = verifyProposal(base2b, hops[n], now);
    if (!r.ok) throw new Error(`fixture proposal ${n}: ${r.code}`);
    P[n] = r.proposal;
  }
  const proposalCase = (name, base, hop, expect) => {
    const r = verifyProposal(resolveChain(base), typeof hop === "string" ? hops[hop] : hop, now);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`proposal case ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "proposal", input: { base, hop }, expect,
      ...(r.ok ? { output: { proposalHash: r.proposal.proposalHash, person: r.proposal.person, cancelBy: r.proposal.cancelBy } } : {}) });
  };
  proposalCase("proposal", B2b, "rrNow", "ok");
  proposalCase("proposal-replacing-factors", B2b, "rrA3", "ok");
  proposalCase("proposal-for-a-second-admin", B2b, "rrB", "ok");
  proposalCase("proposal-with-rp3", B2b, { ...clone(hops.rrNow), rp3: RP3 }, "ok");
  proposalCase("proposal-signed-by-another-persons-authority", B2b, deltaHop(delta({ issuedAt: now - 60_000 }), RA.ra2, PB), "auth-state-signers");
  proposalCase("proposal-signed-by-a-wrong-key", B2b, deltaHop(delta({ issuedAt: now - 60_000 }), RA.ra2, PA), "bad-signature");
  proposalCase("proposal-for-a-member-person", B2b, deltaHop(delta({ issuedAt: now - 60_000, person: PM, add: [], remove: [C["member-phone"].id] }), RA.ra, PM), "auth-state-scope");
  proposalCase("proposal-for-a-person-without-factors", ["g1", "g2"],
    deltaHop(delta({ issuedAt: now - 60_000, baseVersion: 2, baseHash: H.g2, person: PB, add: [], remove: [C["admin-phone-2"].id] }), RA.ra2, PB, U1.proof, k2), "recovery-retired");
  proposalCase("proposal-adds-for-another-person", B2b, deltaHop(delta({ issuedAt: now - 60_000, add: [entry("key-surface", PB, ["admin"])] }), RA.ra, PA), "bad-encoding");
  proposalCase("proposal-removes-another-persons-device", B2b, deltaHop(delta({ issuedAt: now - 60_000, remove: [C["admin-phone-2"].id] }), RA.ra, PA), "auth-state-scope");
  proposalCase("proposal-on-another-base", ["g1", "g2"], "rrNow", "auth-state-chain");
  proposalCase("proposal-browser-as-admin", B2b, deltaHop(delta({ issuedAt: now - 60_000, add: [entry("stranger", PA, ["admin"]), entry("watch", PA, ["admin"])].sort(byId), remove: [] }), RA.ra, PA), "auth-state-scope");
  proposalCase("proposal-from-the-future", B2b, deltaHop(delta({ issuedAt: now + 10 * 60_000 }), RA.ra, PA), "not-yet-valid");
  proposalCase("proposal-empty", B2b, deltaHop(delta({ issuedAt: now - 60_000, add: [], remove: [] }), RA.ra, PA), "bad-encoding");
  {
    const one = clone(hops.rrNow);
    one.sigs = one.sigs.filter((s) => s.role !== "umk-proof");
    proposalCase("proposal-without-umk-proof", B2b, one, "auth-state-signers");
    const asHop = verifyHop(base2b, hops.rrNow, undefined, now);
    if (asHop.ok || asHop.code !== "auth-state-chain") throw new Error("delta-as-hop self-check");
    cases.push({ name: "delta-offered-as-a-chain-hop", kind: "hop", input: { chain: B2b, hop: "rrNow" }, expect: "auth-state-chain" });
  }

  // ── the effective head (§28.10): entries are hop names or effect entries; decisions are pre-verified fields ──
  // g4: B's phone keeps working while A's recovery waits (it does not touch A).
  const g4Body = next(g2bBody, { issuedAt: now - 3 * DAY, credentials: sortCreds([...g2bBody.credentials, entry("share", null, ["order:apps", `unlock:${home}`], { servers: [home] })]) });
  hops.g4 = hopOf(g4Body, [credSig(g4Body, "admin-phone-2")], k2b);
  // g4x: the same day, B's phone revokes A's browser: it touches A (a verifier must refuse the effect onto it).
  const g4xBody = next(g2bBody, { issuedAt: now - 3 * DAY, credentials: g2bBody.credentials.filter((c) => c.id !== C.browser.id) });
  hops.g4x = hopOf(g4xBody, [credSig(g4xBody, "admin-phone-2")], k2b);
  const st4 = resolveChain([...B2b, "g4"]);
  const decision = (p, outcome, over = {}) => ({
    v: 1, accountId, proposalHash: p.proposalHash, outcome, baseVersion: p.baseVersion, baseHash: p.baseHash, cancelBy: p.cancelBy,
    decidedAt: outcome === "effective" ? p.cancelBy + 60_000 : p.cancelBy - DAY,
    cancelDigest: outcome === "effective" ? "none" : hex(sha256(new TextEncoder().encode(`cancel/${p.proposalHash}`))), ...over,
  });
  const sPrime = applyRecoveryDelta(st4, base2b, hops.rrA);
  if (!sPrime.ok) throw new Error(`fixture effect: ${sPrime.code}`);
  const effectE = { effect: sPrime.state.stateHash, delta: hops.rrA, decision: decision(P.rrA, "effective") };
  // d1: A's new key-surface admin, effective after the recovery, adds a phone for A.
  const d1Body = next(sPrime.state.body, { issuedAt: now - 12 * HOUR, credentials: sortCreds([...sPrime.state.body.credentials, entry("stranger", PA, ["order:apps"])]) });
  hops.d1 = hopOf(d1Body, [credSig(d1Body, "key-surface")], knownOf(sPrime.state.body));
  const effCase = (name, entries, ctx, expect) => {
    const real = entries.map((e) => (typeof e === "string" ? hops[e] : e));
    const r = effectiveHead(real, {
      now,
      holder: ctx.holder,
      verifyDecision: ctx.decisions === false ? undefined : decisionFields,
      waitPassed: () => ctx.waitPassed === true,
      ...(ctx.receiptVersion !== undefined ? { receiptVersion: ctx.receiptVersion } : {}),
    });
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`effective case ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "effective", input: { entries, ...ctx }, expect,
      ...(r.ok ? { output: { version: r.result.head.body.version, stateHash: r.result.head.stateHash, at: r.result.at, pending: r.result.pending, ...(r.result.stop ? { stop: r.result.stop } : {}) } } : {}) });
  };
  const E = [...B2b, "g4"];
  effCase("effective-through-a-recovery", [...E, effectE, "d1"], { holder: "client" }, "ok");
  effCase("effective-without-a-decision-verifier", [...E, effectE, "d1"], { holder: "client", decisions: false }, "ok");
  effCase("box-before-its-own-wait", [...E, effectE, "d1"], { holder: "box", waitPassed: false }, "ok");
  effCase("box-after-its-own-wait", [...E, effectE, "d1"], { holder: "box", waitPassed: true }, "ok");
  effCase("box-receipt-stops-at-the-effect", [...E, effectE, "d1"], { holder: "box", waitPassed: true, receiptVersion: 4 }, "ok");
  effCase("receipt-covers-the-effect-only", [...E, effectE, "d1"], { holder: "client", receiptVersion: 5 }, "ok");
  effCase("effect-with-a-cancelled-decision", [...E, { ...effectE, decision: decision(P.rrA, "cancelled") }], { holder: "client" }, "equivocation");
  effCase("effect-decision-for-another-proposal", [...E, { ...effectE, decision: decision(P.rrNow, "effective") }], { holder: "client" }, "auth-state-chain");
  effCase("effect-hash-mismatch", [...E, { ...effectE, effect: H.g1 }], { holder: "client" }, "auth-state-chain");
  effCase("effect-carries-rp3", [...E, { ...effectE, delta: { ...clone(hops.rrA), rp3: RP3 } }], { holder: "client" }, "bad-encoding");
  effCase("effect-onto-a-head-that-touched-the-person", [...B2b, "g4x", effectE], { holder: "client" }, "auth-state-scope");
  effCase("effect-decision-malformed", [...E, { ...effectE, decision: { ...decision(P.rrA, "effective"), extra: 1 } }], { holder: "client" }, "bad-encoding");
  effCase("effect-as-the-first-entry", [effectE], { holder: "client" }, "auth-state-chain");

  // ── the cancel (§32.6) ──
  const cancelOf = (prop, canceller, raKey, over = {}, retireKey = raKey, retirePerson = canceller) => {
    const c = { v: 1, accountId, proposalHash: prop.proposalHash, canceller, baseHash: prop.baseHash, issuedAt: now - 60_000, ...over };
    const rb = retireOf(g2bBody, prop.person);
    const retireHop = hopOf(rb, [roleSig(rb, "recovery-authority", retireKey, retirePerson), roleSig(rb, "umk-proof", U1.proof)], k2b);
    return {
      ...c,
      sigs: sortHopSigs([signRecoveryCancel(c, "recovery-authority", raKey.secret, { deterministic: true }), signRecoveryCancel(c, "umk-proof", U1.proof.secret, { deterministic: true })]),
      retireHop,
    };
  };
  const cancelCase = (name, prop, cancel, withHead, expect) => {
    const head = withHead ? resolveChain(B2b) : undefined;
    const r = verifyRecoveryCancel(base2b, P[prop], cancel, head, now);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`cancel case ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "cancel", input: { base: B2b, proposal: prop, cancel, ...(withHead ? { head: B2b } : {}) }, expect,
      ...(r.ok ? { output: { canceller: r.cancel.canceller, ...(r.retired ? { retiredHash: r.retired.stateHash } : {}) } } : {}) });
  };
  const cB = cancelOf(P.rrNow, PB, RA.ra2);
  cancelCase("cancel-by-another-admin-person", "rrNow", cB, true, "ok");
  cancelCase("cancel-by-the-recovered-person", "rrNow", cancelOf(P.rrNow, PA, RA.ra), true, "ok");
  cancelCase("cancel-without-head", "rrNow", cB, false, "ok");
  cancelCase("cancel-with-rp3", "rrNow", { ...cB, rp3: RP3 }, false, "ok");
  cancelCase("cancel-by-a-member-person", "rrNow", cancelOf(P.rrNow, PM, RA.ra2), false, "auth-state-signers");
  cancelCase("cancel-names-another-proposal", "rrNow", cancelOf(P.rrA3, PB, RA.ra2), false, "recovery-not-pending");
  cancelCase("cancel-signed-by-a-wrong-key", "rrNow", cancelOf(P.rrNow, PB, RA.ra3), false, "bad-signature");
  {
    const one = clone(cB);
    one.sigs = one.sigs.filter((s) => s.role !== "umk-proof");
    cancelCase("cancel-without-umk-proof", "rrNow", one, false, "bad-encoding");
    const wrongP = clone(cB);
    wrongP.sigs = wrongP.sigs.map((s) => (s.role === "recovery-authority" ? { ...s, person: PA } : s));
    cancelCase("cancel-authority-of-another-person", "rrNow", wrongP, false, "auth-state-signers");
    cancelCase("cancel-retire-signed-by-another-person", "rrNow", cancelOf(P.rrNow, PB, RA.ra2, {}, RA.ra, PA), false, "auth-state-signers");
    const ownRetire = cancelOf(P.rrNow, PB, RA.ra2);
    const rb = retireOf(g2bBody, PB);
    ownRetire.retireHop = hopOf(rb, [roleSig(rb, "recovery-authority", RA.ra2, PB), roleSig(rb, "umk-proof", U1.proof)], k2b);
    cancelCase("cancel-retires-the-wrong-person", "rrNow", ownRetire, true, "auth-state-scope");
    cancelCase("cancel-on-another-base", "rrNow", cancelOf(P.rrNow, PB, RA.ra2, { baseHash: H.g2 }), false, "auth-state-chain");
  }

  // ── recovery (§32.3 R2): recoveryStep at input.now for input.holder; proposals given by their verified fields ──
  const propInput = (n) => ({ hop: n, proposalHash: P[n].proposalHash, person: P[n].person, baseVersion: P[n].baseVersion, baseHash: P[n].baseHash, cancelBy: P[n].cancelBy });
  const rec = (n, state, o = {}) => ({
    proposalHash: P[n].proposalHash,
    person: P[n].person,
    baseVersion: P[n].baseVersion,
    baseHash: P[n].baseHash,
    hop: n,
    cancelBy: P[n].cancelBy,
    firstSeenAt: o.firstSeenAt ?? now - HOUR,
    ...(o.firstSeenElapsed !== undefined ? { firstSeenElapsed: o.firstSeenElapsed } : {}),
    state,
    ...(o.decision ? { decision: o.decision } : {}),
  });
  const decFields = (n, outcome) => decisionFields(decision(P[n], outcome));
  const nameOfHop = (h) => Object.keys(hops).find((k) => hops[k] === h);
  const recCase = (name, head, record, event, expect, o = {}) => {
    const st = resolveChain(head);
    const holder = o.holder ?? "box";
    const at = o.now ?? now;
    const real = record && { ...record, hop: hops[record.hop] };
    const ev = event.type === "proposal" ? { ...event, proposal: { ...event.proposal, hop: hops[event.proposal.hop] } } : event;
    const r = recoveryStep(real, st, ev, at, holder);
    const got = r.ok ? (r.record ? r.record.state : "ok") : r.code;
    if (got !== expect) throw new Error(`recovery case ${name}: got ${got}, want ${expect}`);
    let output;
    if (r.ok) {
      const rest = r.record ? withoutKey(r.record, "hop") : null;
      output = { record: r.record ? { ...rest, hop: nameOfHop(r.record.hop) } : null, effect: !!r.effect, retire: !!r.retire };
    }
    cases.push({ name, kind: "recovery", input: { head, holder, ...(at !== now ? { now: at } : {}), record, event }, expect, ...(output ? { output } : {}) });
  };
  const cbNow = P.rrNow.cancelBy;
  const cbA = P.rrA.cancelBy;
  const H4 = [...B2b, "g4"];
  recCase("com-intake-starts-pending", B2b, null, { type: "proposal", proposal: propInput("rrNow"), grant: true }, "pending", { holder: "com" });
  recCase("com-intake-without-factor-grant", B2b, null, { type: "proposal", proposal: propInput("rrNow"), grant: false }, "factors-required", { holder: "com" });
  recCase("com-intake-backdated", B2b, null, { type: "proposal", proposal: propInput("rrA"), grant: true }, "expired", { holder: "com" });
  recCase("com-intake-on-another-base", H4, null, { type: "proposal", proposal: propInput("rrNow"), grant: true }, "auth-state-chain", { holder: "com" });
  recCase("box-takes-a-late-proposal", H4, null, { type: "proposal", proposal: propInput("rrA"), elapsed: 1000 }, "pending");
  recCase("recovery-for-a-person-without-factors", ["g1", "g2"], null, { type: "proposal", proposal: propInput("rrB") }, "recovery-retired");
  recCase("competing-proposal", B2b, rec("rrNow", "pending"), { type: "proposal", proposal: propInput("rrB"), grant: true }, "recovery-pending", { holder: "com" });
  recCase("restart-keeps-first-sight", B2b, rec("rrNow", "pending", { firstSeenAt: now - 2 * HOUR }), { type: "proposal", proposal: propInput("rrNow") }, "pending");
  recCase("new-proposal-after-a-cancel", B2b, rec("rrNow", "cancelled"), { type: "proposal", proposal: propInput("rrB"), grant: true }, "pending", { holder: "com" });
  recCase("com-cancel-in-time", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, grant: true }, "cancelled", { holder: "com" });
  recCase("com-cancel-without-factor-grant", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, grant: false }, "factors-required", { holder: "com" });
  recCase("com-cancel-received-late", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: cbNow - HOUR, grant: true }, "recovery-late", { holder: "com", now: cbNow + 1 });
  recCase("com-cancel-signed-at-cancel-by", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: cbNow, grant: true }, "recovery-effective", { holder: "com", now: cbNow });
  recCase("cancel-with-nothing-pending", B2b, null, { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, grant: true }, "recovery-not-pending", { holder: "com" });
  recCase("pending-cancel-names-another-proposal", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrB.proposalHash, issuedAt: now - 60_000, grant: true }, "recovery-not-pending", { holder: "com" });
  recCase("cancel-after-effective", B2b, rec("rrNow", "effective"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, grant: true }, "recovery-effective", { holder: "com" });
  recCase("cancel-after-cancel", B2b, rec("rrNow", "cancelled"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, grant: true }, "recovery-not-pending", { holder: "com" });
  recCase("box-cancel-with-the-decision", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000, decision: decFields("rrNow", "cancelled") }, "cancelled");
  recCase("box-cancel-without-a-decision", B2b, rec("rrNow", "pending"), { type: "cancel", proposalHash: P.rrNow.proposalHash, issuedAt: now - 60_000 }, "pending");
  recCase("hop-touching-the-person", B2b, rec("rrNow", "pending"), { type: "hop", touches: true }, "recovery-pending");
  recCase("hop-not-touching-the-person", B2b, rec("rrNow", "pending"), { type: "hop", touches: false }, "pending");
  recCase("hop-with-nothing-pending", B2b, null, { type: "hop", touches: true }, "ok");
  recCase("com-tick-before-cancel-by", B2b, rec("rrNow", "pending"), { type: "tick" }, "pending", { holder: "com", now: cbNow });
  recCase("com-tick-after-cancel-by", B2b, rec("rrNow", "pending"), { type: "tick" }, "effective", { holder: "com", now: cbNow + 1 });
  const seen = (o = {}) => rec("rrA", "pending", { firstSeenAt: now - 4 * DAY, firstSeenElapsed: 1_000, ...o });
  recCase("box-tick-effective-after-both-waits", B2b, seen(), { type: "tick", elapsed: 1_000 + DELAY, decision: decFields("rrA", "effective"), receiptCovers: true }, "effective");
  recCase("box-tick-power-off-time-does-not-count", B2b, seen(), { type: "tick", elapsed: 1_000 + DELAY - HOUR, decision: decFields("rrA", "effective"), receiptCovers: true }, "pending");
  recCase("box-tick-wall-clock-short", B2b, seen({ firstSeenAt: now - DAY }), { type: "tick", elapsed: 1_000 + DELAY, decision: decFields("rrA", "effective"), receiptCovers: true }, "pending");
  recCase("box-tick-without-a-decision", B2b, seen(), { type: "tick", elapsed: 1_000 + DELAY }, "pending");
  recCase("box-tick-receipts-do-not-cover", B2b, seen(), { type: "tick", elapsed: 1_000 + DELAY, decision: decFields("rrA", "effective"), receiptCovers: false }, "pending");
  recCase("box-tick-on-com-clock-alone", B2b, seen(), { type: "tick", decision: decFields("rrA", "effective"), receiptCovers: true }, "pending");
  recCase("conflicting-decisions", B2b, seen({ decision: decFields("rrA", "effective") }), { type: "cancel", proposalHash: P.rrA.proposalHash, issuedAt: cbA - DAY, decision: decFields("rrA", "cancelled") }, "equivocation");
  recCase("conflicting-decision-on-tick", B2b, seen({ decision: decFields("rrA", "cancelled") }), { type: "tick", elapsed: 1_000 + DELAY, decision: decFields("rrA", "effective"), receiptCovers: true }, "equivocation");

  // ── touches (§32.3): hopTouchesPerson(prev, hop, person) ──
  const touchCase = (name, chain, hop, personId, want) => {
    const prev = resolveChain(chain);
    const got = hopTouchesPerson(prev.body, hops[hop].body, personId);
    if (got !== want) throw new Error(`touches case ${name}`);
    cases.push({ name, kind: "touches", input: { chain, hop, person: personId }, expect: "ok", output: { touches: got } });
  };
  touchCase("adding-a-watch-touches-its-person", ["g1"], "g2", PA, true);
  touchCase("adding-a-member-phone-leaves-another-person", ["g1"], "g2", PB, false);
  touchCase("setting-factors-touches-their-person", ["g1", "g2"], "g2b", PB, true);
  touchCase("setting-factors-leaves-another-person", ["g1", "g2"], "g2b", PA, false);
  touchCase("a-share-touches-no-person", B2b, "g4", PA, false);
  touchCase("revoking-a-browser-touches-its-person", B2b, "g4x", PA, true);

  // ── freshness (§26.7.3): receiptFreshness over pre-verified receipt fields ──
  const head2b = { accountId, version: 3, stateHash: H.g2b };
  const rcpt = (over = {}) => ({ accountId, version: 3, stateHash: H.g2b, pending: "none", issuedAt: now - 60_000, firstVerifiedAt: now - 50_000, elapsedSinceVerifyMs: 50_000, verifiedThisBoot: true, ...over });
  const freshCase = (name, receipts, expect) => {
    const got = receiptFreshness(head2b, receipts);
    if (got !== expect) throw new Error(`freshness case ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "freshness", input: { head: head2b, receipts }, expect, ...(expect !== "auth-state-stale" ? { output: { result: expect } } : {}) });
  };
  freshCase("receipt-names-the-head", [rcpt()], "fresh");
  freshCase("receipt-23h-old", [rcpt({ issuedAt: now - 23 * HOUR, firstVerifiedAt: now - 23 * HOUR, elapsedSinceVerifyMs: 23 * HOUR })], "fresh");
  freshCase("receipt-25h-old", [rcpt({ issuedAt: now - 25 * HOUR, firstVerifiedAt: now - 25 * HOUR, elapsedSinceVerifyMs: 25 * HOUR })], "auth-state-stale");
  freshCase("receipt-arrived-old", [rcpt({ issuedAt: now - 20 * HOUR, firstVerifiedAt: now - 5 * HOUR, elapsedSinceVerifyMs: 5 * HOUR })], "fresh");
  freshCase("receipt-arrived-old-and-aged", [rcpt({ issuedAt: now - 20 * HOUR, firstVerifiedAt: now - 5 * HOUR, elapsedSinceVerifyMs: 9 * HOUR + 1 })], "auth-state-stale");
  freshCase("receipt-names-a-newer-version", [rcpt({ version: 4, stateHash: H.g1 })], "needs-fetch");
  freshCase("needs-fetch-wins-over-fresh", [rcpt(), rcpt({ version: 4, stateHash: H.g1 })], "needs-fetch");
  freshCase("receipt-names-an-older-version", [rcpt({ version: 2, stateHash: H.g2 })], "auth-state-stale");
  freshCase("receipt-names-another-hash", [rcpt({ stateHash: H.g3 })], "auth-state-stale");
  freshCase("receipt-from-before-the-restart", [rcpt({ verifiedThisBoot: false })], "auth-state-stale");
  freshCase("receipt-for-another-account", [rcpt({ accountId: "00".repeat(16) })], "auth-state-stale");
  freshCase("receipt-issued-after-it-was-verified", [rcpt({ issuedAt: now + 10 * 60_000, firstVerifiedAt: now - 50_000 })], "auth-state-stale");
  freshCase("no-receipt", [], "auth-state-stale");

  // ── holder (§28.5) ──
  const holderCase = (name, floor, offered, accepted, expect) => {
    const r = holderCheck(floor, offered, accepted ? new Map(Object.entries(accepted).map(([k, v]) => [Number(k), v])) : undefined);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`holder case ${name}: got ${got}`);
    cases.push({ name, kind: "holder", input: { floor, offered, ...(accepted ? { accepted } : {}) }, expect, ...(r.ok ? { output: { result: r.result } } : {}) });
  };
  holderCase("rollback-below-floor", { version: 3, stateHash: H.g3 }, { version: 2, stateHash: H.g2 }, undefined, "auth-state-rollback");
  holderCase("fork-at-floor", { version: 3, stateHash: H.g3 }, { version: 3, stateHash: H.g2b }, undefined, "auth-state-fork");
  holderCase("fork-below-floor-known", { version: 3, stateHash: H.g3 }, { version: 2, stateHash: H.g2e }, { 2: H.g2 }, "auth-state-fork");
  holderCase("same-head", { version: 3, stateHash: H.g3 }, { version: 3, stateHash: H.g3 }, undefined, "ok");
  holderCase("advance", { version: 3, stateHash: H.g3 }, { version: 4, stateHash: H.g1 }, undefined, "ok");
  holderCase("first-head", null, { version: 1, stateHash: H.g1 }, undefined, "ok");

  // ── /boot projection (§30.3 R2) ──
  const headP = resolveChain(B2b);
  const derive = (s) => ({ shareGen: 1, shareId: hex(sha256(new TextEncoder().encode(`${s}/share-id`)).subarray(0, 16)), issuedAt: now - 60_000 });
  const later = now + 366 * DAY;
  const projCase = (name, server, file, floor, expect, d) => {
    const stkPub = S[server].stkPub;
    const r = verifyUnlockProjection(file, unhex(stkPub), floor);
    const got = r.ok ? "ok" : r.code;
    if (got !== expect) throw new Error(`projection case ${name}: got ${got}`);
    let output;
    if (r.ok) {
      const body = unlockProjection(headP, S[server].entry.serverId, d);
      if (JSON.stringify(body) !== JSON.stringify(file.body)) throw new Error(`projection case ${name}: derivation differs`);
      output = { body, activeAtBootNow: activeUnlockers(body, later).map((u) => `${u.id}:${u.perm}`) };
    }
    cases.push({ name, kind: "projection", input: { head: B2b, serverId: S[server].entry.serverId, ...d, stkPub, floor, bootNow: later, file }, expect, ...(output ? { output } : {}) });
  };
  const projFile = (s, mutate = (b) => b) => signUnlockProjection(mutate(unlockProjection(headP, S[s].entry.serverId, derive(s))), S[s].stkSecret, { deterministic: true });
  const homeFile = projFile("home");
  projCase("projection-home", "home", homeFile, 3, "ok", derive("home"));
  projCase("projection-work", "work", projFile("work"), 1, "ok", derive("work"));
  projCase("projection-below-floor", "home", homeFile, 4, "unlock-below-floor", derive("home"));
  {
    const t = clone(homeFile);
    t.sig = (t.sig[0] === "0" ? "1" : "0") + t.sig.slice(1);
    projCase("projection-tampered-signature", "home", t, 3, "bad-signature", derive("home"));
    projCase("projection-signed-by-another-server", "home", projFile("work", (b) => ({ ...b, serverId: S.home.entry.serverId })), 3, "bad-signature", derive("home"));
    projCase("projection-version-2", "home", projFile("home", (b) => ({ ...b, v: 2 })), 3, "unsupported-version", derive("home"));
    projCase("projection-unsorted", "home", projFile("home", (b) => ({ ...b, unlockers: [...b.unlockers].reverse() })), 3, "bad-encoding", derive("home"));
    projCase("projection-without-unlock-mode", "home", projFile("home", (b) => withoutKey(b, "unlockMode")), 3, "bad-encoding", derive("home"));
    projCase("projection-r1-single-recovery-authority", "home", projFile("home", (b) => ({ ...withoutKey(b, "recoveryAuthorities"), recoveryAuthority: pubKey(RA.ra) })), 3, "bad-encoding", derive("home"));
  }

  return {
    set: "auth-state",
    spec: "pq-suites.md §28 (also §26.7.3 freshness, §30.3 projection, §32.2-§32.6 recovery), R2",
    generator: "scripts/q01-vectors/auth-state.mjs",
    about:
      "Authorization state R2 (people, per-person recovery factors, 32-byte ids, expiry judged at each hop's issuedAt, deterministic record delivery, caps). Kinds: hop (verify `hop`, or the wire text `hopJson` read with a duplicate-member-safe parser, after the chain `input.chain` of fixture hops, each verified from genesis; output version and stateHash); proposal (verifyProposal of the recovery-replace delta `input.hop` against the base chain `input.base`; output proposalHash, person, cancelBy); effective (effectiveHead over `input.entries`, each a fixture hop name or an effect entry; the decision verifier is decisionFields (the fields only: the receipt-key signature is P46's head-receipt set) unless `input.decisions` is false; `input.waitPassed` answers the box's own wait; `input.receiptVersion` bounds adoption; output version, stateHash, at, pending, stop); cancel (verifyRecoveryCancel of `input.cancel` against the base chain and the fixture proposal named, with the head chain when given; output canceller and the retired state's hash); recovery (recoveryStep at input.now (default now) for input.holder; proposals are given as their verified fields with the hop by fixture name; expect is the resulting record's state, `ok` when there is none, or a refusal; output record (hop by name), effect, retire); touches (hopTouchesPerson); freshness (receiptFreshness of `input.head` over pre-verified receipt fields: `fresh`, `needs-fetch` or auth-state-stale); holder (the floor rule); projection (verify input.file under input.stkPub against input.floor; on ok derive the body from the head chain and compare; activeAtBootNow = activeUnlockers at input.bootNow as id:perm). Clients (webapp, Swift, Kotlin) check hop, proposal, effective, cancel, recovery, touches, freshness and holder; the box ports (Rust) check every kind; Go (premount) checks projection only. All times are against `now`.",
    now,
    statuses: ["pending", "cancelled", "effective", "fresh", "needs-fetch"],
    fixtures: {
      accountId,
      people: { a: PA, b: PB, m: PM },
      credentials: Object.fromEntries(Object.entries(C).map(([n, c]) => [n, { id: c.id, recordHash: c.recordHash }])),
      servers: Object.fromEntries(Object.entries(S).map(([n, s]) => [n, { serverId: s.entry.serverId, stkPub: s.stkPub }])),
      stateHashes: { g1: H.g1, g2: H.g2, g2b: H.g2b, g3: H.g3, g2e: H.g2e, g4: stateHash(g4Body), g4x: stateHash(g4xBody), d1: stateHash(d1Body), effect: sPrime.state.stateHash },
      proposalHashes: Object.fromEntries(Object.entries(P).map(([n, p]) => [n, p.proposalHash])),
      hops,
    },
    cases,
  };
}
