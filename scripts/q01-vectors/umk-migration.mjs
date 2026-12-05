// Generator of packages/protocol/test-vectors/umk-migration (pq-suites.md §33.2-§33.4 R2, re-review finding 7; P27).
// Run: npx tsx scripts/q01-vectors.mjs --write umk-migration   (tsx: it imports the TypeScript sources)
// A staged rotation (the `umk-rotate` hop, the UMK seals per admin person, the deliveries to the other UMK holders),
// the holders' opening of their delivery (with derive and compare), the per-server journal's path and the exposure.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { signAuthStateBody, sortHopSigs, stateHash, verifyHop, ZERO_HASH } from "../../packages/protocol/src/authState.ts";
import { credentialId, parseCredentialRecord } from "../../packages/protocol/src/credential.ts";
import { hybridSealKeygen, mldsa65PublicKey, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";
import {
  UmkRotationError,
  archiveRewrapStatement,
  diskExposure,
  migrationPath,
  nextMigrationStep,
  advanceMigration,
  oldMaterialDestroyable,
  openUmkDelivery,
  stageUmkRotation,
  umkDelivery,
} from "../../packages/protocol/src/umkRotation.ts";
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
    if (e instanceof UmkRotationError) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, fx, now }) {
  const accountId = F.accountId;
  const p01 = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8")).fixtures.credentials;
  const C = {};
  for (const n of ["admin-phone", "admin-phone-2", "key-surface", "member-phone", "browser"]) {
    const c = p01[n];
    const f = F.credentials[n];
    const parsed = parseCredentialRecord(c.record);
    if (!parsed.ok) throw new Error(`record ${n}`);
    C[n] = { record: parsed.record, json: c.record, credId: c.credId, recordHash: c.recordHash, secrets: { edSeed: unhex(f.edSeed), mldsaSeed: unhex(f.mldsaXi) }, kemBackupSeed: unhex(f.kemBackupSeed) };
  }
  const PA = F.people.a;
  const PB = F.people.b;
  const PM = F.people.m;
  const raSet = (n) => {
    const f = F.recoveryAuthorities[n];
    const s = roleSigner(f.edSeed, f.mldsaXi);
    const kem = hybridSealKeygen(unhex(f.escrowKemSeed)).publicKey;
    return { signer: s, set: { ...pubKey(s), escrowKemPub: hex(kem), escrowKemKeyId: hex(pqKeyId(0x0001, kem)), escrowDigest: f.escrowDigest } };
  };
  const RA = raSet("ra");
  const RB = raSet("ra2");
  const proof = roleSigner(hex(umkDerive(F.umk, "flagship/umk-proof/ed25519/v1")), hex(umkDerive(F.umk, "flagship/umk-proof/mldsa65/v1")));
  const rcp = hybridSealKeygen(umkDerive(F.umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  const PERSON = { "admin-phone": PA, "admin-phone-2": PB, "key-surface": PA, "member-phone": PM, browser: PA };
  const entry = (n, permissions) => ({ id: C[n].credId, kind: C[n].record.kind, recordHash: C[n].recordHash, custody: C[n].record.custody, permissions: [...permissions].sort(), person: PERSON[n] });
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
    people: [{ id: PA, level: "admin", recovery: RA.set }, { id: PB, level: "admin" }, { id: PM, level: "member" }].sort((a, b) => (a.id < b.id ? -1 : 1)),
    recoveryDelaySec: 259200,
    servers: [],
    credentials: [
      entry("admin-phone", ["admin", "unlock:*", "use:apps", "wallet"]),
      entry("admin-phone-2", ["admin", "unlock:*"]),
      entry("key-surface", ["admin"]),
      entry("member-phone", ["order:apps", "use:apps"]),
      entry("browser", ["use:apps", "wallet"]),
    ].sort((a, b) => (a.id < b.id ? -1 : 1)),
  };
  const credSig = (body, n) => signAuthStateBody(body, "credential", new Uint8Array([...C[n].secrets.edSeed, ...C[n].secrets.mldsaSeed]), { cred: C[n].credId, deterministic: true });
  const g1 = { body: g1Body, sigs: sortHopSigs([credSig(g1Body, "admin-phone"), signAuthStateBody(g1Body, "recovery-authority", RA.signer.secret, { person: PA, deterministic: true })]), records: Object.values(C).map((c) => c.json).sort((a, b) => (credentialId(unhex(a.edPub), unhex(a.mldsaPub)) < credentialId(unhex(b.edPub), unhex(b.mldsaPub)) ? -1 : 1)) };
  // g2: B's admin phone sets B's own factors (two admin people with factors).
  const g2Body = { ...clone(g1Body), version: 2, prevHash: stateHash(g1Body), transition: "change", issuedAt: now - 9 * DAY, people: g1Body.people.map((p) => (p.id === PB ? { ...p, recovery: RB.set } : p)) };
  const g2 = { body: g2Body, sigs: sortHopSigs([credSig(g2Body, "admin-phone-2"), signAuthStateBody(g2Body, "recovery-authority-new", RB.signer.secret, { person: PB, deterministic: true })]), records: [] };
  const statesOf = (hops) => {
    const out = [];
    for (const h of hops) {
      const r = verifyHop(out[out.length - 1] ?? null, h, undefined, now);
      if (!r.ok) throw new Error(`chain: ${r.code}`);
      out.push(r.state);
    }
    return out;
  };
  const base = statesOf([g1, g2]);
  const records = new Map(Object.values(C).map((c) => [c.credId, c.record]));
  const oldSrk = fx("umk-migration/old-srk");
  const newSrk = fx("umk-migration/new-srk");
  const migrationId = hex(fx("umk-migration/migration-id").subarray(0, 16));
  const eseeds = {
    seals: Object.fromEntries([PA, PB].map((p) => [p, Buffer.concat([fx(`umk-migration/seal/${p}/1`), fx(`umk-migration/seal/${p}/2`)])])),
    deliveries: Object.fromEntries(Object.values(C).map((c) => [c.credId, Buffer.concat([fx(`umk-migration/delivery/${c.credId}/1`), fx(`umk-migration/delivery/${c.credId}/2`)])])),
  };
  const stage = (over = {}) =>
    stageUmkRotation({
      head: base[1],
      initiator: { credId: C["admin-phone"].credId, secrets: C["admin-phone"].secrets },
      oldUmk: unhex(F.umk),
      oldSrk,
      rotateSrk: true,
      compromise: true,
      records,
      issuedAt: now - 60_000,
      newUmk: unhex(F.umk2),
      newSrk,
      migrationId,
      eseeds,
      deterministic: true,
      ...over,
    });
  const staged = stage();
  const cases = [];
  cases.push({
    name: "stage-compromise",
    kind: "stage",
    input: { chain: [g1, g2], initiator: "admin-phone", oldSrk: hex(oldSrk), rotateSrk: true },
    expect: "ok",
    output: {
      hop: staged.hop,
      version: staged.state.body.version,
      stateHash: staged.state.stateHash,
      toEpoch: staged.toEpoch,
      umkSeals: staged.umkSeals,
      deliveries: staged.deliveries,
      holders: staged.deliveries.map((d) => d.credId),
    },
  });
  const stageRefused = (name, over, expect) => {
    const got = code(() => stage(over));
    if (got !== expect) throw new Error(`stage ${name}: got ${got}, want ${expect}`);
    cases.push({ name, kind: "stage", input: { chain: [g1, g2], initiator: over.initiatorName ?? "admin-phone", wrongOldUmk: !!over.oldUmk }, expect });
  };
  stageRefused("stage-with-the-wrong-old-umk", { oldUmk: unhex("53".repeat(32)) }, "umk-mismatch");

  // ── a holder opens its delivery ──
  const after = statesOf([g1, g2, staged.hop]);
  const forHolder = (n) => staged.deliveries.find((d) => d.credId === C[n].credId);
  const openCase = (name, n, delivery, hops, expect) => {
    const st = statesOf(hops);
    const run = () => openUmkDelivery({ delivery, states: st, entries: hops, head: st[st.length - 1], credId: C[n].credId, kemBackupSeed: C[n].kemBackupSeed, now });
    const got = code(run);
    if (got !== expect) throw new Error(`open ${name}: got ${got}, want ${expect}`);
    let output;
    if (expect === "ok") {
      const r = run();
      output = { migrationId: r.migrationId, toEpoch: r.toEpoch, newUmk: hex(r.newUmk), oldUmk: hex(r.oldUmk), newSrk: hex(r.newSrk), ...(r.oldSrk ? { oldSrk: hex(r.oldSrk) } : {}) };
    }
    cases.push({ name, kind: "open", input: { holder: n, delivery, hops }, expect, ...(output ? { output } : {}) });
  };
  if (after.length !== 3) throw new Error("after");
  openCase("open-admin-phone-2", "admin-phone-2", forHolder("admin-phone-2"), [g1, g2, staged.hop], "ok");
  openCase("open-key-surface", "key-surface", forHolder("key-surface"), [g1, g2, staged.hop], "ok");
  openCase("open-before-the-hop-is-committed", "admin-phone-2", forHolder("admin-phone-2"), [g1, g2], "auth-state-unknown");
  openCase("open-another-holders-delivery", "key-surface", forHolder("admin-phone-2"), [g1, g2, staged.hop], "delivery-mismatch");
  openCase("open-initiator-not-the-signer", "admin-phone-2", { ...forHolder("admin-phone-2"), initiator: C["admin-phone-2"].credId }, [g1, g2, staged.hop], "delivery-mismatch");
  const d2 = forHolder("admin-phone-2");
  openCase("open-tampered-seal", "admin-phone-2", { ...d2, seal: d2.seal.slice(0, -2) + (d2.seal.endsWith("00") ? "01" : "00") }, [g1, g2, staged.hop], "delivery-mismatch");
  {
    // The initiator seals a UMK the committed hop does not name: derive and compare refuses it.
    const wrong = umkDelivery({
      accountId, credId: C["admin-phone-2"].credId, record: C["admin-phone-2"].record, fromEpoch: 1, toEpoch: 2,
      plain: { migrationId, newUmk: unhex("53".repeat(32)), oldUmk: unhex(F.umk), newSrk },
      initiator: { credId: C["admin-phone"].credId, secrets: C["admin-phone"].secrets }, issuedAt: now - 60_000,
      eseed: Buffer.concat([fx("umk-migration/wrong/1"), fx("umk-migration/wrong/2")]), deterministic: true,
    });
    openCase("open-umk-the-hop-does-not-name", "admin-phone-2", wrong, [g1, g2, staged.hop], "umk-mismatch");
  }
  {
    // A rotation that also removes admin-phone-2: its delivery no longer opens there.
    const without = base[1].body.credentials.filter((c) => c.id !== C["admin-phone-2"].credId);
    const s2 = stage({ credentials: without });
    const leaked = umkDelivery({
      accountId, credId: C["admin-phone-2"].credId, record: C["admin-phone-2"].record, fromEpoch: 1, toEpoch: 2,
      plain: { migrationId, newUmk: unhex(F.umk2), oldUmk: unhex(F.umk), newSrk },
      initiator: { credId: C["admin-phone"].credId, secrets: C["admin-phone"].secrets }, issuedAt: now - 60_000,
      eseed: Buffer.concat([fx("umk-migration/leaked/1"), fx("umk-migration/leaked/2")]), deterministic: true,
    });
    openCase("open-holder-removed-by-the-rotation", "admin-phone-2", leaked, [g1, g2, s2.hop], "not-a-holder");
    if (s2.deliveries.some((d) => d.credId === C["admin-phone-2"].credId)) throw new Error("removed holder got a delivery");
  }

  // ── the per-server journal ──
  const rec = (over) => ({ v: 1, accountId, migrationId, serverId: hex(fx("server/home")), fromEpoch: 1, toEpoch: 2, compromise: true, step: "state-advanced", keyslotGen: 1, archives: {}, reencrypt: "requested", updatedAt: now, ...over });
  const journal = (name, r) => {
    cases.push({ name, kind: "journal", input: { record: r }, expect: "ok", output: { path: migrationPath(r), next: nextMigrationStep(r), exposure: diskExposure(r) } });
  };
  journal("journal-compromise-reencrypt", rec({}));
  journal("journal-compromise-declined", rec({ reencrypt: "declined", step: "wraps-committed" }));
  journal("journal-compromise-declined-done", rec({ reencrypt: "declined", step: "done" }));
  journal("journal-compromise-reencrypt-done", rec({ step: "done" }));
  journal("journal-routine", rec({ compromise: false, reencrypt: "not-needed", step: "backup-sealed" }));
  journal("journal-routine-done", rec({ compromise: false, reencrypt: "not-needed", step: "done" }));
  const skip = rec({ step: "slot-staged" });
  const got = code(() => advanceMigration(skip, "backup-sealed", now));
  if (got !== "migration-step") throw new Error("skip");
  cases.push({ name: "journal-skip-a-step", kind: "advance", input: { record: skip, to: "backup-sealed" }, expect: "migration-step" });
  cases.push({ name: "journal-one-step", kind: "advance", input: { record: skip, to: "slot-verified" }, expect: "ok", output: { record: advanceMigration(skip, "slot-verified", now + 1) }, at: now + 1 });
  cases.push({
    name: "destroy-old-material",
    kind: "destroy",
    input: { records: [rec({ step: "done", archives: { [hex(fx("a1").subarray(0, 16))]: "rewrapped" } }), rec({ step: "old-slot-retired" })] },
    expect: "ok",
    output: { destroyable: oldMaterialDestroyable([rec({ step: "done", archives: { [hex(fx("a1").subarray(0, 16))]: "rewrapped" } }), rec({ step: "old-slot-retired" })]) },
  });
  cases.push({
    name: "destroy-waits-for-an-archive",
    kind: "destroy",
    input: { records: [rec({ step: "done", archives: { [hex(fx("a1").subarray(0, 16))]: "pending" } })] },
    expect: "ok",
    output: { destroyable: false },
  });
  const cp = { accountId, serverId: hex(fx("server/home")), migrationId, archiveId: hex(fx("a1").subarray(0, 16)), newRecipientKeyId: staged.state.body.accountBackupRecipient.keyId, wrapDigest: hex(fx("wrap")) };
  cases.push({ name: "archive-rewrap-statement", kind: "archive", input: cp, expect: "ok", output: { statement: archiveRewrapStatement(cp) } });

  return {
    set: "umk-migration",
    spec: "pq-suites.md §33.2-§33.4",
    generator: "scripts/q01-vectors/umk-migration.mjs",
    about:
      "UMK rotation R2 (finding 7). Kind stage: stageUmkRotation on the chain input.chain by the initiator credential, with " +
      "UMK2 (fixtures) and fixtures.newSrk; the reader verifies output.hop on the chain, opens each UMK seal with that " +
      "person's escrow KEM seed (it must give newUmk ‖ newSrk for toEpoch) and checks the holders (every other admin phone " +
      "or key surface). Kind open: openUmkDelivery by input.holder after verifying input.hops (states and entries aligned, " +
      "head the last state); output the opened migration id, epoch and keys. Kind journal: migrationPath, nextMigrationStep " +
      "and diskExposure of a record. Kind advance: advanceMigration one step (at = case.at). Kind destroy: " +
      "oldMaterialDestroyable. Kind archive: archiveRewrapStatement. Seals and signatures are deterministic.",
    now,
    fixtures: { accountId, umk: F.umk, umk2: F.umk2, oldSrk: hex(oldSrk), newSrk: hex(newSrk), migrationId, personA: PA, personB: PB },
    cases,
  };
}
