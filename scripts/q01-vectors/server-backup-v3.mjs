// Generator of packages/protocol/test-vectors/server-backup-v3 (pq-suites.md §31.3-§31.4, §33.4; P24, owner decision D3).
// Run: npx tsx scripts/q01-vectors.mjs --write server-backup-v3   (tsx: it imports the TypeScript sources)
// Readers: packages/protocol/tests/serverBackupV3Vectors.test.ts, apps/web/tests/webappServerBackupV3.test.ts.
// The UMKs are the public dummies of §26.6.1 (0x51 / 0x52 × 32), never real ones.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { accountBackupRecipient } from "../../packages/protocol/src/accountBackupRecipient.ts";
import { hybridSealKeygen, hybridSigKeygen, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";
import {
  BackupV3Error,
  backupBodyKeyV3,
  backupDataKeyV3,
  backupKeyExposure,
  backupRecipientPubHex,
  backupWrapDigest,
  openBackupWithCredential,
  openBackupWithPasscodeV3,
  openBackupWithUmk,
  openRestoreEnvelope,
  parseBackupFileV3,
  replaceAccountWrap,
  restoreEnvelopeDigest,
  rewrapAccountWrap,
  sealBackupFileV3,
  sealBackupWrap,
  sealRestoreEnvelope,
  serializeBackupFileV3,
  wrapPasscodeSlotV3,
} from "../../packages/protocol/src/serverBackupV3.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const flip = (h) => h.slice(0, -2) + (h.endsWith("00") ? "01" : "00");

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof BackupV3Error) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, now, fx }) {
  const p01 = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8")).fixtures.credentials;
  const serverId = (n) => hex(pqKeyId(0x0002, hybridSigKeygen(unhex(F.servers[n].stkEdSeed), unhex(F.servers[n].stkMldsaXi)).publicKey));
  const home = serverId("home");
  const work = serverId("work");
  const cred = (n) => ({ credId: p01[n].credId, kemBackupSeed: F.credentials[n].kemBackupSeed, kemBackupPub: backupRecipientPubHex(unhex(F.credentials[n].kemBackupSeed)) });
  const member = cred("member-phone");
  const admin2 = cred("admin-phone-2");
  const stranger = cred("stranger");
  const r1 = accountBackupRecipient(unhex(F.umk));
  const r2 = accountBackupRecipient(unhex(F.umk2));
  const rnd = (name) => {
    const a = Buffer.concat([fx(`server-backup-v3/${name}/eseed`), fx(`server-backup-v3/${name}/eseed-2`)]);
    return { eseed: a, nonce: fx(`server-backup-v3/${name}/nonce`).subarray(0, 12), salt: fx(`server-backup-v3/${name}/salt`).subarray(0, 16) };
  };
  const archiveId = hex(fx("server-backup-v3/archive").subarray(0, 16));
  const archive2 = hex(fx("server-backup-v3/archive-2").subarray(0, 16));
  const CK = unhex(hex(fx("server-backup-v3/content-key")));
  const ids = { accountId: F.accountId, serverId: home, archiveId };
  const cases = [];

  // Keys.
  cases.push({
    name: "keys",
    kind: "keys",
    input: { contentKey: hex(CK), archiveId },
    expect: "ok",
    output: { dataKey: hex(backupDataKeyV3(CK, archiveId)), bodyKey: hex(backupBodyKeyV3(CK, archiveId)) },
  });
  cases.push({
    name: "keys-other-archive",
    kind: "keys",
    input: { contentKey: hex(CK), archiveId: archive2 },
    expect: "ok",
    output: { dataKey: hex(backupDataKeyV3(CK, archive2)), bodyKey: hex(backupBodyKeyV3(CK, archive2)) },
  });

  // Wraps.
  const wrapIn = (name, over = {}) => ({ ...ids, role: "account", recipientId: r1.keyId, recipientPub: r1.xwingPub, contentKey: hex(CK), issuedAt: now, eseed: hex(rnd(name).eseed), ...over });
  const sealWrap = (a) => sealBackupWrap({ ...a, recipientPub: unhex(a.recipientPub), contentKey: unhex(a.contentKey), eseed: unhex(a.eseed) });
  const wrapCase = (name, over, expectWant) => {
    const input = wrapIn(name, over);
    let output;
    const got = code(() => {
      output = { wrap: sealWrap(input) };
    });
    if (got !== expectWant) throw new Error(`wrap ${name}: got ${got}, want ${expectWant}`);
    cases.push({ name, kind: "wrap-seal", input, expect: got, ...(got === "ok" ? { output } : {}) });
    return output?.wrap;
  };
  const wAccount = wrapCase("wrap-account", {}, "ok");
  const wMember = wrapCase("wrap-member", { role: "credential", recipientId: member.credId, recipientPub: member.kemBackupPub }, "ok");
  const wAdmin2 = wrapCase("wrap-admin-2", { role: "credential", recipientId: admin2.credId, recipientPub: admin2.kemBackupPub }, "ok");
  wrapCase("wrap-recipient-id-short", { recipientId: "aa" }, "bad-encoding");
  wrapCase("wrap-key-short", { contentKey: "aa".repeat(31) }, "bad-encoding");
  wrapCase("wrap-public-key-garbage", { recipientPub: "ff".repeat(1216) }, "bad-public-key");

  // The file: account + two credential wraps + passcode slot (small Argon2 params keep the vectors fast).
  const params = { m: 64, t: 1, p: 1 };
  const passcode = "correct horse battery staple 42";
  const pc = rnd("passcode-slot");
  const passSlot = wrapPasscodeSlotV3(archiveId, CK, passcode, pc.salt, pc.nonce, params);
  const body = {
    createdAt: now,
    server: { name: "home", domain: "home.alice.flagship.services", bootUnlockMode: "approve", diskEncryption: "luks" },
    apps: [{ serviceId: "notes", name: "Notes" }],
    left: [],
    includes: ["apps"],
    excludes: [],
    data: { fileName: "home-2026.flagship-data", bytes: 4096, sha256: "ab".repeat(32), frameBytes: 1048576 },
  };
  const file = sealBackupFileV3({ ...ids, contentKey: CK, slots: [wAccount, wMember, wAdmin2, passSlot], body, nonce: rnd("body").nonce });
  const text = serializeBackupFileV3(file);
  if (JSON.stringify(parseBackupFileV3(text)) !== JSON.stringify(file)) throw new Error("file does not round-trip");
  cases.push({
    name: "file-seal",
    kind: "file-seal",
    input: { ...ids, contentKey: hex(CK), slots: file.slots, body, nonce: hex(rnd("body").nonce) },
    expect: "ok",
    output: { text },
  });

  // Opening: each path, and the refusals.
  const fileText = (f) => serializeBackupFileV3(f);
  const open = (name, via, args, fileTxt, want) => {
    const got = code(() => {
      const f = parseBackupFileV3(fileTxt);
      if (via === "umk") openBackupWithUmk(f, unhex(args.umk), args.expect);
      else if (via === "credential") openBackupWithCredential(f, { credId: args.credId, kemBackupSeed: unhex(args.kemBackupSeed) }, args.expect);
      else openBackupWithPasscodeV3(f, args.passcode);
    });
    if (got !== want) throw new Error(`open ${name}: got ${got}, want ${want}`);
    const c = { name, kind: "open", input: { via, ...args, file: fileTxt }, expect: want };
    if (want === "ok") c.output = { contentKey: hex(CK), body };
    cases.push(c);
  };
  const at = { accountId: F.accountId, serverId: home };
  open("open-umk", "umk", { umk: F.umk, expect: at }, text, "ok");
  // D3 / OT-2: an enrolled member opens its own wrap, the admin phone not involved.
  open("open-member", "credential", { credId: member.credId, kemBackupSeed: member.kemBackupSeed, expect: at }, text, "ok");
  open("open-admin-2", "credential", { credId: admin2.credId, kemBackupSeed: admin2.kemBackupSeed, expect: at }, text, "ok");
  // Not granted this backup: no wrap, whatever key the device holds.
  open("open-stranger-no-wrap", "credential", { credId: stranger.credId, kemBackupSeed: stranger.kemBackupSeed, expect: at }, text, "no-wrap");
  // A device that borrows another's id has the wrong key.
  open("open-member-claims-admin-2", "credential", { credId: admin2.credId, kemBackupSeed: member.kemBackupSeed, expect: at }, text, "decrypt-failed");
  open("open-passcode", "passcode", { passcode }, text, "ok");
  open("open-passcode-wrong", "passcode", { passcode: "not the passcode at all, no" }, text, "locked");
  open("open-umk2-old-wrap", "umk", { umk: F.umk2, expect: at }, text, "decrypt-failed");
  open("open-wrong-account", "umk", { umk: F.umk, expect: { accountId: "00".repeat(16), serverId: home } }, text, "wrong-account");
  open("open-wrong-server", "umk", { umk: F.umk, expect: { accountId: F.accountId, serverId: work } }, text, "wrong-server");
  {
    const f = clone(file);
    f.slots = f.slots.filter((s) => s.kind !== "account");
    open("open-umk-no-account-wrap", "umk", { umk: F.umk, expect: at }, fileText(f), "no-wrap");
  }
  {
    // A wrap lifted from another backup of the same box does not open here (the archive id is in its context).
    const other = sealBackupWrap({ ...ids, archiveId: archive2, role: "account", recipientId: r1.keyId, recipientPub: unhex(r1.xwingPub), contentKey: CK, issuedAt: now, eseed: rnd("lifted").eseed });
    const f = clone(file);
    f.slots = f.slots.map((s) => (s.kind === "account" ? other : s));
    open("open-wrap-from-another-backup", "umk", { umk: F.umk, expect: at }, fileText(f), "decrypt-failed");
  }
  {
    const f = clone(file);
    f.slots = f.slots.map((s) => (s.kind === "account" ? { ...s, sealedHex: flip(s.sealedHex) } : s));
    open("open-tampered-wrap", "umk", { umk: F.umk, expect: at }, fileText(f), "decrypt-failed");
  }
  {
    const f = clone(file);
    f.bodyHex = flip(f.bodyHex);
    open("open-tampered-body", "umk", { umk: F.umk, expect: at }, fileText(f), "damaged");
  }
  {
    // The body moved to another backup of the same key: its AAD names the archive.
    const f = clone(file);
    f.archiveId = archive2;
    open("open-body-moved-to-another-archive", "umk", { umk: F.umk, expect: at }, fileText(f), "decrypt-failed");
  }
  open("open-version-2", "umk", { umk: F.umk, expect: at }, JSON.stringify({ ...clone(file), v: 2 }), "unsupported-version");
  open("open-not-json", "umk", { umk: F.umk, expect: at }, "nope", "bad-encoding");
  open("open-extra-field", "umk", { umk: F.umk, expect: at }, JSON.stringify({ ...clone(file), form: "x" }), "damaged");
  {
    const f = clone(file);
    f.slots = [...f.slots, f.slots[1]];
    open("open-duplicate-credential-wrap", "umk", { umk: F.umk, expect: at }, fileText(f), "damaged");
  }
  {
    // A wrap made by another box (sender key id) is refused by the header check at parse time.
    const f = clone(file);
    f.slots = f.slots.map((s) => (s.kind === "account" ? sealBackupWrap({ ...ids, serverId: work, role: "account", recipientId: r1.keyId, recipientPub: unhex(r1.xwingPub), contentKey: CK, issuedAt: now, eseed: rnd("other-box").eseed }) : s));
    open("open-wrap-sealed-by-another-box", "umk", { umk: F.umk, expect: at }, fileText(f), "damaged");
  }

  // Restore (§31.4): one binding for archive, destination, key envelope and command.
  const boxKemSeed = F.servers.work.boxKemSeed;
  const boxKemPub = backupRecipientPubHex(unhex(boxKemSeed));
  const archiveDigest = hex(fx("server-backup-v3/archive-digest"));
  const bind = { accountId: F.accountId, destinationServerId: work, archiveId, archiveDigest };
  const envelope = sealRestoreEnvelope({ ...bind, boxKemPub: unhex(boxKemPub), senderId: member.credId, contentKey: CK, issuedAt: now, eseed: rnd("restore").eseed });
  const keyEnvelopeDigest = restoreEnvelopeDigest(envelope);
  cases.push({
    name: "restore-seal",
    kind: "restore-seal",
    input: { ...bind, boxKemPub, senderId: member.credId, contentKey: hex(CK), issuedAt: now, eseed: hex(rnd("restore").eseed) },
    expect: "ok",
    output: { envelope, keyEnvelopeDigest },
  });
  const restore = (name, over, want, envHex = envelope) => {
    const input = { ...bind, boxKemSeed, envelopeHex: envHex, keyEnvelopeDigest: envHex === envelope ? keyEnvelopeDigest : restoreEnvelopeDigest(envHex), allowedSenders: [member.credId, admin2.credId], ...over };
    const got = code(() => openRestoreEnvelope({ ...input, boxKemSeed: unhex(input.boxKemSeed), allowedSender: (s) => input.allowedSenders.includes(s) }));
    if (got !== want) throw new Error(`restore ${name}: got ${got}, want ${want}`);
    cases.push({ name, kind: "restore-open", input, expect: want, ...(want === "ok" ? { output: { contentKey: hex(CK), senderId: member.credId } } : {}) });
  };
  restore("restore-open", {}, "ok");
  restore("restore-wrong-destination", { destinationServerId: home }, "restore-mismatch");
  restore("restore-wrong-archive", { archiveId: archive2 }, "restore-mismatch");
  restore("restore-wrong-archive-digest", { archiveDigest: hex(fx("server-backup-v3/other-digest")) }, "restore-mismatch");
  restore("restore-wrong-account", { accountId: "00".repeat(16) }, "restore-mismatch");
  restore("restore-command-names-another-envelope", { keyEnvelopeDigest: hex(fx("server-backup-v3/other-envelope")) }, "restore-mismatch");
  restore("restore-sender-not-accepted", { allowedSenders: [admin2.credId] }, "restore-mismatch");
  restore("restore-tampered-envelope", {}, "restore-mismatch", flip(envelope));
  restore("restore-other-box-key", { boxKemSeed: F.servers.home.boxKemSeed }, "restore-mismatch");

  // Rewrap (§33.2 step 5): the account wrap moves to the new recipient; CK and the other slots stay.
  const rw = rewrapAccountWrap({ ...ids, file, oldUmk: unhex(F.umk), newRecipient: r2, issuedAt: now + 1000, eseed: rnd("rewrap").eseed });
  const rewrapped = replaceAccountWrap(file, rw);
  const rewrapText = serializeBackupFileV3(rewrapped);
  cases.push({
    name: "rewrap",
    kind: "rewrap",
    input: { ...ids, file: text, oldUmk: F.umk, newRecipient: r2, issuedAt: now + 1000, eseed: hex(rnd("rewrap").eseed) },
    expect: "ok",
    output: { wrap: rw, wrapDigest: backupWrapDigest(rw), file: rewrapText },
  });
  open("open-rewrapped-new-umk", "umk", { umk: F.umk2, expect: at }, rewrapText, "ok");
  open("open-rewrapped-old-umk", "umk", { umk: F.umk, expect: at }, rewrapText, "decrypt-failed");
  open("open-rewrapped-member-still", "credential", { credId: member.credId, kemBackupSeed: member.kemBackupSeed, expect: at }, rewrapText, "ok");
  {
    const got = code(() => rewrapAccountWrap({ ...ids, file, oldUmk: unhex(F.umk2), newRecipient: r2, issuedAt: now, eseed: rnd("rewrap-bad").eseed }));
    if (got !== "decrypt-failed") throw new Error(`rewrap with the wrong UMK: ${got}`);
    cases.push({
      name: "rewrap-wrong-old-umk",
      kind: "rewrap",
      input: { ...ids, file: text, oldUmk: F.umk2, newRecipient: r2, issuedAt: now, eseed: hex(rnd("rewrap-bad").eseed) },
      expect: got,
    });
  }

  // Exposure (§33.4): a rewrap does not clear it, the key is unchanged.
  const exp = (name, madeAt, compromise, revoked, want) => {
    const out = backupKeyExposure(file, madeAt, compromise, revoked);
    if (out.exposed !== want) throw new Error(`exposure ${name}`);
    cases.push({ name, kind: "exposure", input: { file: text, madeAt, compromiseCommittedAt: compromise, revokedCredIds: revoked }, expect: "ok", output: out });
  };
  exp("exposure-none", now, [], [], false);
  exp("exposure-before-compromise", now, [now + 5], [], true);
  exp("exposure-after-compromise", now, [now - 5], [], false);
  exp("exposure-revoked-holder", now, [], [member.credId], true);
  exp("exposure-revoked-other", now, [], [stranger.credId], false);

  return {
    set: "server-backup-v3",
    spec: "pq-suites.md §31.3-§31.4",
    generator: "scripts/q01-vectors/server-backup-v3.mjs",
    about:
      "Server backups v3 (P24, D3). A random 32-byte content key CK; dataKey/bodyKey = HKDF-SHA256(CK, salt " +
      "'flagship/server-backup-data/v3' or '…-body/v3', info archiveId). Kind wrap-seal: flagship/hybrid-seal/v1, " +
      "purpose flagship/server-backup-wrap/v3, sender key id = serverId, context [accountId, serverId, archiveId, " +
      "utf8(role), recipientId] with role account (recipientId = the recipient's key id) or credential (recipientId = " +
      "credId), plaintext CK. Kind file-seal: the v3 backup file (account, credential and passcode slots; body sealed " +
      "under bodyKey, AAD names account, server, archive). Kind open: via umk, credential or passcode, and every " +
      "refusal. Kind restore-seal / restore-open: CK sealed to the destination box's receive key with context " +
      "[accountId, destination serverId, archiveId, 'restore', archiveDigest]; the box opens it only when SHA-256(envelope) " +
      "is the command's keyEnvelopeDigest. Kind rewrap: the account wrap re-sealed to a new recipient after a UMK " +
      "rotation. Kind exposure: §33.4's content-key exposure mark.",
    now,
    fixtures: {
      accountId: F.accountId,
      umk: F.umk,
      umk2: F.umk2,
      servers: { home, work },
      archiveId,
      archive2,
      contentKey: hex(CK),
      archiveDigest,
      passcode,
      argon: params,
      credentials: { member: member.credId, admin2: admin2.credId, stranger: stranger.credId },
    },
    cases,
  };
}
