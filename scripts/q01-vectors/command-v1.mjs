// Generator of packages/protocol/test-vectors/command-v1/vectors.json (pq-suites.md §29 R2, P03R).
// Run after `npx tsc -b`: `node scripts/q01-vectors.mjs --write command-v1`. Uses the built protocol package, so the
// signatures are the TypeScript port's.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const P = await import(pathToFileURL(join(ROOT, "packages/protocol/dist/index.js")).href);

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

const HOUR = 3_600_000;
const DAY = 86_400_000;
const CREDENTIALS = ["admin-phone", "admin-phone-2", "member-phone", "browser", "key-surface", "watch", "share", "stranger"];

export async function generate({ fixtures, fx, now, caseRandom }) {
  const servers = {};
  for (const s of ["home", "work"]) {
    const f = fixtures.servers[s];
    const { publicKey } = P.hybridSigKeygen(unhex(f.stkEdSeed), unhex(f.stkMldsaXi));
    servers[s] = { serverId: hex(P.pqKeyId(2, publicKey)) };
  }
  const HOME = servers.home.serverId;
  const WORK = servers.work.serverId;
  // A server of another account (§29.3 step 6 R2: payload servers must be in the head's servers).
  const FOREIGN = hex(fx("command-v1/foreign-server"));

  // The fixture credentials' records are P01's (test-vectors/credential), so every Q01 set shares one recordHash per
  // credential; credId and recordHash are recomputed here with node:crypto as an independent check.
  const p01 = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8")).fixtures.credentials;
  const creds = {};
  for (const n of CREDENTIALS) {
    const f = fixtures.credentials[n];
    const record = p01[n].record;
    const tag = Buffer.from("flagship/credential-record/v1");
    const id = hex(sha256(Buffer.from("flagship/credential-id/v1"), unhex(record.edPub), unhex(record.mldsaPub)));
    const recordHash = hex(sha256(Buffer.from([tag.length]), tag, Buffer.from(P.canonicalJson(record))));
    if (id !== p01[n].credId || recordHash !== p01[n].recordHash || record.edPub !== hex(P.hybridSigKeygen(unhex(f.edSeed), unhex(f.mldsaXi)).publicKey.subarray(0, 32))) {
      throw new Error(`credential fixture ${n} disagrees with test-vectors/credential`);
    }
    creds[n] = { edSeed: f.edSeed, mldsaXi: f.mldsaXi, id, recordHash, record };
  }

  const entry = (n, permissions, extra = {}) => ({
    id: creds[n].id,
    kind: creds[n].record.kind,
    recordHash: creds[n].recordHash,
    custody: creds[n].record.custody,
    permissions: [...permissions].sort(),
    ...extra,
  });
  const headCreds = [
    entry("admin-phone", ["admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-to:*", "unlock:*", "wallet"]),
    entry("member-phone", ["order:apps", "order:members", `unlock:${HOME}`]),
    entry("browser", ["order:apps", "order:lifecycle", `unlock:${HOME}`, `lease:${WORK}`, "use:directory"]),
    entry("admin-phone-2", ["admin", "order:lifecycle"]),
    entry("key-surface", ["admin"]),
    entry("watch", ["unlock:*"], { expiresAt: now - HOUR }),
    entry("share", ["order:apps", "order:lifecycle", "order:members", `unlock:${HOME}`], { servers: [HOME] }),
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const head = {
    body: { accountId: fixtures.accountId, version: 7, credentials: headCreds, servers: [HOME, WORK].sort().map((serverId) => ({ serverId })) },
    stateHash: hex(fx("command-v1/head-7")),
  };
  // Head receipts the holder has already verified (P46), with its own first-verify time and elapsed clock (§26.7.3).
  const receipt = (over = {}) => ({
    accountId: fixtures.accountId, version: 7, stateHash: head.stateHash, pending: "none",
    issuedAt: now - HOUR, firstVerifiedAt: now - HOUR, elapsedSinceVerifyMs: HOUR, verifiedThisBoot: true, ...over,
  });
  const freshReceipts = [receipt()];

  const issuedAt = now - 60_000;
  const COMMIT_A = hex(fx("command-v1/commit-a").subarray(0, 20));
  const COMMIT_B = hex(fx("command-v1/commit-b").subarray(0, 20));
  const D32 = (l) => hex(fx(`command-v1/${l}`));
  const I16 = (l) => hex(fx(`command-v1/${l}`).subarray(0, 16));
  /** An opId (§26.2): u64be(intentAt) ‖ 8 fixture bytes. */
  const OP = (l, intentAt = issuedAt) => P.commandOpId(intentAt, new Uint8Array(fx(`command-v1/op-${l}`).subarray(0, 8)));

  const base = (name, signer, op, serverId, payload, over = {}) => ({
    v: 1,
    op,
    accountId: fixtures.accountId,
    serverId,
    signer: creds[signer].id,
    authVersion: 7,
    stateHash: head.stateHash,
    payload: "opId" in payload ? payload : { ...payload, opId: OP(name) },
    nonce: caseRandom(name).nonce,
    issuedAt,
    expiresAt: issuedAt + 300_000,
    ...over,
  });
  const sign = (cmd, as) => P.signCommand(cmd, unhex(creds[as].edSeed), unhex(creds[as].mldsaXi), { deterministic: true });
  const signed = (name, signer, op, serverId, payload, over = {}, as = signer) => sign(base(name, signer, op, serverId, payload, over), as);

  const update = { release: COMMIT_A, from: COMMIT_B, endorsementDigest: D32("endorsement") };
  const install = (l) => ({ ref: "notes", manifestDigest: D32(`manifest-${l}`), opId: OP(`install-${l}`) });
  const restart = { action: "restart" };

  const cases = [];
  const canonical = (name, cmd) => {
    const s = sign(cmd, Object.keys(creds).find((n) => creds[n].id === cmd.signer));
    cases.push({
      name,
      kind: "canonical",
      input: { command: cmd, signAs: Object.keys(creds).find((n) => creds[n].id === cmd.signer) },
      expect: "ok",
      output: {
        canonical: P.commandCanonical(cmd), payloadHash: P.payloadHash(cmd.payload), sig: s.sig, commandHash: P.commandHash(s),
        opBinding: P.opBinding(cmd), intentAt: P.opIdIntentAt(cmd.payload.opId),
      },
    });
  };
  canonical("canonical-server-update", base("canonical-server-update", "admin-phone", "server.update", HOME, update, { expiresAt: issuedAt + 7 * DAY }));
  canonical("canonical-account-server-order", base("canonical-account-server-order", "admin-phone", "server.order", "*", { order: [WORK, HOME] }, { expiresAt: issuedAt + DAY }));
  canonical("canonical-com-read-token", base("canonical-com-read-token", "browser", "com.read-token", "*", { scope: "account" }));
  canonical("canonical-app-env-set", base("canonical-app-env-set", "member-phone", "app.env", HOME, { ref: "notes", name: "GREETING", change: "set", valueHash: D32("value") }));
  canonical("canonical-server-power-restart", base("canonical-server-power-restart", "admin-phone", "server.power", HOME, restart));

  const records = Object.fromEntries(Object.values(creds).map((c) => [c.recordHash, { edPub: c.record.edPub, mldsaPub: c.record.mldsaPub }]));
  const ctxFor = (verifier, receipts) => ({
    head,
    records,
    serverId: verifier === "com" ? null : servers[verifier].serverId,
    now,
    freshness: () => P.receiptFreshness({ accountId: head.body.accountId, version: head.body.version, stateHash: head.stateHash }, receipts),
  });
  const verify = (name, verifier, command, expect, extra = {}) => {
    const receipts = extra.receipts ?? freshReceipts;
    const c = { name, kind: "verify", input: { verifier, command, receipts }, expect };
    const got = P.verifyCommand(command, ctxFor(verifier, receipts));
    if (got !== expect) throw new Error(`verify ${name}: got ${got}, want ${expect}`);
    if (expect === "ok") {
      const v = P.commandVerdict(command, ctxFor(verifier, receipts));
      c.output = { family: v.family, sensitive: v.sensitive, fresh: v.fresh, target: v.spec.target, opBinding: P.opBinding(command) };
    }
    cases.push(c);
  };

  // ok
  verify("ok-server-update-admin", "home", signed("ok-server-update-admin", "admin-phone", "server.update", HOME, update, { expiresAt: issuedAt + 7 * DAY }), "ok");
  verify("ok-app-install-member", "home", signed("ok-app-install-member", "member-phone", "app.install", HOME, install("a")), "ok");
  verify("ok-com-read-token-browser", "com", signed("ok-com-read-token-browser", "browser", "com.read-token", "*", { scope: "account" }), "ok");
  verify("ok-account-server-order", "home", signed("ok-account-server-order", "admin-phone", "server.order", "*", { order: [HOME, WORK] }, { expiresAt: issuedAt + DAY }), "ok");
  verify("ok-restore-admin-star", "home", signed("ok-restore-admin-star", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), bytes: 123456789, keyEnvelopeDigest: D32("key-envelope"), into: "new-server" }), "ok");
  verify("ok-restore-into-a-running-server", "home", signed("ok-restore-into-a-running-server", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), bytes: 123456789, keyEnvelopeDigest: D32("key-envelope"), into: "running-server" }), "ok");
  verify("restore-into-nothing-known", "home", signed("restore-into-nothing-known", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), bytes: 123456789, keyEnvelopeDigest: D32("key-envelope"), into: "elsewhere" }), "bad-encoding");
  verify("ok-share-update-share", "home", signed("ok-share-update-share", "share", "share.update", HOME, update), "ok");
  verify("ok-unlock-wraps-read-member", "com", signed("ok-unlock-wraps-read-member", "member-phone", "com.unlock-wraps-read", "*", { server: HOME }), "ok");
  verify("ok-unlock-wraps-read-by-lease", "com", signed("ok-unlock-wraps-read-by-lease", "browser", "com.unlock-wraps-read", "*", { server: WORK }), "ok");
  verify("ok-unlock-wraps-read-share-own-wrap", "com", signed("ok-unlock-wraps-read-share-own-wrap", "share", "com.unlock-wraps-read", "*", { server: HOME }), "ok");
  verify("ok-invite-member-rank", "com", signed("ok-invite-member-rank", "member-phone", "members.invite", "*", { ref: "notes", server: HOME, inviteId: I16("invite"), rank: "member", bundleDigest: D32("bundle") }), "ok");
  verify("ok-invite-manager-admin", "com", signed("ok-invite-manager-admin", "admin-phone", "members.invite", "*", { ref: "notes", server: HOME, inviteId: I16("invite-3"), rank: "manager", bundleDigest: D32("bundle") }), "ok");
  verify("ok-window-exactly-r", "home", signed("ok-window-exactly-r", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt + 600_000 }), "ok");
  verify("ok-disk-backup-verified-admin", "home", signed("ok-disk-backup-verified-admin", "admin-phone", "server.disk-backup-verified", HOME, { keyslotGen: 3, manifestDigest: D32("disk-manifest") }), "ok");
  verify("ok-wallet-reissue", "com", signed("ok-wallet-reissue", "admin-phone", "wallet.reissue", "*", { nullifierSetDigest: D32("nullifiers"), blindedDigest: D32("blinded") }), "ok");
  verify("ok-account-rename-sensitive", "com", signed("ok-account-rename-sensitive", "admin-phone", "com.account-rename", "*", { from: "quiet-harbour", to: "brave-otter" }), "ok");
  // P15: the display name, a credential's own device label and its own push token.
  const profileW = { revision: 1, keyVersion: 1, profileDigest: D32("profile") };
  verify("ok-profile-write-admin", "com", signed("ok-profile-write-admin", "admin-phone", "com.profile-write", "*", profileW), "ok");
  verify("profile-write-by-member", "com", signed("profile-write-by-member", "member-phone", "com.profile-write", "*", profileW), "permission-denied");
  verify("ok-device-label-browser", "com", signed("ok-device-label-browser", "browser", "com.device-label", "*", { labelDigest: D32("label") }), "ok");
  verify("device-label-without-directory", "com", signed("device-label-without-directory", "member-phone", "com.device-label", "*", { labelDigest: D32("label") }), "permission-denied");
  const pushReg = { change: "register", platform: "apns", tokenDigest: D32("push-token"), pushKey: D32("push-key") };
  verify("ok-push-token-member", "com", signed("ok-push-token-member", "member-phone", "com.push-token", "*", pushReg), "ok");
  verify("ok-push-token-revoke", "com", signed("ok-push-token-revoke", "browser", "com.push-token", "*", { change: "revoke", platform: "webpush", tokenDigest: D32("push-token") }), "ok");
  verify("push-token-bad-platform", "com", signed("push-token-bad-platform", "member-phone", "com.push-token", "*", { ...pushReg, platform: "sms" }), "bad-encoding");
  verify("push-token-share", "com", signed("push-token-share", "share", "com.push-token", "*", pushReg), "permission-denied");
  verify("ok-app-copy-member", "home", signed("ok-app-copy-member", "member-phone", "app.copy", HOME, { ref: "notes", source: WORK }), "ok");
  // step 1
  verify("unknown-op", "home", signed("unknown-op", "admin-phone", "server.reboot", HOME, {}), "unsupported-version");
  verify("recovery-cancel-not-a-command", "com", signed("recovery-cancel-not-a-command", "admin-phone", "recovery.cancel", "*", { proposalHash: D32("proposal") }), "unsupported-version");
  verify("version-2", "home", { ...signed("version-2", "admin-phone", "server.power", HOME, restart), v: 2 }, "unsupported-version");
  verify("backup-policy-cluster-vault", "home", signed("backup-policy-cluster-vault", "admin-phone", "server.backup-policy", HOME, { policy: "cluster", limitBytes: 0, vault: true }), "ok");
  // step 2
  verify("backup-policy-without-vault", "home", signed("backup-policy-without-vault", "admin-phone", "server.backup-policy", HOME, { policy: "peer", limitBytes: 0 }), "bad-encoding");
  verify("extra-payload-field", "home", signed("extra-payload-field", "admin-phone", "server.power", HOME, { action: "restart", force: true }), "bad-encoding");
  verify("missing-payload-field", "home", signed("missing-payload-field", "admin-phone", "server.backup-policy", HOME, { policy: "peer" }), "bad-encoding");
  {
    const noOp = base("missing-op-id", "admin-phone", "server.power", HOME, restart);
    const { opId: _o, ...withoutOpId } = noOp.payload;
    verify("missing-op-id", "home", sign({ ...noOp, payload: withoutOpId }, "admin-phone"), "bad-encoding");
  }
  verify("uppercase-op-id", "home", signed("uppercase-op-id", "admin-phone", "server.power", HOME, { action: "restart", opId: OP("uppercase").toUpperCase() }), "bad-encoding");
  {
    const c = signed("sig-cred-not-signer", "admin-phone", "server.power", HOME, restart);
    verify("sig-cred-not-signer", "home", { ...c, sig: { ...c.sig, cred: creds["member-phone"].id } }, "bad-encoding");
  }
  verify("uppercase-nonce", "home", signed("uppercase-nonce", "admin-phone", "server.power", HOME, restart, { nonce: caseRandom("uppercase-nonce").nonce.toUpperCase() }), "bad-encoding");
  verify("unsorted-hosts", "home", signed("unsorted-hosts", "member-phone", "app.egress", HOME, { ref: "notes", allow: ["b.example.com", "a.example.com"], deny: [] }), "bad-encoding");
  verify("env-value-hash-on-unset", "home", signed("env-value-hash-on-unset", "member-phone", "app.env", HOME, { ref: "notes", name: "X", change: "unset", valueHash: D32("value") }), "bad-encoding");
  verify("restore-without-key-envelope", "home", signed("restore-without-key-envelope", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), bytes: 4096, into: "new-server" }), "bad-encoding");
  verify("restore-without-bytes", "home", signed("restore-without-bytes", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), keyEnvelopeDigest: D32("key-envelope"), into: "new-server" }), "bad-encoding");
  verify("lease-deposit-max-uses-zero", "com", signed("lease-deposit-max-uses-zero", "browser", "com.lease-deposit", "*", { server: WORK, leaseId: I16("lease"), sealedDigest: D32("lease"), expiresAt: now + DAY, maxUses: 0 }), "bad-encoding");
  verify("lease-deposit-max-uses-17", "com", signed("lease-deposit-max-uses-17", "browser", "com.lease-deposit", "*", { server: WORK, leaseId: I16("lease"), sealedDigest: D32("lease"), expiresAt: now + DAY, maxUses: 17 }), "bad-encoding");
  // step 3
  verify("wrong-account-box", "home", signed("wrong-account-box", "admin-phone", "server.power", HOME, restart, { accountId: hex(fx("other-account").subarray(0, 16)) }), "wrong-server");
  verify("wrong-account-com", "com", signed("wrong-account-com", "browser", "com.read-token", "*", { scope: "account" }, { accountId: hex(fx("other-account").subarray(0, 16)) }), "bad-encoding");
  // step 4
  verify("auth-version-below-head", "home", signed("auth-version-below-head", "admin-phone", "server.power", HOME, restart, { authVersion: 6 }), "signer-stale-state");
  verify("auth-version-above-head", "home", signed("auth-version-above-head", "admin-phone", "server.power", HOME, restart, { authVersion: 8 }), "auth-state-unknown");
  verify("same-version-other-hash", "home", signed("same-version-other-hash", "admin-phone", "server.power", HOME, restart, { stateHash: hex(fx("command-v1/fork")) }), "auth-state-fork");
  // step 5
  {
    const c = signed("missing-ed-half", "admin-phone", "server.power", HOME, restart);
    const { ed: _drop, ...rest } = c.sig;
    verify("missing-ed-half", "home", { ...c, sig: rest }, "signature-missing");
    const d = signed("empty-mldsa-half", "admin-phone", "server.power", HOME, restart);
    verify("empty-mldsa-half", "home", { ...d, sig: { ...d.sig, mldsa: "" } }, "signature-missing");
    const e = signed("no-sig", "admin-phone", "server.power", HOME, restart);
    const { sig: _s, ...unsigned } = e;
    verify("no-sig", "home", unsigned, "signature-missing");
  }
  verify("revoked-signer", "home", signed("revoked-signer", "stranger", "server.power", HOME, restart), "signer-unknown");
  verify("never-enrolled-signer", "home", signed("never-enrolled-signer", "stranger", "app.uninstall", HOME, { ref: "notes" }), "signer-unknown");
  verify("expired-credential", "home", signed("expired-credential", "watch", "app.uninstall", HOME, { ref: "notes" }), "signer-unknown");
  {
    // Halves produced by another credential over its own M' for the same canonical bytes.
    const cmd = base("mixed-ed-half", "admin-phone", "server.power", HOME, restart);
    const mine = sign(cmd, "admin-phone");
    const theirs = sign(cmd, "member-phone");
    verify("mixed-ed-half", "home", { ...mine, sig: { ...mine.sig, ed: theirs.sig.ed } }, "mixed-credential");
    const cmd2 = base("mixed-mldsa-half", "admin-phone", "server.power", HOME, restart);
    const mine2 = sign(cmd2, "admin-phone");
    const theirs2 = sign(cmd2, "member-phone");
    verify("mixed-mldsa-half", "home", { ...mine2, sig: { ...mine2.sig, mldsa: theirs2.sig.mldsa } }, "mixed-credential");
    const cmd3 = base("both-halves-other-credential", "admin-phone", "server.power", HOME, restart);
    const theirs3 = sign(cmd3, "member-phone");
    verify("both-halves-other-credential", "home", { ...cmd3, sig: { ...theirs3.sig, cred: creds["admin-phone"].id } }, "bad-signature");
    const cmd4 = base("ed-half-short", "admin-phone", "server.power", HOME, restart);
    const s4 = sign(cmd4, "admin-phone");
    verify("ed-half-short", "home", { ...s4, sig: { ...s4.sig, ed: s4.sig.ed.slice(0, 126) } }, "bad-signature");
    const s5 = signed("tampered-payload", "member-phone", "app.uninstall", HOME, { ref: "notes" });
    verify("tampered-payload", "home", { ...s5, payload: { ...s5.payload, ref: "photos" } }, "bad-signature");
  }
  // step 6
  verify("member-sends-server-update", "home", signed("member-sends-server-update", "member-phone", "server.update", HOME, update, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("members-rank-by-order-members", "home", signed("members-rank-by-order-members", "member-phone", "members.rank", HOME, { ref: "notes", target: D32("target"), rank: "manager" }), "permission-denied");
  verify("invite-manager-by-order-members", "com", signed("invite-manager-by-order-members", "member-phone", "members.invite", "*", { ref: "notes", server: HOME, inviteId: I16("invite-2"), rank: "manager", bundleDigest: D32("bundle") }), "permission-denied");
  verify("share-on-uncovered-server", "work", signed("share-on-uncovered-server", "share", "share.update", WORK, update), "permission-denied");
  verify("share-update-by-own-credential", "home", signed("share-update-by-own-credential", "admin-phone", "share.update", HOME, update), "permission-denied");
  verify("unlock-wraps-read-other-server", "com", signed("unlock-wraps-read-other-server", "member-phone", "com.unlock-wraps-read", "*", { server: WORK }), "permission-denied");
  verify("unlock-wraps-read-share-uncovered", "com", signed("unlock-wraps-read-share-uncovered", "share", "com.unlock-wraps-read", "*", { server: WORK }), "permission-denied");
  verify("ok-umk-migrate-admin", "home", signed("ok-umk-migrate-admin", "admin-phone", "server.umk-migrate", HOME, { migrationId: D32("migration").slice(0, 32), toEpoch: 2, compromise: true, keyDigest: D32("sealed-key") }), "ok");
  verify("umk-migrate-by-member", "home", signed("umk-migrate-by-member", "member-phone", "server.umk-migrate", HOME, { migrationId: D32("migration").slice(0, 32), toEpoch: 2, compromise: false, keyDigest: D32("sealed-key") }), "permission-denied");
  verify("ok-reencrypt-decline", "home", signed("ok-reencrypt-decline", "admin-phone", "server.reencrypt", HOME, { migrationId: D32("migration").slice(0, 32), action: "decline" }), "ok");
  verify("reencrypt-unknown-action", "home", signed("reencrypt-unknown-action", "admin-phone", "server.reencrypt", HOME, { migrationId: D32("migration").slice(0, 32), action: "pause" }), "bad-encoding");
  verify("disk-backup-verified-by-member", "home", signed("disk-backup-verified-by-member", "member-phone", "server.disk-backup-verified", HOME, { keyslotGen: 3, manifestDigest: D32("disk-manifest") }), "permission-denied");
  verify("wallet-reissue-without-wallet", "com", signed("wallet-reissue-without-wallet", "member-phone", "wallet.reissue", "*", { nullifierSetDigest: D32("nullifiers"), blindedDigest: D32("blinded") }), "permission-denied");
  verify("account-rename-by-member", "com", signed("account-rename-by-member", "member-phone", "com.account-rename", "*", { from: "quiet-harbour", to: "brave-otter" }), "permission-denied");
  // share coverage and the ops a share never sends (§28.4, §29.5 "Share credentials")
  verify("ok-share-power-covered", "home", signed("ok-share-power-covered", "share", "server.power", HOME, restart), "ok");
  verify("ok-share-app-install-covered", "home", signed("ok-share-app-install-covered", "share", "app.install", HOME, install("s")), "ok");
  verify("share-decommission", "home", signed("share-decommission", "share", "server.decommission", HOME, { mode: "wipe-now" }, { expiresAt: issuedAt + DAY }), "permission-denied");
  // P29c: rescue and the offline controls run on the last confirmed head with no fresh receipt, from an admin device.
  const rescue = { helloDigest: D32("rescue-hello") };
  const offline = (action, target) => ({ ...rescue, action, target });
  verify("ok-rescue-admin-without-receipt", "home", signed("ok-rescue-admin-without-receipt", "admin-phone", "server.rescue", HOME, rescue), "ok", { receipts: [] });
  verify("rescue-by-member", "home", signed("rescue-by-member", "member-phone", "server.rescue", HOME, rescue), "permission-denied");
  verify("rescue-by-share", "home", signed("rescue-by-share", "share", "server.rescue", HOME, rescue), "permission-denied");
  verify("rescue-with-the-old-key-id-field", "home", signed("rescue-with-the-old-key-id-field", "admin-phone", "server.rescue", HOME, { rescueKeyId: D32("rescue-key") }), "bad-encoding");
  verify("rescue-for-another-server", "work", signed("rescue-for-another-server", "admin-phone", "server.rescue", HOME, rescue), "wrong-server");
  verify("ok-offline-app-restart-without-receipt", "home", signed("ok-offline-app-restart-without-receipt", "admin-phone", "server.offline-control", HOME, offline("app-restart", "alice--notes")), "ok", { receipts: [] });
  verify("ok-offline-server-shutdown", "home", signed("ok-offline-server-shutdown", "admin-phone", "server.offline-control", HOME, offline("server-shutdown", "home.alice.flagship.services")), "ok");
  verify("offline-unknown-action", "home", signed("offline-unknown-action", "admin-phone", "server.offline-control", HOME, offline("server-delete", "home.alice.flagship.services")), "bad-encoding");
  verify("offline-by-member", "home", signed("offline-by-member", "member-phone", "server.offline-control", HOME, offline("app-stop", "alice--notes")), "permission-denied");
  verify("offline-by-share", "home", signed("offline-by-share", "share", "server.offline-control", HOME, offline("app-stop", "alice--notes")), "permission-denied");
  // P29c: a migration's admin controls are judged at `.com`, on its head, from a lifecycle credential, never a share's.
  const mig = (action, server = HOME) => ({ server, action });
  verify("ok-migration-confirm-ready", "com", signed("ok-migration-confirm-ready", "admin-phone", "com.migration-control", "*", mig("confirm-ready")), "ok");
  verify("ok-migration-abort", "com", signed("ok-migration-abort", "admin-phone", "com.migration-control", "*", mig("abort")), "ok");
  verify("migration-control-by-member", "com", signed("migration-control-by-member", "member-phone", "com.migration-control", "*", mig("abort")), "permission-denied");
  verify("migration-control-by-share", "com", signed("migration-control-by-share", "share", "com.migration-control", "*", mig("abort")), "permission-denied");
  verify("migration-control-of-a-foreign-server", "com", signed("migration-control-of-a-foreign-server", "admin-phone", "com.migration-control", "*", mig("abort", FOREIGN)), "permission-denied");
  verify("migration-control-unknown-action", "com", signed("migration-control-unknown-action", "admin-phone", "com.migration-control", "*", mig("freeze")), "bad-encoding");
  verify("share-migrate", "home", signed("share-migrate", "share", "server.migrate", HOME, { target: WORK }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("share-app-order-uncovered", "work", signed("share-app-order-uncovered", "share", "app.uninstall", WORK, { ref: "notes" }), "permission-denied");
  verify("share-server-order", "home", signed("share-server-order", "share", "server.order", "*", { order: [HOME] }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("share-copy-from-uncovered-source", "home", signed("share-copy-from-uncovered-source", "share", "app.copy", HOME, { ref: "notes", source: WORK }), "permission-denied");
  // step 6 R2: every server a payload names (source, destination, successor, order, invite or wrap server) belongs to the account
  verify("copy-from-foreign-server", "home", signed("copy-from-foreign-server", "member-phone", "app.copy", HOME, { ref: "notes", source: FOREIGN }), "permission-denied");
  verify("migrate-to-foreign-server", "home", signed("migrate-to-foreign-server", "admin-phone", "server.migrate", HOME, { target: FOREIGN }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("decommission-foreign-successor", "home", signed("decommission-foreign-successor", "admin-phone", "server.decommission", HOME, { mode: "after-migrate", successor: FOREIGN }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("order-lists-foreign-server", "home", signed("order-lists-foreign-server", "admin-phone", "server.order", "*", { order: [HOME, FOREIGN] }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("invite-on-foreign-server", "com", signed("invite-on-foreign-server", "admin-phone", "members.invite", "*", { ref: "notes", server: FOREIGN, inviteId: I16("invite-4"), rank: "member", bundleDigest: D32("bundle") }), "permission-denied");
  verify("unlock-wraps-read-foreign-by-star", "com", signed("unlock-wraps-read-foreign-by-star", "admin-phone", "com.unlock-wraps-read", "*", { server: FOREIGN }), "permission-denied");
  verify("ok-decommission-own-successor", "home", signed("ok-decommission-own-successor", "admin-phone", "server.decommission", HOME, { mode: "after-migrate", successor: WORK }, { expiresAt: issuedAt + DAY }), "ok");
  // §29.4 R2: acknowledging an unknown outcome is its own signed admin command (server.op-ack F, com.op-ack at .com)
  const ack = (family, opId, binding) => ({ family, ackOpId: opId, ackBinding: binding });
  verify("ok-op-ack-admin", "home", signed("ok-op-ack-admin", "admin-phone", "server.op-ack", HOME, ack("server", OP("ack-target"), D32("ack-binding"))), "ok");
  verify("ok-com-op-ack-admin", "com", signed("ok-com-op-ack-admin", "admin-phone", "com.op-ack", "*", ack("com", OP("ack-target-com"), D32("ack-binding"))), "ok");
  verify("op-ack-by-member", "home", signed("op-ack-by-member", "member-phone", "server.op-ack", HOME, ack("server", OP("ack-target"), D32("ack-binding"))), "permission-denied");
  verify("op-ack-by-share", "home", signed("op-ack-by-share", "share", "server.op-ack", HOME, ack("server", OP("ack-target"), D32("ack-binding"))), "permission-denied");
  verify("op-ack-unknown-family", "home", signed("op-ack-unknown-family", "admin-phone", "server.op-ack", HOME, ack("wallet", OP("ack-target"), D32("ack-binding"))), "bad-encoding");
  verify("op-ack-without-receipt", "home", signed("op-ack-without-receipt", "admin-phone", "server.op-ack", HOME, ack("server", OP("ack-target"), D32("ack-binding"))), "auth-state-stale", { receipts: [] });
  // §26.7.2 R2 (P25): clearing a held equivocation proof is admin and sensitive but column `-`, so it needs no receipt.
  const eqAck = { proofId: D32("equivocation-proof"), headVersion: 7, headHash: D32("re-verified-head") };
  verify("ok-equivocation-ack-admin", "home", signed("ok-equivocation-ack-admin", "admin-phone", "server.equivocation-ack", HOME, eqAck), "ok", { receipts: [] });
  verify("equivocation-ack-by-member", "home", signed("equivocation-ack-by-member", "member-phone", "server.equivocation-ack", HOME, eqAck), "permission-denied");
  verify("equivocation-ack-by-share", "home", signed("equivocation-ack-by-share", "share", "server.equivocation-ack", HOME, eqAck), "permission-denied");
  verify("equivocation-ack-at-com", "com", signed("equivocation-ack-at-com", "admin-phone", "server.equivocation-ack", HOME, eqAck), "wrong-server");
  // step 7
  verify("wrong-server", "home", signed("wrong-server", "admin-phone", "server.power", WORK, restart), "wrong-server");
  verify("account-op-names-a-server", "home", signed("account-op-names-a-server", "admin-phone", "server.order", HOME, { order: [HOME] }, { expiresAt: issuedAt + DAY }), "bad-encoding");
  verify("com-op-at-the-box", "home", signed("com-op-at-the-box", "browser", "com.read-token", "*", { scope: "account" }), "wrong-server");
  // step 8: column F (finding 1), each op on its own
  const none = { receipts: [] };
  verify("f-install-without-receipt", "home", signed("f-install-without-receipt", "member-phone", "app.install", HOME, install("f")), "auth-state-stale", none);
  verify("f-db-write-without-receipt", "home", signed("f-db-write-without-receipt", "member-phone", "app.db-write", HOME, { ref: "notes", statementDigest: D32("statement"), store: "default" }), "auth-state-stale", none);
  verify("f-api-key-create-without-receipt", "home", signed("f-api-key-create-without-receipt", "member-phone", "app.api-key-create", HOME, { ref: "notes", keyId: I16("key"), scope: "read" }), "auth-state-stale", none);
  verify("f-env-without-receipt", "home", signed("f-env-without-receipt", "member-phone", "app.env", HOME, { ref: "notes", name: "X", change: "unset" }), "auth-state-stale", none);
  verify("f-egress-without-receipt", "home", signed("f-egress-without-receipt", "member-phone", "app.egress", HOME, { ref: "notes", allow: ["a.example.com"], deny: [] }), "auth-state-stale", none);
  verify("f-copy-without-receipt", "home", signed("f-copy-without-receipt", "member-phone", "app.copy", HOME, { ref: "notes", source: WORK }), "auth-state-stale", none);
  verify("f-chat-allow-without-receipt", "home", signed("f-chat-allow-without-receipt", "member-phone", "app.chat-approval", HOME, { ref: "notes", sender: D32("sender"), decision: "allow" }), "auth-state-stale", none);
  verify("f-admin-power-without-receipt", "home", signed("f-admin-power-without-receipt", "admin-phone", "server.power", HOME, restart), "auth-state-stale", none);
  verify("routine-debug-revoke-without-receipt", "home", signed("routine-debug-revoke-without-receipt", "admin-phone", "debug.revoke", HOME, { grantId: I16("grant") }), "ok", none);
  verify("routine-api-key-revoke-without-receipt", "home", signed("routine-api-key-revoke-without-receipt", "member-phone", "app.api-key-revoke", HOME, { ref: "notes", keyId: I16("key") }), "ok", none);
  verify("routine-chat-deny-without-receipt", "home", signed("routine-chat-deny-without-receipt", "member-phone", "app.chat-approval", HOME, { ref: "notes", sender: D32("sender"), decision: "deny" }), "ok", none);
  verify("routine-chat-revoke-without-receipt", "home", signed("routine-chat-revoke-without-receipt", "member-phone", "app.chat-approval", HOME, { ref: "notes", sender: D32("sender"), decision: "revoke" }), "ok", none);
  verify("routine-gpu-withdraw-without-receipt", "home", signed("routine-gpu-withdraw-without-receipt", "member-phone", "app.gpu-approval", HOME, { ref: "notes", device: "gpu0", decision: "withdraw" }), "ok", none);
  verify("routine-backup-now-without-receipt", "home", signed("routine-backup-now-without-receipt", "browser", "server.backup-now", HOME, {}), "ok", none);
  verify("com-op-never-asks-for-a-receipt", "com", signed("com-op-never-asks-for-a-receipt", "admin-phone", "com.server-create", "*", { name: "garden", authCodeDigest: D32("auth-code") }), "ok", none);
  verify("f-receipt-25h-old", "home", signed("f-receipt-25h-old", "browser", "server.power", HOME, restart), "auth-state-stale", {
    receipts: [receipt({ issuedAt: now - 25 * HOUR, firstVerifiedAt: now - 25 * HOUR, elapsedSinceVerifyMs: 25 * HOUR })],
  });
  verify("f-receipt-before-restart", "home", signed("f-receipt-before-restart", "browser", "server.power", HOME, restart), "auth-state-stale", {
    receipts: [receipt({ verifiedThisBoot: false })],
  });
  verify("f-receipt-names-newer", "home", signed("f-receipt-names-newer", "browser", "server.power", HOME, restart), "auth-state-unknown", {
    receipts: [receipt({ version: 8, stateHash: hex(fx("command-v1/head-8")) })],
  });
  // step 9
  verify("future-issued-at", "home", signed("future-issued-at", "admin-phone", "server.power", HOME, restart, { issuedAt: now + 300_001, expiresAt: now + 400_000 }), "not-yet-valid");
  verify("window-too-long", "home", signed("window-too-long", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt + 600_001 }), "bad-window");
  verify("expires-before-issued", "home", signed("expires-before-issued", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt }), "bad-window");
  verify("expired", "home", signed("expired", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { issuedAt: now - 700_000, expiresAt: now - 100_001 }), "expired");

  // replay (stateful, §29.4 R2): the expect is the answer to the last step. Steps: run = submit, the effect succeeds;
  // run-fail = submit, the effect throws; start = submit, the effect never settles; crash-before-dispatch = submit, the
  // `reserved → running` write fails (nothing runs); restart = holder restart; fail-next-write = the next reservation
  // write fails; submit = the step whose answer is the expect. `runs` = how many times an effect began.
  const replay = (name, steps, expect, runs, output) => {
    cases.push({ name, kind: "replay", input: { verifier: "home", receipts: freshReceipts, steps }, expect, runs, ...(output ? { output } : {}) });
  };
  const opA = OP("replay-a");
  const a = signed("replay-a", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-r"), opId: opA });
  const aOther = signed("replay-a-other", "member-phone", "app.install", HOME, install("r2"), { nonce: a.nonce });
  const aRetry = signed("replay-a-retry", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-r"), opId: opA });
  const aConflict = signed("replay-a-conflict", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-other"), opId: opA });
  const aOtherOp = signed("replay-a-other-op", "member-phone", "app.uninstall", HOME, { ref: "notes", opId: opA });
  const done = { state: "done" };
  replay("replay-identical-after-done", [{ do: "run", command: a }, { do: "submit", command: a }], "already-done", 1, done);
  replay("replay-same-nonce-other-bytes", [{ do: "run", command: a }, { do: "submit", command: aOther }], "replayed", 1);
  replay("replay-concurrent-identical", [{ do: "start", command: a }, { do: "submit", command: a }], "in-progress", 1);
  replay("replay-crash-after-dispatch", [{ do: "start", command: a }, { do: "restart" }, { do: "submit", command: a }], "outcome-unknown", 1);
  replay("replay-resigned-after-crash", [{ do: "start", command: a }, { do: "restart" }, { do: "submit", command: aRetry }], "outcome-unknown", 1);
  replay("replay-new-nonce-same-op-after-done", [{ do: "run", command: a }, { do: "submit", command: aRetry }], "already-done", 1, done);
  replay("replay-new-nonce-same-op-while-running", [{ do: "start", command: a }, { do: "submit", command: aRetry }], "in-progress", 1);
  replay("replay-new-nonce-same-op-after-failure", [{ do: "run-fail", command: a }, { do: "submit", command: aRetry }], "already-done", 1, { state: "failed" });
  replay("replay-op-conflict-after-done", [{ do: "run", command: a }, { do: "submit", command: aConflict }], "op-conflict", 1);
  replay("replay-op-conflict-while-running", [{ do: "start", command: a }, { do: "submit", command: aConflict }], "op-conflict", 1);
  replay("replay-op-conflict-other-op", [{ do: "run", command: a }, { do: "submit", command: aOtherOp }], "op-conflict", 1);
  replay("replay-crash-before-dispatch", [{ do: "crash-before-dispatch", command: a }, { do: "restart" }, { do: "submit", command: aRetry }], "already-done", 0, {
    state: "failed",
    reason: "not-started",
  });
  replay("replay-failed-write", [{ do: "fail-next-write" }, { do: "submit", command: a }], "nonce-store-failed", 0);
  replay("replay-resend-after-failed-write", [{ do: "fail-next-write" }, { do: "submit", command: a }, { do: "submit", command: a }], "ok", 1, done);
  {
    const old = signed("replay-op-expired-old", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-old"), opId: OP("old", now - 600_001) });
    replay("replay-op-expired-old", [{ do: "submit", command: old }], "op-expired", 0);
    const edge = signed("replay-op-intent-at-window-edge", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-edge"), opId: OP("edge", now - 600_000) });
    replay("replay-op-intent-at-window-edge", [{ do: "submit", command: edge }], "ok", 1, done);
    const ahead = signed("replay-op-expired-future", "member-phone", "app.install", HOME, { ref: "notes", manifestDigest: D32("manifest-ahead"), opId: OP("ahead", now + 300_001) });
    replay("replay-op-expired-future", [{ do: "submit", command: ahead }], "op-expired", 0);
  }
  {
    // §29.5 R2: two restarts are observable, so each restart intent has its own opId.
    const p1 = signed("replay-power-1", "admin-phone", "server.power", HOME, restart);
    const p1Retry = signed("replay-power-1-retry", "admin-phone", "server.power", HOME, { ...restart, opId: p1.payload.opId });
    const p2 = signed("replay-power-2", "admin-phone", "server.power", HOME, restart);
    replay("replay-power-restart-resigned", [{ do: "run", command: p1 }, { do: "submit", command: p1Retry }], "already-done", 1, done);
    replay("replay-power-restart-new-intent", [{ do: "run", command: p1 }, { do: "submit", command: p2 }], "ok", 2, done);
    replay("replay-power-restart-unknown-survives-resigning", [{ do: "start", command: p1 }, { do: "restart" }, { do: "submit", command: p1Retry }], "outcome-unknown", 1);
    // §29.4 R2: an admin's server.op-ack settles the unknown restart as failed/acknowledged; it never runs again.
    const ackFor = (name, binding) => signed(name, "admin-phone", "server.op-ack", HOME, { family: "server", ackOpId: p1.payload.opId, ackBinding: binding });
    const ackOk = ackFor("replay-ack-power", P.opBinding(p1));
    replay("replay-ack-unknown", [{ do: "start", command: p1 }, { do: "restart" }, { do: "ack", command: ackOk }], "ok", 1, { state: "done", outcome: { acknowledged: true } });
    replay("replay-ack-then-resigned", [{ do: "start", command: p1 }, { do: "restart" }, { do: "ack", command: ackOk }, { do: "submit", command: p1Retry }], "already-done", 1, {
      state: "failed",
      reason: "acknowledged",
    });
    replay("replay-ack-wrong-binding", [{ do: "start", command: p1 }, { do: "restart" }, { do: "ack", command: ackFor("replay-ack-wrong-binding", D32("other-binding")) }], "ok", 1, {
      state: "done",
      outcome: { acknowledged: false, reason: "not-unknown" },
    });
    replay("replay-ack-not-unknown", [{ do: "run", command: p1 }, { do: "ack", command: ackFor("replay-ack-not-unknown", P.opBinding(p1)) }], "ok", 1, {
      state: "done",
      outcome: { acknowledged: false, reason: "not-unknown" },
    });
  }

  return {
    set: "command-v1",
    spec: "pq-suites.md §29",
    generator: "scripts/q01-vectors/command-v1.mjs",
    about:
      "flagship/command/v1 R2: canonical bytes, payloadHash, deterministic signatures (ML-DSA rnd = 0), commandHash, opBinding and the opId's " +
      "intent time for one op of each target; the §29.3 refusal order against a fixed head (version 7, stateHash an opaque fixture value, not " +
      "a real §28.2 hash), where step 8 (column F, payload-conditional rows applied) is receiptFreshness over head receipts the holder has " +
      "already verified (input.receipts, §26.7.3); the ok output names the family, sensitive, the F class (F, - or com) and opBinding; and " +
      "the §29.4 operation-level execute-once answers. Verifier 'home'/'work' is that box, 'com' is .com. Replay steps: run = submit, the " +
      "effect succeeds; run-fail = submit, the effect throws; start = submit, the effect never settles; crash-before-dispatch = the " +
      "reserved → running write fails (nothing runs); restart = holder restart (reserved → failed not-started, running → unknown); " +
      "fail-next-write = the next reservation write fails; ack = submit a server.op-ack, whose effect is the verifier's own " +
      "acknowledgeUnknownOp (its outcome is in `output.outcome` when given); submit = the step whose answer is the expect; `runs` = effects begun. All times " +
      "are against `now`.",
    now,
    statuses: ["already-done"],
    fixtures: { accountId: fixtures.accountId, servers, credentials: creds, head },
    cases,
  };
}
