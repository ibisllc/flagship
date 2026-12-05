// Generator of packages/protocol/test-vectors/command-v1/vectors.json (pq-suites.md §29, P03).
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

  // The fixture credentials' records are P01's (test-vectors/credential), so every Q01 set shares one recordHash per
  // credential; credId and recordHash are recomputed here with node:crypto as an independent check.
  const p01 = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/credential/vectors.json"), "utf8")).fixtures.credentials;
  const creds = {};
  for (const n of CREDENTIALS) {
    const f = fixtures.credentials[n];
    const record = p01[n].record;
    const tag = Buffer.from("flagship/credential-record/v1");
    const id = hex(sha256(Buffer.from("flagship/credential-id/v1"), unhex(record.edPub), unhex(record.mldsaPub)).subarray(0, 16));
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
    entry("admin-phone", ["admin", "checkpoint", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-to:*", "unlock:*"]),
    entry("member-phone", ["order:apps", "order:members", `unlock:${HOME}`]),
    entry("browser", ["order:apps", "order:lifecycle", `unlock:${HOME}`]),
    // admin-phone-2: hardware-wrapped with uv "none", key-surface: software (neither may cancel a recovery, O-12).
    entry("admin-phone-2", ["admin", "checkpoint", "order:lifecycle"]),
    entry("key-surface", ["admin", "checkpoint"]),
    entry("watch", ["unlock:*"], { expiresAt: now - HOUR }),
    entry("share", ["order:apps", "order:lifecycle", "order:members", `unlock:${HOME}`], { servers: [HOME] }),
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const head = {
    body: { accountId: fixtures.accountId, version: 7, credentials: headCreds },
    stateHash: hex(fx("command-v1/head-7")),
  };
  const freshCheckpoint = [{ version: 7, stateHash: head.stateHash, issuedAt: now - HOUR }];

  const issuedAt = now - 60_000;
  const COMMIT_A = hex(fx("command-v1/commit-a").subarray(0, 20));
  const COMMIT_B = hex(fx("command-v1/commit-b").subarray(0, 20));
  const D32 = (l) => hex(fx(`command-v1/${l}`));
  const I16 = (l) => hex(fx(`command-v1/${l}`).subarray(0, 16));

  const base = (name, signer, op, serverId, payload, over = {}) => ({
    v: 1,
    op,
    accountId: fixtures.accountId,
    serverId,
    signer: creds[signer].id,
    authVersion: 7,
    stateHash: head.stateHash,
    payload,
    nonce: caseRandom(name).nonce,
    issuedAt,
    expiresAt: issuedAt + 300_000,
    ...over,
  });
  const sign = (cmd, as) => P.signCommand(cmd, unhex(creds[as].edSeed), unhex(creds[as].mldsaXi), { deterministic: true });
  const signed = (name, signer, op, serverId, payload, over = {}, as = signer) => sign(base(name, signer, op, serverId, payload, over), as);

  const update = { release: COMMIT_A, from: COMMIT_B, endorsementDigest: D32("endorsement") };
  const install = (l) => ({ ref: "notes", manifestDigest: D32(`manifest-${l}`), opId: I16(`op-${l}`) });

  const cases = [];
  const canonical = (name, cmd) => {
    const s = sign(cmd, Object.keys(creds).find((n) => creds[n].id === cmd.signer));
    cases.push({
      name,
      kind: "canonical",
      input: { command: cmd, signAs: Object.keys(creds).find((n) => creds[n].id === cmd.signer) },
      expect: "ok",
      output: { canonical: P.commandCanonical(cmd), payloadHash: P.payloadHash(cmd.payload), sig: s.sig, commandHash: P.commandHash(s) },
    });
  };
  canonical("canonical-server-update", base("canonical-server-update", "admin-phone", "server.update", HOME, update, { expiresAt: issuedAt + 7 * DAY }));
  canonical("canonical-account-server-order", base("canonical-account-server-order", "admin-phone", "server.order", "*", { order: [WORK, HOME] }, { expiresAt: issuedAt + DAY }));
  canonical("canonical-com-read-token", base("canonical-com-read-token", "browser", "com.read-token", "*", { scope: "account" }));
  canonical("canonical-app-env-set", base("canonical-app-env-set", "member-phone", "app.env", HOME, { ref: "notes", name: "GREETING", change: "set", valueHash: D32("value") }));

  const verify = (name, verifier, command, expect, extra = {}) => {
    const c = { name, kind: "verify", input: { verifier, command, checkpoints: extra.checkpoints ?? freshCheckpoint }, expect };
    const got = P.verifyCommand(command, ctxFor(verifier, extra.checkpoints ?? freshCheckpoint));
    if (got !== expect) throw new Error(`verify ${name}: got ${got}, want ${expect}`);
    if (expect === "ok") {
      const v = P.commandVerdict(command, ctxFor(verifier, extra.checkpoints ?? freshCheckpoint));
      c.output = { family: v.family, sensitive: v.sensitive, target: v.spec.target };
    }
    cases.push(c);
  };
  const records = Object.fromEntries(Object.values(creds).map((c) => [c.recordHash, { edPub: c.record.edPub, mldsaPub: c.record.mldsaPub, uv: c.record.uv }]));
  const adminIds = new Set(headCreds.filter((c) => c.permissions.includes("admin")).map((c) => c.id));
  const ctxFor = (verifier, checkpoints) => ({
    head,
    records,
    serverId: verifier === "com" ? null : servers[verifier].serverId,
    now,
    freshness: (cmd) => standInFreshness(head, adminIds, checkpoints, now, cmd),
  });

  // ok
  verify("ok-server-update-admin", "home", signed("ok-server-update-admin", "admin-phone", "server.update", HOME, update, { expiresAt: issuedAt + 7 * DAY }), "ok");
  verify("ok-admin-sensitive-no-checkpoint", "home", signed("ok-admin-sensitive-no-checkpoint", "admin-phone", "server.power", HOME, { action: "restart" }), "ok", { checkpoints: [] });
  verify("ok-app-install-member", "home", signed("ok-app-install-member", "member-phone", "app.install", HOME, install("a")), "ok");
  verify("ok-com-read-token-browser", "com", signed("ok-com-read-token-browser", "browser", "com.read-token", "*", { scope: "account" }), "ok");
  verify("ok-account-server-order", "home", signed("ok-account-server-order", "admin-phone", "server.order", "*", { order: [HOME, WORK] }, { expiresAt: issuedAt + DAY }), "ok");
  verify("ok-restore-admin-star", "home", signed("ok-restore-admin-star", "admin-phone", "server.restore", HOME, { archiveId: I16("archive"), archiveDigest: D32("archive"), opId: I16("op-restore") }), "ok");
  verify("ok-share-update-share", "home", signed("ok-share-update-share", "share", "share.update", HOME, update), "ok");
  verify("ok-unlock-wraps-read-member", "com", signed("ok-unlock-wraps-read-member", "member-phone", "com.unlock-wraps-read", "*", { server: HOME }), "ok");
  verify("ok-invite-member-rank", "com", signed("ok-invite-member-rank", "member-phone", "members.invite", "*", { ref: "notes", server: HOME, inviteId: I16("invite"), rank: "member", bundleDigest: D32("bundle") }), "ok");
  verify("ok-window-exactly-r", "home", signed("ok-window-exactly-r", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt + 600_000 }), "ok");
  // step 1
  verify("unknown-op", "home", signed("unknown-op", "admin-phone", "server.reboot", HOME, {}), "unsupported-version");
  verify("version-2", "home", { ...signed("version-2", "admin-phone", "server.power", HOME, { action: "restart" }), v: 2 }, "unsupported-version");
  // step 2
  verify("extra-payload-field", "home", signed("extra-payload-field", "admin-phone", "server.power", HOME, { action: "restart", force: true }), "bad-encoding");
  verify("missing-payload-field", "home", signed("missing-payload-field", "admin-phone", "server.backup-policy", HOME, { policy: "peer" }), "bad-encoding");
  {
    const c = signed("sig-cred-not-signer", "admin-phone", "server.power", HOME, { action: "restart" });
    verify("sig-cred-not-signer", "home", { ...c, sig: { ...c.sig, cred: creds["member-phone"].id } }, "bad-encoding");
  }
  verify("uppercase-nonce", "home", signed("uppercase-nonce", "admin-phone", "server.power", HOME, { action: "restart" }, { nonce: caseRandom("uppercase-nonce").nonce.toUpperCase() }), "bad-encoding");
  verify("unsorted-hosts", "home", signed("unsorted-hosts", "member-phone", "app.egress", HOME, { ref: "notes", allow: ["b.example.com", "a.example.com"], deny: [] }), "bad-encoding");
  verify("env-value-hash-on-unset", "home", signed("env-value-hash-on-unset", "member-phone", "app.env", HOME, { ref: "notes", name: "X", change: "unset", valueHash: D32("value") }), "bad-encoding");
  // step 3
  verify("wrong-account-box", "home", signed("wrong-account-box", "admin-phone", "server.power", HOME, { action: "restart" }, { accountId: hex(fx("other-account").subarray(0, 16)) }), "wrong-server");
  verify("wrong-account-com", "com", signed("wrong-account-com", "browser", "com.read-token", "*", { scope: "account" }, { accountId: hex(fx("other-account").subarray(0, 16)) }), "bad-encoding");
  // step 4
  verify("auth-version-below-head", "home", signed("auth-version-below-head", "admin-phone", "server.power", HOME, { action: "restart" }, { authVersion: 6 }), "signer-stale-state");
  verify("auth-version-above-head", "home", signed("auth-version-above-head", "admin-phone", "server.power", HOME, { action: "restart" }, { authVersion: 8 }), "auth-state-unknown");
  verify("same-version-other-hash", "home", signed("same-version-other-hash", "admin-phone", "server.power", HOME, { action: "restart" }, { stateHash: hex(fx("command-v1/fork")) }), "auth-state-fork");
  // step 5
  {
    const c = signed("missing-ed-half", "admin-phone", "server.power", HOME, { action: "restart" });
    const { ed: _drop, ...rest } = c.sig;
    verify("missing-ed-half", "home", { ...c, sig: rest }, "signature-missing");
    const d = signed("empty-mldsa-half", "admin-phone", "server.power", HOME, { action: "restart" });
    verify("empty-mldsa-half", "home", { ...d, sig: { ...d.sig, mldsa: "" } }, "signature-missing");
    const e = signed("no-sig", "admin-phone", "server.power", HOME, { action: "restart" });
    const { sig: _s, ...unsigned } = e;
    verify("no-sig", "home", unsigned, "signature-missing");
  }
  verify("revoked-signer", "home", signed("revoked-signer", "stranger", "server.power", HOME, { action: "restart" }), "signer-unknown");
  verify("never-enrolled-signer", "home", signed("never-enrolled-signer", "stranger", "app.uninstall", HOME, { ref: "notes" }), "signer-unknown");
  verify("expired-credential", "home", signed("expired-credential", "watch", "app.uninstall", HOME, { ref: "notes" }), "signer-unknown");
  {
    // Halves produced by another credential over its own M' for the same canonical bytes.
    const cmd = base("mixed-ed-half", "admin-phone", "server.power", HOME, { action: "restart" });
    const mine = sign(cmd, "admin-phone");
    const theirs = sign(cmd, "member-phone");
    verify("mixed-ed-half", "home", { ...mine, sig: { ...mine.sig, ed: theirs.sig.ed } }, "mixed-credential");
    const cmd2 = base("mixed-mldsa-half", "admin-phone", "server.power", HOME, { action: "restart" });
    const mine2 = sign(cmd2, "admin-phone");
    const theirs2 = sign(cmd2, "member-phone");
    verify("mixed-mldsa-half", "home", { ...mine2, sig: { ...mine2.sig, mldsa: theirs2.sig.mldsa } }, "mixed-credential");
    const cmd3 = base("both-halves-other-credential", "admin-phone", "server.power", HOME, { action: "restart" });
    const theirs3 = sign(cmd3, "member-phone");
    verify("both-halves-other-credential", "home", { ...cmd3, sig: { ...theirs3.sig, cred: creds["admin-phone"].id } }, "bad-signature");
    const cmd4 = base("ed-half-short", "admin-phone", "server.power", HOME, { action: "restart" });
    const s4 = sign(cmd4, "admin-phone");
    verify("ed-half-short", "home", { ...s4, sig: { ...s4.sig, ed: s4.sig.ed.slice(0, 126) } }, "bad-signature");
    const s5 = signed("tampered-payload", "member-phone", "app.uninstall", HOME, { ref: "notes" });
    verify("tampered-payload", "home", { ...s5, payload: { ref: "photos" } }, "bad-signature");
  }
  // step 6
  verify("member-sends-server-update", "home", signed("member-sends-server-update", "member-phone", "server.update", HOME, update, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("members-rank-by-order-members", "home", signed("members-rank-by-order-members", "member-phone", "members.rank", HOME, { ref: "notes", target: D32("target"), rank: "manager" }), "permission-denied");
  verify("invite-manager-by-order-members", "com", signed("invite-manager-by-order-members", "member-phone", "members.invite", "*", { ref: "notes", server: HOME, inviteId: I16("invite-2"), rank: "manager", bundleDigest: D32("bundle") }), "permission-denied");
  verify("share-on-uncovered-server", "work", signed("share-on-uncovered-server", "share", "share.update", WORK, update), "permission-denied");
  verify("share-update-by-own-credential", "home", signed("share-update-by-own-credential", "admin-phone", "share.update", HOME, update), "permission-denied");
  verify("unlock-wraps-read-other-server", "com", signed("unlock-wraps-read-other-server", "member-phone", "com.unlock-wraps-read", "*", { server: WORK }), "permission-denied");
  // share coverage and the ops a share never sends (§28.4, §29.5 "Share credentials")
  verify("ok-share-power-covered", "home", signed("ok-share-power-covered", "share", "server.power", HOME, { action: "restart" }), "ok");
  verify("ok-share-app-install-covered", "home", signed("ok-share-app-install-covered", "share", "app.install", HOME, install("s")), "ok");
  verify("share-decommission", "home", signed("share-decommission", "share", "server.decommission", HOME, { mode: "wipe-now" }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("share-migrate", "home", signed("share-migrate", "share", "server.migrate", HOME, { target: WORK, opId: I16("op-migrate") }, { expiresAt: issuedAt + DAY }), "permission-denied");
  verify("share-app-order-uncovered", "work", signed("share-app-order-uncovered", "share", "app.uninstall", WORK, { ref: "notes" }), "permission-denied");
  verify("share-server-order", "home", signed("share-server-order", "share", "server.order", "*", { order: [HOME] }, { expiresAt: issuedAt + DAY }), "permission-denied");
  // who may cancel a recovery (O-12)
  const cancel = { proposalHash: D32("proposal") };
  verify("ok-recovery-cancel-per-use-admin", "com", signed("ok-recovery-cancel-per-use-admin", "admin-phone", "recovery.cancel", "*", cancel), "ok");
  verify("recovery-cancel-uv-none-admin", "com", signed("recovery-cancel-uv-none-admin", "admin-phone-2", "recovery.cancel", "*", cancel), "permission-denied");
  verify("recovery-cancel-software-admin", "com", signed("recovery-cancel-software-admin", "key-surface", "recovery.cancel", "*", cancel), "permission-denied");
  verify("recovery-cancel-at-a-box", "home", signed("recovery-cancel-at-a-box", "admin-phone", "recovery.cancel", "*", cancel), "wrong-server");
  verify("recovery-cancel-window-d", "com", signed("recovery-cancel-window-d", "admin-phone", "recovery.cancel", "*", cancel, { expiresAt: issuedAt + DAY }), "bad-window");
  // step 7
  verify("wrong-server", "home", signed("wrong-server", "admin-phone", "server.power", WORK, { action: "restart" }), "wrong-server");
  verify("account-op-names-a-server", "home", signed("account-op-names-a-server", "admin-phone", "server.order", HOME, { order: [HOME] }, { expiresAt: issuedAt + DAY }), "bad-encoding");
  verify("com-op-at-the-box", "home", signed("com-op-at-the-box", "browser", "com.read-token", "*", { scope: "account" }), "wrong-server");
  // step 8
  verify("sensitive-stale-checkpoint", "home", signed("sensitive-stale-checkpoint", "browser", "server.power", HOME, { action: "restart" }), "auth-state-stale", {
    checkpoints: [{ version: 7, stateHash: head.stateHash, issuedAt: now - 25 * HOUR }],
  });
  verify("routine-ignores-stale-checkpoint", "home", signed("routine-ignores-stale-checkpoint", "browser", "app.uninstall", HOME, { ref: "notes" }), "ok", { checkpoints: [] });
  verify("sensitive-checkpoint-names-newer", "home", signed("sensitive-checkpoint-names-newer", "browser", "server.power", HOME, { action: "restart" }), "auth-state-unknown", {
    checkpoints: [{ version: 8, stateHash: hex(fx("command-v1/head-8")), issuedAt: now - HOUR }],
  });
  // step 9
  verify("future-issued-at", "home", signed("future-issued-at", "admin-phone", "server.power", HOME, { action: "restart" }, { issuedAt: now + 300_001, expiresAt: now + 400_000 }), "not-yet-valid");
  verify("window-too-long", "home", signed("window-too-long", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt + 600_001 }), "bad-window");
  verify("expires-before-issued", "home", signed("expires-before-issued", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { expiresAt: issuedAt }), "bad-window");
  verify("expired", "home", signed("expired", "member-phone", "app.uninstall", HOME, { ref: "notes" }, { issuedAt: now - 700_000, expiresAt: now - 100_001 }), "expired");

  // replay (stateful, §29.4): the expect is the answer to the last step.
  const replay = (name, steps, expect) => cases.push({ name, kind: "replay", input: { verifier: "home", checkpoints: freshCheckpoint, steps }, expect, ...(expect === "ok" ? { output: {} } : {}) });
  const a = signed("replay-a", "member-phone", "app.install", HOME, install("r"));
  const aOther = signed("replay-a-other", "member-phone", "app.install", HOME, install("r2"), { nonce: a.nonce });
  const aRetry = signed("replay-a-retry", "member-phone", "app.install", HOME, install("r"));
  replay("replay-identical-after-done", [{ do: "run", command: a }, { do: "submit", command: a }], "already-done");
  replay("replay-same-nonce-other-bytes", [{ do: "run", command: a }, { do: "submit", command: aOther }], "replayed");
  replay("replay-concurrent-identical", [{ do: "start", command: a }, { do: "submit", command: a }], "in-progress");
  replay("replay-crash-between-burn-and-execute", [{ do: "start", command: a }, { do: "restart" }, { do: "submit", command: a }], "outcome-unknown");
  replay("replay-new-nonce-same-op-id-after-done", [{ do: "run", command: a }, { do: "submit", command: aRetry }], "already-done");
  replay("replay-failed-burn", [{ do: "fail-next-burn" }, { do: "submit", command: a }], "nonce-store-failed");
  replay("replay-resend-after-failed-burn", [{ do: "fail-next-burn" }, { do: "submit", command: a }, { do: "submit", command: a }], "ok");
  replay("replay-new-nonce-same-op-id-while-running", [{ do: "start", command: a }, { do: "submit", command: aRetry }], "in-progress");

  return {
    set: "command-v1",
    spec: "pq-suites.md §29",
    generator: "scripts/q01-vectors/command-v1.mjs",
    about:
      "flagship/command/v1: canonical bytes, payloadHash, deterministic signatures (ML-DSA rnd = 0) and commandHash for one op of each target; " +
      "the §29.3 refusal order against a fixed head (version 7, stateHash an opaque fixture value, not a real §28.2 hash) with checkpoints the " +
      "holder has already verified (§28.7 rules over version, stateHash and issuedAt); and the §29.4 execute-once answers. Verifier 'home'/'work' " +
      "is that box, 'com' is .com. Replay steps: run = submit and finish, start = submit and leave running, restart = holder restart, submit = " +
      "the step whose answer is the expect.",
    now,
    fixtures: { accountId: fixtures.accountId, servers, credentials: creds, head },
    cases,
  };
}

function standInFreshness(head, adminIds, checkpoints, now, cmd) {
  let fresh = false;
  let newer = false;
  for (const c of checkpoints) {
    if (c.version < head.body.version || c.issuedAt > now + 300_000 || now - c.issuedAt > 86_400_000) continue;
    if (c.version === head.body.version) {
      if (c.stateHash === head.stateHash) fresh = true;
    } else newer = true;
  }
  if (newer) return "needs-fetch";
  if (fresh) return "fresh";
  if (adminIds.has(cmd.signer) && cmd.issuedAt <= now + 300_000 && now - cmd.issuedAt <= 86_400_000) return "fresh";
  return "auth-state-stale";
}
