// Generator of packages/protocol/test-vectors/revocation (pq-suites.md §33.1 R2, §30.7 O-11, §34.5; P28).
// Run: npx tsx scripts/q01-vectors.mjs --write revocation   (tsx: it imports the TypeScript sources)
// Pure list logic: the next `credentials` of a revoke / permissions / label `change`, the revocation report (what was
// delivered, what ends each copy, the rotation advice) and the servers whose unattended lease a credential re-deposits.
import { credentialEdit, permissionAllowed, RevocationError, revocationReport, revokedCredentials, unattendedRedeposits, widenedSecrets } from "../../packages/protocol/src/revocation.ts";

const hex = (b) => Buffer.from(b).toString("hex");

export async function generate({ fixtures: F, fx, now }) {
  const id = (n) => hex(fx(`${n}/cred-id`));
  const rh = (n) => hex(fx(`${n}/record-hash`));
  const home = hex(fx("server/home"));
  const work = hex(fx("server/work"));
  const PA = F.people.a;
  const PM = F.people.m;
  const entry = (n, kind, custody, permissions, extra = {}) => ({ id: id(n), kind, recordHash: rh(n), custody, permissions: [...permissions].sort(), ...extra });
  const creds = [
    entry("admin-phone", "phone", "hardware-wrapped", ["admin", "order:lifecycle", "restore-unlock", "unlock:*", "use:apps", "use:directory", "wallet"], { person: PA }),
    entry("admin-phone-2", "phone", "software", ["admin", "unlock:*"], { person: PA }),
    entry("member-phone", "phone", "hardware-wrapped", ["order:apps", "unlock:*", "use:apps", "use:calls", `lease:${home}`], { person: PM }),
    entry("browser", "browser", "software", ["order:apps", `unlock:${home}`, "use:apps", "use:directory", "wallet", `backup-open:${work}`], { person: PA }),
    entry("key-surface", "key-surface", "software", ["admin"], { person: PA }),
    entry("watch", "watch", "hardware-wrapped", ["unlock:*"], { person: PA }),
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const servers = [
    { serverId: home, unlockMode: "lease" },
    { serverId: work, unlockMode: "approve" },
  ].sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
  const cases = [];

  const edit = (name, op) => {
    try {
      const next = credentialEdit(creds, op);
      cases.push({ name, kind: "edit", input: { credentials: creds, edit: op }, expect: "ok", output: { credentials: next, revoked: revokedCredentials({ credentials: creds }, { credentials: next }) } });
    } catch (e) {
      if (!(e instanceof RevocationError)) throw e;
      cases.push({ name, kind: "edit", input: { credentials: creds, edit: op }, expect: e.code });
    }
  };
  edit("revoke-browser", { type: "revoke", credId: id("browser") });
  edit("revoke-admin-phone", { type: "revoke", credId: id("admin-phone") });
  edit("narrow-member-phone", { type: "permissions", credId: id("member-phone"), permissions: ["unlock:*", "order:apps", "unlock:*"] });
  edit("label-watch", { type: "label", credId: id("watch"), label: hex(fx("label/watch")) });
  edit("clear-label", { type: "label", credId: id("watch"), label: null });
  edit("unknown-target", { type: "revoke", credId: id("stranger") });
  edit("empty-permissions", { type: "permissions", credId: id("browser"), permissions: [] });
  edit("bad-permission", { type: "permissions", credId: id("browser"), permissions: ["root"] });
  edit("bad-label", { type: "label", credId: id("browser"), label: "Alice" });
  const lastAdmin = creds.filter((c) => c.id !== id("admin-phone-2") && c.id !== id("key-surface"));
  try {
    credentialEdit(lastAdmin, { type: "revoke", credId: id("admin-phone") });
    throw new Error("expected no-admin-left");
  } catch (e) {
    if (!(e instanceof RevocationError)) throw e;
    cases.push({ name: "revoke-last-admin", kind: "edit", input: { credentials: lastAdmin, edit: { type: "revoke", credId: id("admin-phone") } }, expect: e.code });
  }
  const demote = { type: "permissions", credId: id("admin-phone"), permissions: ["unlock:*"] };
  try {
    credentialEdit(lastAdmin, demote);
  } catch (e) {
    cases.push({ name: "demote-last-admin", kind: "edit", input: { credentials: lastAdmin, edit: demote }, expect: e.code });
  }

  // P28 follow-up: widening within the kind's limits, and what a widening newly delivers (§34.5).
  edit("widen-member-phone", { type: "permissions", credId: id("member-phone"), permissions: ["order:apps", "unlock:*", "use:apps", "use:calls", `lease:${home}`, "wallet", "use:vault"] });
  edit("revoke-self-member-phone", { type: "revoke", credId: id("member-phone") });
  const allowed = (name, kind, level, permission, servers = []) => {
    cases.push({ name, kind: "allowed", input: { kind, level, permission, servers }, expect: "ok", output: { allowed: permissionAllowed(kind, level, permission, servers) } });
  };
  allowed("allowed-admin-on-admin-phone", "phone", "admin", "admin");
  allowed("allowed-admin-on-member-phone", "phone", "member", "admin");
  allowed("allowed-admin-on-browser", "browser", "admin", "admin");
  allowed("allowed-restore-unlock-on-browser", "browser", "admin", "restore-unlock");
  allowed("allowed-wallet-on-browser", "browser", "admin", "wallet");
  allowed("allowed-use-on-watch", "watch", "admin", "use:apps");
  allowed("allowed-unlock-on-watch", "watch", "admin", `unlock:${home}`);
  allowed("allowed-admin-on-key-surface", "key-surface", "admin", "admin");
  allowed("allowed-share-unlock-covered", "share", null, `unlock:${home}`, [home]);
  allowed("allowed-share-unlock-uncovered", "share", null, `unlock:${work}`, [home]);
  allowed("allowed-share-unlock-star", "share", null, "unlock:*", [home]);
  allowed("allowed-share-order-apps", "share", null, "order:apps", [home]);
  allowed("allowed-share-wallet", "share", null, "wallet", [home]);
  allowed("allowed-bad-grammar", "phone", "admin", "unlock:everything");
  const widened = (name, kind, before, after) => {
    cases.push({ name, kind: "widened", input: { kind, before, after }, expect: "ok", output: { secrets: widenedSecrets(kind, before, after) } });
  };
  widened("widened-member-phone-to-admin", "phone", ["order:apps", "use:apps"], ["admin", "order:apps", "use:apps", "use:vault"]);
  widened("widened-browser-wallet", "browser", [`unlock:${home}`], [`unlock:${home}`, "wallet", "use:directory"]);
  widened("widened-narrowing", "browser", ["use:apps", "wallet"], ["use:apps"]);
  widened("widened-watch", "watch", [`unlock:${home}`], ["unlock:*"]);

  const report = (name, n, opts = {}) => {
    const c = creds.find((x) => x.id === id(n));
    const e = { kind: c.kind, custody: c.custody, permissions: c.permissions };
    cases.push({ name, kind: "report", input: { entry: e, compromise: opts.compromise === true }, expect: "ok", output: revocationReport(e, opts) });
  };
  report("report-admin-phone", "admin-phone");
  report("report-admin-phone-compromise", "admin-phone", { compromise: true });
  report("report-admin-phone-software", "admin-phone-2");
  report("report-key-surface", "key-surface");
  report("report-member-phone", "member-phone");
  report("report-browser", "browser");
  report("report-watch", "watch");
  const unlockOnly = { kind: "browser", custody: "software", permissions: [`unlock:${home}`] };
  cases.push({ name: "report-unlock-only-browser", kind: "report", input: { entry: unlockOnly, compromise: false }, expect: "ok", output: revocationReport(unlockOnly) });

  const redeposit = (name, n, body, at = now) => {
    cases.push({ name, kind: "redeposit", input: { body, credId: id(n), now: at }, expect: "ok", output: { servers: unattendedRedeposits(body, id(n), at) } });
  };
  redeposit("redeposit-member-phone", "member-phone", { servers, credentials: creds });
  redeposit("redeposit-no-lease-permission", "admin-phone", { servers, credentials: creds });
  redeposit("redeposit-approve-mode", "member-phone", { servers: servers.map((s) => ({ ...s, unlockMode: "approve" })), credentials: creds });
  redeposit("redeposit-expired", "member-phone", { servers, credentials: creds.map((c) => (c.id === id("member-phone") ? { ...c, expiresAt: now - 1 } : c)) });
  redeposit("redeposit-revoked", "member-phone", { servers, credentials: creds.filter((c) => c.id !== id("member-phone")) });

  return {
    set: "revocation",
    spec: "pq-suites.md §33.1, §30.7, §34.5",
    generator: "scripts/q01-vectors/revocation.mjs",
    about: "Revocation as a `change` (P28): the next credentials list of a revoke, permissions or label edit and the credentials it removes; what a revoked credential was delivered, what ends each copy and the UMK-rotation advice (O-1, re-review finding 7); the servers whose unattended lease a credential re-deposits (O-11); kind `allowed` (permissionAllowed: the §28.4 kind limits a widening stays within) and kind `widened` (widenedSecrets: the §34.5 secrets a permission change newly allows, which the approver delivers).",
    now,
    fixtures: { home, work, personA: PA, personM: PM },
    cases,
  };
}
