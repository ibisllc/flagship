// Generator of packages/protocol/test-vectors/disk-backup-manifest (pq-suites.md §31.2 R2, re-review finding 4; P23).
// Run: npx tsx scripts/q01-vectors.mjs --write disk-backup-manifest
// Readers: packages/protocol/tests/diskBackupManifestVectors.test.ts, apps/web/tests/webappDiskBackupManifest.test.ts,
// Swift DiskBackupManifestVectorTests, Kotlin DiskBackupManifestVectorsTest, Rust flagship-crypto
// tests/disk_backup_manifest_vectors.rs. Heads are the auth-state fixture chain's g1 (umkEpoch 1) and ur (umkEpoch 2);
// the backups are account-backup-v3's seal cases; the UMKs are the public dummies of §26.6.1.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DiskBackupError } from "../../packages/protocol/src/accountBackupRecipient.ts";
import {
  diskBackupManifestFields,
  diskBackupManifestStatement,
  diskBackupPCommit,
  openVerifiedDiskBackup,
  signDiskBackupManifest,
  verifyDiskBackupCopy,
} from "../../packages/protocol/src/diskBackupManifest.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const ROOT = new URL("../..", import.meta.url).pathname;
const readSet = (s) => JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors", s, "vectors.json"), "utf8"));

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof DiskBackupError) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, now }) {
  const AB = readSet("account-backup-v3");
  const AS = readSet("auth-state");
  const head1 = AS.fixtures.hops.g1.body;
  const head2 = AS.fixtures.hops.ur.body;
  const sealCase = (n) => AB.cases.find((c) => c.name === n).output.wire;
  const home = AB.fixtures.servers.home;
  const work = AB.fixtures.servers.work;
  const P = unhex(AB.fixtures.passphrase);
  const stk = (n) => new Uint8Array([...unhex(F.servers[n].stkEdSeed), ...unhex(F.servers[n].stkMldsaXi)]);
  const backup = sealCase("seal-home");
  const backupWork = sealCase("seal-work");
  const backup2 = sealCase("seal-umk2");
  const cases = [];

  // pCommit: the box's commitment to P at a generation.
  for (const gen of [1, 2, 9007199254740991]) {
    cases.push({ name: `pcommit-gen-${gen}`, kind: "pcommit", input: { serverId: home, keyslotGen: gen, passphrase: hex(P) }, expect: "ok", output: { pCommit: diskBackupPCommit(home, gen, P) } });
  }

  const sign = (b, gen, server, issuedAt = now) => signDiskBackupManifest(diskBackupManifestFields(b, gen, P, issuedAt), stk(server), { deterministic: true });
  const m1 = sign(backup, 1, "home");
  const m3 = sign(backup, 3, "home");
  const mWork = sign(backupWork, 1, "work");
  const m2 = sign(backup2, 4, "home");
  for (const [name, b, m, gen] of [["sign-home-gen1", backup, m1, 1], ["sign-home-gen3", backup, m3, 3], ["sign-work-gen1", backupWork, mWork, 1], ["sign-home-umk2-gen4", backup2, m2, 4]]) {
    const server = b.serverId === home ? "home" : "work";
    cases.push({
      name,
      kind: "sign",
      input: { backup: b, keyslotGen: gen, passphrase: hex(P), issuedAt: now, stkEdSeed: F.servers[server].stkEdSeed, stkMldsaXi: F.servers[server].stkMldsaXi },
      expect: "ok",
      output: { statement: Buffer.from(diskBackupManifestStatement(m)).toString("utf8"), manifest: m },
    });
  }

  const verify = (name, head, b, m, expect, want, umk) => {
    const args = { head, backup: b, manifest: m, expect };
    const got = umk ? code(() => openVerifiedDiskBackup({ ...args, umk: unhex(umk) })) : code(() => verifyDiskBackupCopy(args));
    if (got !== want) throw new Error(`verify ${name}: got ${got}, want ${want}`);
    const c = { name, kind: umk ? "open" : "verify", input: { head, backup: b, manifest: m, expect, ...(umk ? { umk } : {}) }, expect: want };
    if (want === "ok") {
      c.output = umk
        ? { passphrase: hex(openVerifiedDiskBackup({ ...args, umk: unhex(umk) }).passphrase), keyslotGen: m.keyslotGen }
        : { keyslotGen: m.keyslotGen };
    }
    cases.push(c);
  };
  const at = (serverId, minKeyslotGen) => ({ accountId: F.accountId, serverId, ...(minKeyslotGen ? { minKeyslotGen } : {}) });

  verify("verify-home", head1, backup, m1, at(home), "ok");
  verify("verify-home-at-evidence", head1, backup, m3, at(home, 3), "ok");
  verify("open-home", head1, backup, m1, at(home), "ok", F.umk);
  verify("open-umk2", head2, backup2, m2, at(home, 4), "ok", F.umk2);
  // An older generation than the verifier has evidence of (.com withheld the newer one).
  verify("verify-older-generation", head1, backup, m1, at(home, 2), "backup-generation");
  // Signed by another server's STK (a relay or another box minting a manifest for home's copy).
  verify("verify-signed-by-work", head1, backup, { ...sign(backup, 1, "work") }, at(home), "bad-signature");
  // work's own copy presented for home.
  verify("verify-other-server", head1, backupWork, mWork, at(home), "bad-signature");
  // A server the head does not list.
  verify("verify-server-not-in-head", { ...clone(head1), servers: head1.servers.filter((s) => s.serverId !== home) }, backup, m1, at(home), "wrong-server");
  verify("verify-other-account", head1, backup, m1, { ...at(home), accountId: "00".repeat(16) }, "wrong-server");
  // The manifest names a ciphertext that is not the one served.
  verify("verify-other-ciphertext", head2, backup2, m1, at(home), "bad-encoding");
  // A manifest for epoch 1 against a head at epoch 2 (the recipient moved).
  verify("verify-stale-epoch", head2, backup, m1, at(home), "bad-encoding");
  {
    const t = clone(m1);
    t.keyslotGen = 2;
    verify("verify-tampered-generation", head1, backup, t, at(home), "bad-signature");
  }
  {
    const t = clone(m1);
    t.sig = t.sig.slice(0, -2) + (t.sig.endsWith("00") ? "01" : "00");
    verify("verify-tampered-signature", head1, backup, t, at(home), "bad-signature");
  }
  verify("verify-version-2", head1, backup, { ...clone(m1), v: 2 }, at(home), "unsupported-version");
  verify("verify-extra-field", head1, backup, { ...clone(m1), note: "x" }, at(home), "bad-encoding");
  verify("verify-generation-zero", head1, backup, { ...clone(m1), keyslotGen: 0 }, at(home), "bad-encoding");
  {
    // The box committed to another passphrase than the one it sealed: opening succeeds, the commitment does not.
    const other = new Uint8Array(64).fill(0x77);
    const f = { ...diskBackupManifestFields(backup, 1, P, now), pCommit: diskBackupPCommit(home, 1, other) };
    verify("open-pcommit-mismatch", head1, backup, signDiskBackupManifest(f, stk("home"), { deterministic: true }), at(home), "decrypt-failed", F.umk);
  }

  return {
    set: "disk-backup-manifest",
    spec: "pq-suites.md §31.2 (R2)",
    generator: "scripts/q01-vectors/disk-backup-manifest.mjs",
    about:
      "The box-signed disk-backup manifest flagship/disk-backup-manifest/v1 over account-backup-v3's copies: pCommit, " +
      "the statement and its STK hybrid signature (deterministic ML-DSA), verification under the STK the effective head " +
      "lists, the expected generation, opening with the UMK and checking pCommit, and the refusals.",
    now,
    fixtures: { accountId: F.accountId, umk: F.umk, umk2: F.umk2, servers: { home, work }, passphrase: hex(P) },
    cases,
  };
}
