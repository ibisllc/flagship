// Generator of packages/protocol/test-vectors/account-backup-v3 (pq-suites.md §31.1-§31.2; P23).
// Run: npx tsx scripts/q01-vectors.mjs --write account-backup-v3   (tsx: it imports the TypeScript sources)
// Readers: packages/protocol/tests/accountBackupV3Vectors.test.ts, apps/web/tests/webappAccountBackupV3.test.ts,
// Swift AccountBackupV3VectorTests, Kotlin AccountBackupV3VectorsTest, Rust flagship-crypto
// tests/account_backup_v3_vectors.rs. The UMK is the public dummy of §26.6.1 (0x51 × 32), never a real one.
import {
  DiskBackupError,
  accountBackupRecipient,
  deriveAccountBackupSeed,
  openDiskBackup,
  parseDiskBackup,
  sealDiskBackup,
} from "../../packages/protocol/src/accountBackupRecipient.ts";
import { hybridSigKeygen, pqKeyId } from "../../packages/protocol/src/pqHybrid.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = (x) => JSON.parse(JSON.stringify(x));

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof DiskBackupError) return e.code;
    throw e;
  }
}

export async function generate({ fixtures: F, now, caseRandom }) {
  const serverId = (n) => hex(pqKeyId(0x0002, hybridSigKeygen(unhex(F.servers[n].stkEdSeed), unhex(F.servers[n].stkMldsaXi)).publicKey));
  const home = serverId("home");
  const work = serverId("work");
  const umk = unhex(F.umk);
  const umk2 = unhex(F.umk2);
  const r1 = accountBackupRecipient(umk);
  const r2 = accountBackupRecipient(umk2);
  const P = F.servers.home.P;
  const cases = [];

  for (const [name, u, r] of [["recipient-umk", F.umk, r1], ["recipient-umk2", F.umk2, r2]]) {
    cases.push({
      name,
      kind: "recipient",
      input: { umk: u },
      expect: "ok",
      output: { seed: hex(deriveAccountBackupSeed(unhex(u))), keyId: r.keyId, xwingPub: r.xwingPub },
    });
  }

  const sealArgs = (c, over = {}) => ({
    recipient: r1,
    accountId: F.accountId,
    serverId: home,
    umkEpoch: 1,
    issuedAt: now,
    passphrase: unhex(P),
    eseed: unhex(caseRandom(c).eseed),
    ...over,
  });
  const sealIn = (c, a) => ({
    recipient: a.recipient,
    accountId: a.accountId,
    serverId: a.serverId,
    umkEpoch: a.umkEpoch,
    issuedAt: a.issuedAt,
    passphrase: hex(a.passphrase),
    eseed: hex(a.eseed),
  });

  const sealed = sealDiskBackup(sealArgs("seal-home"));
  cases.push({ name: "seal-home", kind: "seal", input: sealIn("seal-home", sealArgs("seal-home")), expect: "ok", output: { wire: sealed } });
  const sealedWork = sealDiskBackup(sealArgs("seal-work", { serverId: work }));
  cases.push({ name: "seal-work", kind: "seal", input: sealIn("seal-work", sealArgs("seal-work", { serverId: work })), expect: "ok", output: { wire: sealedWork } });
  const sealed2 = sealDiskBackup(sealArgs("seal-umk2", { recipient: r2, umkEpoch: 2 }));
  cases.push({ name: "seal-umk2", kind: "seal", input: sealIn("seal-umk2", sealArgs("seal-umk2", { recipient: r2, umkEpoch: 2 })), expect: "ok", output: { wire: sealed2 } });

  // A relay that swaps the recipient key but keeps the id (or the reverse) is caught before sealing.
  const swapped = { keyId: r1.keyId, xwingPub: r2.xwingPub };
  cases.push({ name: "seal-recipient-id-mismatch", kind: "seal", input: sealIn("x", sealArgs("x", { recipient: swapped })), expect: code(() => sealDiskBackup(sealArgs("x", { recipient: swapped }))) });
  const shortP = sealArgs("y", { passphrase: unhex(P).subarray(0, 32) });
  cases.push({ name: "seal-short-passphrase", kind: "seal", input: sealIn("y", shortP), expect: code(() => sealDiskBackup(shortP)) });

  const open = (name, u, wire, expect, want) => {
    const got = code(() => openDiskBackup({ umk: unhex(u), wire, expect }));
    if (got !== want) throw new Error(`open ${name}: got ${got}, want ${want}`);
    const c = { name, kind: "open", input: { umk: u, wire, expect }, expect: want };
    if (want === "ok") c.output = { passphrase: hex(openDiskBackup({ umk: unhex(u), wire, expect })) };
    cases.push(c);
  };
  const at = (serverId, accountId = F.accountId) => ({ accountId, serverId });
  open("open-home", F.umk, sealed, at(home), "ok");
  open("open-umk2", F.umk2, sealed2, at(home), "ok");
  // AT-9: the copy of another server is refused, whatever the wire claims.
  open("open-wrong-server", F.umk, sealedWork, at(home), "wrong-server");
  open("open-relabelled-server", F.umk, { ...clone(sealedWork), serverId: home }, at(home), "bad-encoding");
  open("open-wrong-account", F.umk, sealed, at(home, "00".repeat(16)), "decrypt-failed");
  open("open-old-umk", F.umk, sealed2, at(home), "decrypt-failed");
  {
    const t = clone(sealed);
    t.sealed = t.sealed.slice(0, -2) + (t.sealed.endsWith("00") ? "01" : "00");
    open("open-tampered", F.umk, t, at(home), "decrypt-failed");
  }
  open("open-version-2", F.umk, { ...clone(sealed), v: 2 }, at(home), "unsupported-version");
  open("open-extra-field", F.umk, { ...clone(sealed), form: "hybrid" }, at(home), "bad-encoding");
  open("open-issued-at-mismatch", F.umk, { ...clone(sealed), issuedAt: now + 1 }, at(home), "bad-encoding");
  open("open-umk-epoch-zero", F.umk, { ...clone(sealed), umkEpoch: 0 }, at(home), "bad-encoding");

  return {
    set: "account-backup-v3",
    spec: "pq-suites.md §31.1-§31.2",
    generator: "scripts/q01-vectors/account-backup-v3.mjs",
    about:
      "The account backup recipient from the public dummy UMK (HKDF-Extract with 32 zero bytes, Expand with " +
      "flagship/disk-backup/x-wing/v1, X-Wing draft-11 KeyGen) and the disk-key backup flagship/disk-backup/v3: seal " +
      "with fixed randomness, open, and the refusals (another server, another account, an old UMK, a swapped " +
      "recipient, a tampered or relabelled copy, another version).",
    now,
    fixtures: { umk: F.umk, umk2: F.umk2, accountId: F.accountId, servers: { home, work }, passphrase: P },
    cases,
  };
}
