#!/usr/bin/env node
// Q01 test-vector registry (docs/architecture-v2/pq-suites.md §26.6). Every Q01 package extends it:
//   node scripts/q01-vectors.mjs --list            sets, spec sections, owners, whether each exists yet
//   node scripts/q01-vectors.mjs --check           validate every existing set's common shape and refusal codes
//   node scripts/q01-vectors.mjs --fixtures        print the fixture seeds of §26.6.1 (hex)
//   npx tsx scripts/q01-vectors.mjs --write <set>  run scripts/q01-vectors/<set>.mjs (added by the owning package;
//                                                 tsx because generators import the TypeScript sources)
// A generator module exports `async function generate({ fixtures, fx, now })` returning the full vectors object; the
// registry puts every object's keys in canonical order before writing (§26.6), so generators never sort by hand.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const VECTORS = join(ROOT, "packages/protocol/test-vectors");
export const NOW = 1790000000000;

export const SETS = [
  { set: "credential", spec: "§27", owner: "P01" },
  { set: "auth-state", spec: "§28", owner: "P02" },
  { set: "command-v1", spec: "§29", owner: "P03" },
  { set: "disk-unlock-wrap", spec: "§30.1-§30.2", owner: "P17" },
  { set: "boot-unlock-v3", spec: "§30.3-§30.9", owner: "P18" },
  { set: "account-backup-v3", spec: "§31.1-§31.2", owner: "P23" },
  { set: "disk-backup-manifest", spec: "§31.2 (R2)", owner: "P23" },
  { set: "server-backup-v3", spec: "§31.3-§31.4", owner: "P24" },
  { set: "recovery-record-v4", spec: "§32", owner: "P12" },
  { set: "umk-migration", spec: "§33.3", owner: "P27" },
  { set: "qr-pipe-v3", spec: "§34.1-§34.3", owner: "P06" },
  { set: "enrolment-v3", spec: "§34.4", owner: "P06" },
  { set: "sub-roots", spec: "§26.3", owner: "P15" },
  { set: "share-credential", spec: "§27-§28", owner: "P22" },
  { set: "head-receipt", spec: "§26.7", owner: "P46" },
  { set: "revocation", spec: "§33.1", owner: "P28" },
  { set: "unlock-mode", spec: "§28.13", owner: "P29c" },
];

// pq-suites.md §26.5, plus the primitive codes of §4-§5 that Q01 cases may expect.
export const REFUSALS = new Set([
  "unsupported-version", "bad-encoding", "bad-public-key", "signature-missing", "bad-signature", "mixed-credential",
  "signer-unknown", "permission-denied", "pop-bad-signature", "kem-confirm-failed", "custody-below-policy",
  "auth-state-rollback", "auth-state-fork", "auth-state-chain", "auth-state-signers", "auth-state-scope",
  "no-admin-left", "auth-state-stale", "auth-state-unknown", "recovery-pending", "recovery-not-pending",
  "recovery-effective", "wrong-server", "signer-stale-state", "not-yet-valid", "expired", "bad-window", "replayed",
  "in-progress", "outcome-unknown", "unlock-below-floor", "slot-unavailable", "nonce-mismatch", "reply-key-mismatch",
  "share-gen-mismatch", "qr-commit-mismatch", "decrypt-failed", "recovery-not-cancellable", "nonce-store-failed",
  "enrol-mismatch",
  // R2 (§26.5): head receipts, compare-and-set, the effective head, recovery factors, operation reservation, boot.
  "receipt-bad", "equivocation", "auth-state-conflict", "authority-pending", "recovery-retired", "recovery-late",
  "factors-required", "op-conflict", "op-expired", "projection-mismatch", "lease-exhausted", "request-claimed",
  "backup-generation",
  // R2 P06R (§34.3): the QR session ended (aborted by either side, a failed frame, a second attempt, a spent counter).
  "session-closed",
  // R2 P12R (§32.1): a recovery record or UMK seal that does not derive to what the effective head names.
  "recovery-mismatch",
  // R2 P27 (§33.2-§33.3): a delivered UMK that does not derive to the committed state, a delivery for another holder or
  // signer, a reader that is no UMK holder in its effective head, a journal step out of order.
  "umk-mismatch", "delivery-mismatch", "not-a-holder", "migration-step",
  // R2 P24 (§31.3-§31.4): server backups v3: a backup of another account or archive, a device not granted this backup, a
  // wrong passcode, a damaged file, a restore envelope that is not the one the command named.
  "wrong-account", "wrong-archive", "no-wrap", "locked", "damaged", "restore-mismatch",
]);
// R2 (§26.6 "Result schema"): `ok` is the one shared outcome; a set lists its own non-error statuses (`needs-fetch`,
// `already-done`, …) in a top-level `statuses` array.
const OUTCOMES = new Set(["ok"]);

const CREDENTIALS = ["admin-phone", "admin-phone-2", "member-phone", "browser", "key-surface", "watch", "share", "stranger"];
const SERVERS = ["home", "work"];

/** fx(label) = SHA-256("flagship/q01-fixture/v1|" + label), §26.6.1. */
export function fx(label) {
  return createHash("sha256").update(`flagship/q01-fixture/v1|${label}`).digest();
}

export function fixtures() {
  const hex = (b) => Buffer.from(b).toString("hex");
  const out = {
    umk: "51".repeat(32),
    umk2: "52".repeat(32),
    accountId: hex(fx("account").subarray(0, 16)),
    credentials: {},
    recoveryAuthorities: {},
    people: {},
    servers: {},
  };
  for (const n of CREDENTIALS) {
    out.credentials[n] = {
      edSeed: hex(fx(`${n}/ed`)),
      mldsaXi: hex(fx(`${n}/mldsa`)),
      kemUnlockSeed: hex(fx(`${n}/kem-unlock`)),
      kemBackupSeed: hex(fx(`${n}/kem-backup`)),
    };
  }
  // R2 (§28.1, §32.1): each admin person's factor set also has an escrow KEM key and a record digest.
  for (const n of ["ra", "ra2", "ra3"]) {
    out.recoveryAuthorities[n] = {
      edSeed: hex(fx(`${n}/ed`)),
      mldsaXi: hex(fx(`${n}/mldsa`)),
      escrowKemSeed: hex(fx(`${n}/escrow-kem`)),
      escrowDigest: hex(fx(`${n}/escrow-digest`)),
    };
  }
  // R2 (§28.1): people are random 16-byte ids; "a" and "b" are admin people, "m" a member.
  for (const n of ["a", "b", "m"]) out.people[n] = hex(fx(`person/${n}`).subarray(0, 16));
  for (const s of SERVERS) {
    out.servers[s] = {
      stkEdSeed: hex(fx(`${s}/stk-ed`)),
      stkMldsaXi: hex(fx(`${s}/stk-mldsa`)),
      bootEdSeed: hex(fx(`${s}/boot-ed`)),
      bootMldsaXi: hex(fx(`${s}/boot-mldsa`)),
      boxKemSeed: hex(fx(`${s}/box-kem`)),
      leaseKemSeed: hex(fx(`${s}/lease-kem`)),
      replyKemSeed: hex(fx(`${s}/reply-kem`)),
      kBoot: hex(fx(`${s}/k-boot`)) + hex(fx(`${s}/k-boot-2`)),
      P: hex(fx(`${s}/P`)) + hex(fx(`${s}/P-2`)),
    };
  }
  return out;
}

/** Per-case derived randomness (§26.6.1). */
export function caseRandom(caseName) {
  return {
    eseed: Buffer.concat([fx(`${caseName}/eseed`), fx(`${caseName}/eseed-2`)]).toString("hex"),
    nonce: fx(`${caseName}/nonce`).subarray(0, 16).toString("hex"),
    challenge: fx(`${caseName}/challenge`).toString("hex"),
  };
}

export function checkSet(name, v) {
  const errs = [];
  const want = SETS.find((s) => s.set === name);
  if (v.set !== name) errs.push(`set is ${JSON.stringify(v.set)}, want ${name}`);
  if (typeof v.spec !== "string" || !v.spec.startsWith("pq-suites.md §")) errs.push("spec must name a pq-suites.md section");
  if (v.generator !== `scripts/q01-vectors/${name}.mjs`) errs.push(`generator must be scripts/q01-vectors/${name}.mjs`);
  if (typeof v.about !== "string" || !v.about) errs.push("about missing");
  if (v.now !== NOW) errs.push(`now must be ${NOW}`);
  if (!v.fixtures || typeof v.fixtures !== "object") errs.push("fixtures missing");
  if (!Array.isArray(v.cases) || v.cases.length === 0) errs.push("cases missing or empty");
  if (v.statuses !== undefined && (!Array.isArray(v.statuses) || v.statuses.some((x) => typeof x !== "string" || x === "ok" || REFUSALS.has(x)))) {
    errs.push("statuses must be an array of non-error status names (not ok, not a refusal code)");
  }
  const statuses = new Set(v.statuses ?? []);
  const seen = new Set();
  for (const [i, c] of (v.cases ?? []).entries()) {
    if (typeof c.name !== "string" || !c.name) errs.push(`case ${i}: name missing`);
    else if (seen.has(c.name)) errs.push(`case ${i}: duplicate name ${c.name}`);
    seen.add(c.name);
    if (typeof c.kind !== "string" || !c.kind) errs.push(`case ${c.name ?? i}: kind missing`);
    if (!c.input || typeof c.input !== "object") errs.push(`case ${c.name ?? i}: input missing`);
    if (!OUTCOMES.has(c.expect) && !REFUSALS.has(c.expect) && !statuses.has(c.expect)) {
      errs.push(`case ${c.name ?? i}: expect ${JSON.stringify(c.expect)} is not ok, a §26.5 code or one of the set's statuses`);
    }
    if (c.expect === "ok" && c.output === undefined) errs.push(`case ${c.name ?? i}: ok case without output`);
    if (statuses.has(c.expect) && c.output === undefined) errs.push(`case ${c.name ?? i}: status case without output`);
    if (REFUSALS.has(c.expect) && c.output !== undefined) errs.push(`case ${c.name ?? i}: refusal case carries output`);
  }
  if (!want) errs.push("not in the registry");
  return errs;
}

/** §26.2 canonical key order (UTF-16 code units, as `canonicalJson`) for every object, recursively. */
export function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  return v;
}

function pathOf(set) {
  return join(VECTORS, set, "vectors.json");
}

async function main(argv) {
  const [cmd, arg] = argv;
  if (cmd === "--list" || cmd === undefined) {
    for (const s of SETS) console.log(`${s.set.padEnd(20)} ${s.spec.padEnd(13)} ${s.owner}  ${existsSync(pathOf(s.set)) ? "present" : "not yet"}`);
    return 0;
  }
  if (cmd === "--fixtures") {
    console.log(JSON.stringify({ now: NOW, ...fixtures() }, null, 2));
    return 0;
  }
  if (cmd === "--check") {
    let bad = 0;
    for (const s of SETS) {
      if (!existsSync(pathOf(s.set))) continue;
      const errs = checkSet(s.set, JSON.parse(readFileSync(pathOf(s.set), "utf8")));
      for (const e of errs) console.error(`${s.set}: ${e}`);
      bad += errs.length;
    }
    if (!bad) console.log("q01 vectors: every present set has the common shape");
    return bad ? 1 : 0;
  }
  if (cmd === "--write") {
    if (!SETS.some((s) => s.set === arg)) throw new Error(`unknown set ${arg}`);
    const gen = join(ROOT, "scripts/q01-vectors", `${arg}.mjs`);
    if (!existsSync(gen)) {
      console.error(`no generator yet: ${gen} (added by ${SETS.find((s) => s.set === arg).owner})`);
      return 1;
    }
    const v = sortKeys(await (await import(pathToFileURL(gen).href)).generate({ fixtures: fixtures(), fx, now: NOW, caseRandom }));
    const errs = checkSet(arg, v);
    if (errs.length) throw new Error(errs.join("\n"));
    mkdirSync(dirname(pathOf(arg)), { recursive: true });
    writeFileSync(pathOf(arg), JSON.stringify(v, null, 2) + "\n");
    console.log(`wrote ${pathOf(arg)}`);
    return 0;
  }
  console.error("usage: q01-vectors.mjs --list | --check | --fixtures | --write <set>");
  return 2;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error(e.message ?? e); process.exit(1); });
}
