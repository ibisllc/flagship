#!/usr/bin/env node
// gym-ca-pq — the GYM CA's ML-DSA half, so the gym Worker issues hybrid crowns and feature-rights documents the way
// production does after `node scripts/rotate-and-endorse-ca.mjs --pq` (caKeyPq.ts, 0.5 runbook §10 B3).
//
// Production: the ca-track holder (YubiKey Ed25519 + the release ML-DSA-65 key, pinned in CA_LEASE_PQ_PIN) signs each
// CA lease's hybrid companion and a `flagship/ca-key-pq/v1` statement naming the CA's hybrid key; the CA's ML-DSA seed
// is the Worker secret FLAGSHIP_CA_MLDSA_SEED_HEX. The gym mirrors it with gym keys only:
//
//   holder  = the gym key K (gymTrustMaterial.ts: the gym's ca-track authority, public, committed on the gym branch)
//             + the ML-DSA seed of the gym's PQ release key (~/.config/flagship/gym-release-pq-key.json)
//   CA      = K (the gym Worker's FLAGSHIP_CA_PRIV_HEX) + its own ML-DSA seed (~/.config/flagship/gym-ca-pq-key.json)
//
// and writes, in a gym worktree: the holder's ca-track binding (.maintainers/ca-pq/bindings), the companion of the gym's
// live lease (.maintainers/ca-pq/endorsements; the gym lease is not listed as signed before the cut-over, so the gym
// exercises the companion path), the CA statement (.maintainers/ca-pq/ca-keys/<K>.json), the Worker bundle, and
// CA_LEASE_PQ_PIN naming the holder in caLeasePq.ts and its webapp, Swift and Kotlin mirrors. Existing material that
// still verifies against the key files is kept, so a second run changes nothing (no new commit, no new box artifact).
// Production pins and secrets are never read or written: this only ever touches the worktree it is given.
//
//   node scripts/gym-ca-pq.mjs init                         make the CA ML-DSA seed (once); prints the CA hybrid key id
//   node scripts/gym-ca-pq.mjs ensure --worktree <gym wt>   write what is missing or stale; prints "unchanged" or "changed"
//   node scripts/gym-ca-pq.mjs check --worktree <gym wt>    fails unless the worktree's pin, binding, lease companion and
//        statement verify, and a feature-rights document the Worker would sign with these seeds verifies at a gym box
//   node scripts/gym-ca-pq.mjs seed-hex                     the CA ML-DSA seed, for `wrangler secret put` (gym only)
//   node scripts/gym-ca-pq.mjs receipt-secret-hex           the gym head-receipt key (HEAD_RECEIPT_KEY), derived from
//        the gym CA seed
//
// The receipt key's certificate (under the gym holder, 90 days from an hour ago) is written by `ensure` into the
// worktree's release/head-receipt-keys.json, where production keeps its own: gym boxes read it from their checkout and
// the gym Worker serves it, so they adopt account history (a server's join, §28.12) under head receipts. It is rewritten
// only when missing, for another key, or within 20 days of its end. (A Worker secret cannot hold it: 15 kB against
// Cloudflare's 5.1 kB limit.)
//
// Env: GYM_CA_PQ_KEY_FILE (default ~/.config/flagship/gym-ca-pq-key.json), GYM_PQ_RELEASE_KEY_FILE (gym-pq-release-key.mjs).
// Exit codes: 0 ok, 1 error or failed check, 2 usage.

import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import * as p from "@flagship/protocol";
import { UsageError, signSubjectBinding, writeCaPqBundle } from "./pq-release-key.mjs";
import { readKey as readReleaseKey } from "./gym-pq-release-key.mjs";

export const DEFAULT_CA_KEY_FILE = process.env.GYM_CA_PQ_KEY_FILE || path.join(os.homedir(), ".config", "flagship", "gym-ca-pq-key.json");
const FORMAT = "flagship-gym-ca-pq-key/v1";
/** K: the gym's public throwaway ca-track key and CA key (gymTrustMaterial.ts on the gym branch). Never production. */
export const GYM_K_SEED_HEX = "6779796d7472757374746573746b6579676d7472757374746573746b65793030";
export const GYM_LIVE_LEASE_FILE = ".maintainers/ca-endorsements/gym-live.json";
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));

export function gymK() {
  const seed = unhex(GYM_K_SEED_HEX);
  return { seed, pubHex: hex(ed25519.getPublicKey(seed)), sign: async (m) => ed25519.sign(m, seed) };
}

/** The worktree must be a gym tree: its K must be ours, or we refuse to write anything (production has no K). */
export function assertGymWorktree(wt) {
  const f = path.join(wt, "packages", "control-plane", "src", "gymTrustMaterial.ts");
  if (!fs.existsSync(f)) throw new UsageError(`${wt} is not a gym worktree (no gymTrustMaterial.ts): refusing`);
  const m = /GYM_K_PUB\s*=\s*"([0-9a-f]{64})"/.exec(fs.readFileSync(f, "utf8"));
  if (!m || m[1] !== gymK().pubHex) throw new Error(`${f} names another K than this tool's: refusing`);
  const lease = JSON.parse(fs.readFileSync(path.join(wt, GYM_LIVE_LEASE_FILE), "utf8"));
  if (lease.signedBy !== gymK().pubHex || lease.caPubkey !== gymK().pubHex) throw new Error(`${GYM_LIVE_LEASE_FILE} is not K's lease for K`);
  return lease;
}

export function readCaKey(keyFile = DEFAULT_CA_KEY_FILE) {
  if (!fs.existsSync(keyFile)) throw new UsageError(`no gym CA PQ key at ${keyFile} (run: node scripts/gym-ca-pq.mjs init)`);
  const k = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  if (k.format !== FORMAT || !/^[0-9a-f]{64}$/.test(k.mldsaSeedHex ?? "")) throw new Error(`${keyFile} is not a gym CA PQ key`);
  const mldsaPubHex = hex(p.mldsa65PublicKey(unhex(k.mldsaSeedHex)));
  if (k.caEd25519PubHex !== gymK().pubHex || k.mldsaPubHex !== mldsaPubHex) throw new Error(`${keyFile} does not match its own seed or K`);
  return { ...k, mldsaPubHex, keyId: p.caKeyIdOf({ ed25519PubHex: k.caEd25519PubHex, mldsaPubHex }) };
}

export function cmdInit({ keyFile = DEFAULT_CA_KEY_FILE } = {}, out = console.log) {
  if (fs.existsSync(keyFile)) {
    const k = readCaKey(keyFile);
    out(k.keyId);
    return k;
  }
  const seed = new Uint8Array(randomBytes(32));
  const k = {
    format: FORMAT,
    about: "GYM ONLY: the ML-DSA-65 half of the gym CA key K (scripts/gym-ca-pq.mjs); the gym Worker's FLAGSHIP_CA_MLDSA_SEED_HEX. Never production.",
    caEd25519PubHex: gymK().pubHex,
    mldsaSeedHex: hex(seed),
    mldsaPubHex: hex(p.mldsa65PublicKey(seed)),
    createdAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(keyFile), { recursive: true, mode: 0o700 });
  fs.writeFileSync(keyFile, JSON.stringify(k, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  seed.fill(0);
  const r = readCaKey(keyFile);
  out(r.keyId);
  return r;
}

/** The gym's head-receipt key (pq-suites §26.7.1): derived from the gym CA seed, so it needs no file of its own. */
export function receiptSecretOf(caKey) {
  return hkdf(sha256, unhex(caKey.mldsaSeedHex), new Uint8Array(32), new TextEncoder().encode("flagship-gym/head-receipt-key/v1"), 64);
}

/** The receipt key's certificate, signed by the gym holder (K + the gym release ML-DSA key) and checked under its pin. */
export async function receiptCerts({ keyFile = DEFAULT_CA_KEY_FILE, releaseKeyFile, now = Date.now() } = {}) {
  const releaseKey = readReleaseKey(releaseKeyFile);
  const k = gymK();
  const pub = p.receiptKeyFromSecret(receiptSecretOf(readCaKey(keyFile))).publicKey;
  const notBefore = now - 3_600_000;
  const statement = p.receiptKeyCertStatement(pub, notBefore, notBefore + p.RECEIPT_KEY_MAX_SPAN_MS);
  const holderSeed = unhex(releaseKey.seedHex);
  const cert = await p.signReceiptKeyCertExternal(statement, { edPub: k.pubHex, mldsaPub: releaseKey.mldsaPubHex }, k.sign, holderSeed);
  holderSeed.fill(0);
  const v = p.verifyReceiptKeyCert(cert, { keyIds: [holderOf(releaseKey).keyId] }, now);
  if (!v.ok) throw new Error(`the gym receipt certificate does not verify (${v.code})`);
  return [cert];
}

/** The holder's hybrid public key: K's Ed25519 half and the gym release key's ML-DSA half. */
export function holderOf(releaseKey) {
  const ed25519PubHex = gymK().pubHex;
  const mldsaPubHex = releaseKey.mldsaPubHex;
  return { ed25519PubHex, mldsaPubHex, keyId: p.caKeyIdOf({ ed25519PubHex, mldsaPubHex }) };
}

const readJsonDir = (dir) =>
  fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => ({ f, j: JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")) })) : [];

export function pinOf(holderKeyId) {
  return { version: 1, keyIds: [holderKeyId], legacyLeases: [] };
}

const PIN_TS = "packages/protocol/src/caLeasePq.ts";
const PIN_WEB = "apps/web/public/webapp/lib/maintainerTrust.js";
const PIN_SWIFT = "apps/mobile/shared/Sources/FlagshipCore/CaLeasePq.swift";
const PIN_KT = "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/CaLeasePq.kt";
const PIN_RUST = "rust/crates/flagship-crypto/src/ca_time.rs";
const NOTE = "GYM TEST BRANCH ONLY: the gym's ca-track holder (K + the gym PQ release key's ML-DSA half, scripts/gym-ca-pq.mjs).";

/** The five pin copies, each naming exactly the holder (and no lease signed before the cut-over). */
export function renderPins(wt, holderKeyId) {
  const q = `"${holderKeyId}"`;
  const gymNote = (ind) => `(?:^${ind}\\/\\/[^\\n]*GYM TEST BRANCH ONLY[^\\n]*\\n)*`;
  const edits = {
    [PIN_TS]: (s) =>
      s.replace(
        new RegExp(`${gymNote("")}\\/\\/ BEGIN CA_LEASE_PQ_PIN \\(generated\\)[\\s\\S]*?\\/\\/ END CA_LEASE_PQ_PIN`, "m"),
        () => [`// ${NOTE}`, "// BEGIN CA_LEASE_PQ_PIN (generated)", "export const CA_LEASE_PQ_PIN: CaLeasePqPin = Object.freeze({", "  version: 1,", `  keyIds: Object.freeze([${q}]) as readonly string[],`, "  legacyLeases: Object.freeze([]) as readonly string[],", "});", "// END CA_LEASE_PQ_PIN"].join("\n"),
      ),
    [PIN_WEB]: (s) => s.replace(/^export const CA_LEASE_PQ_PIN = .*$/m, () => `export const CA_LEASE_PQ_PIN = Object.freeze({ version: 1, keyIds: Object.freeze([${q}]), legacyLeases: Object.freeze([]) });`),
    [PIN_SWIFT]: (s) =>
      s.replace(new RegExp(`${gymNote(" *")}^( *)public static let pin = Pin\\((?:[^\\n]*\\)|\\n[\\s\\S]*?\\n\\1\\))$`, "m"), (_m, ind) => `${ind}// ${NOTE}\n${ind}public static let pin = Pin(keyIds: [${q}], legacyLeases: [])`),
    [PIN_KT]: (s) =>
      s.replace(new RegExp(`${gymNote(" *")}^( *)val PIN = Pin\\(\\n[\\s\\S]*?\\n\\1\\)`, "m"), (_m, ind) => `${ind}// ${NOTE}\n${ind}val PIN = Pin(\n${ind}    keyIds = listOf(${q}),\n${ind}    legacyLeases = listOf(),\n${ind})`),
    [PIN_RUST]: (s) =>
      s.replace(
        new RegExp(`${gymNote(" *")}^( *)// BEGIN CA_LEASE_PQ_PIN \\(generated\\)[\\s\\S]*?^\\1// END CA_LEASE_PQ_PIN$`, "m"),
        (_m, ind) => [
          `${ind}// ${NOTE}`,
          `${ind}// BEGIN CA_LEASE_PQ_PIN (generated)`,
          `${ind}key_ids: vec![`,
          `${ind}    ${q}.to_owned(),`,
          `${ind}],`,
          `${ind}legacy_leases: Vec::new(),`,
          `${ind}// END CA_LEASE_PQ_PIN`,
        ].join("\n"),
      ),
  };
  const changed = [];
  for (const [rel, edit] of Object.entries(edits)) {
    const f = path.join(wt, rel);
    if (!fs.existsSync(f)) continue;
    const before = fs.readFileSync(f, "utf8");
    const after = edit(before);
    if (!after.includes(holderKeyId)) throw new Error(`${rel}: could not place the gym CA lease pin`);
    if (after !== before) {
      fs.writeFileSync(f, after);
      changed.push(rel);
    }
  }
  return changed;
}

/** What the worktree holds, verified against the key files; every field null when missing or not verifying. */
export function inspect(wt, { caKey, releaseKey, now = Date.now() }) {
  const lease = assertGymWorktree(wt);
  const holder = holderOf(releaseKey);
  const pin = pinOf(holder.keyId);
  const root = path.join(wt, ".maintainers");
  const bindings = readJsonDir(path.join(root, "ca-pq", "bindings"));
  const binding = bindings.find(({ j }) => j.ed25519PubHex === holder.ed25519PubHex && j.mldsaPubHex === holder.mldsaPubHex && j.subjectId === p.CA_LEASE_PQ_BINDING_SUBJECT);
  const bindingOk = !!binding && p.caTrackBindings([binding.j], pin, now).has(holder.keyId);
  const companions = readJsonDir(path.join(root, "ca-pq", "endorsements")).map(({ j }) => j);
  const leaseOk = bindingOk && p.gateCaLeasesPq([lease], { bindings: [binding.j], endorsements: companions }, { pin, now }).accepted.length === 1;
  const stFile = path.join(root, "ca-pq", "ca-keys", `${gymK().pubHex}.json`);
  const st = fs.existsSync(stFile) ? JSON.parse(fs.readFileSync(stFile, "utf8")) : null;
  const stV = st && bindingOk ? p.verifyCaKeyPq(st, { authorizedCaKeys: [gymK().pubHex], holderBindings: [binding.j], now, pin }) : null;
  const statementOk = !!stV?.ok && st.binding.mldsaPubHex === caKey.mldsaPubHex && st.holderKeyId === holder.keyId;
  const bundleFile = path.join(root, "ca-pq", "bundle.json");
  const bundle = fs.existsSync(bundleFile) ? JSON.parse(fs.readFileSync(bundleFile, "utf8")) : {};
  const want = {
    bindings: bindings.map(({ j }) => j),
    endorsements: readJsonDir(path.join(root, "ca-pq", "endorsements")).map(({ j }) => j),
    caKeys: readJsonDir(path.join(root, "ca-pq", "ca-keys")).map(({ j }) => j),
  };
  const bundleOk = JSON.stringify(bundle) === JSON.stringify(want);
  const pinOk = [PIN_TS, PIN_RUST].every((rel) => {
    const pinSrc = fs.readFileSync(path.join(wt, rel), "utf8");
    const block = /BEGIN CA_LEASE_PQ_PIN[\s\S]*?END CA_LEASE_PQ_PIN/.exec(pinSrc)?.[0] ?? "";
    return (block.match(/[0-9a-f]{64}/g) ?? []).join() === holder.keyId;
  });
  return { lease, holder, pin, binding: bindingOk ? binding.j : null, leaseOk, statement: statementOk ? st : null, bundleOk, pinOk };
}

const RECEIPT_CERTS_FILE = path.join("release", "head-receipt-keys.json");
const RECEIPT_RENEW_MS = 20 * 86_400_000;

/** release/head-receipt-keys.json in the worktree holds a certificate for the gym receipt key with 20+ days left. */
export async function ensureReceiptCerts(wt, { keyFile = DEFAULT_CA_KEY_FILE, releaseKeyFile, now = Date.now() } = {}) {
  const f = path.join(wt, RECEIPT_CERTS_FILE);
  const doc = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : { about: "", certs: [] };
  const keyId = p.receiptKeyFromSecret(receiptSecretOf(readCaKey(keyFile))).keyId;
  const holderKeyId = holderOf(readReleaseKey(releaseKeyFile)).keyId;
  const fresh = (doc.certs ?? []).some((c) => c.keyId === keyId && p.verifyReceiptKeyCert(c, { keyIds: [holderKeyId] }, now + RECEIPT_RENEW_MS).ok);
  if (fresh) return [];
  const certs = await receiptCerts({ keyFile, releaseKeyFile, now });
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, JSON.stringify({ about: doc.about || "Head-receipt key certificates (gym: signed by the gym holder, scripts/gym-ca-pq.mjs).", certs }, null, 2) + "\n");
  return [RECEIPT_CERTS_FILE];
}

export async function cmdEnsure({ wt, keyFile = DEFAULT_CA_KEY_FILE, releaseKeyFile, now = Date.now() }, out = console.log) {
  const caKey = fs.existsSync(keyFile) ? readCaKey(keyFile) : cmdInit({ keyFile }, () => {});
  const releaseKey = readReleaseKey(releaseKeyFile);
  const k = gymK();
  const holderSeed = unhex(releaseKey.seedHex);
  const root = path.join(wt, ".maintainers");
  let s = inspect(wt, { caKey, releaseKey, now });
  const changed = [];
  if (!s.binding) {
    const b = await signSubjectBinding(p.CA_LEASE_PQ_BINDING_SUBJECT, { pubHex: k.pubHex, sign: k.sign }, holderSeed, now);
    const dir = path.join(root, "ca-pq", "bindings");
    fs.mkdirSync(dir, { recursive: true });
    const f = path.join(dir, `${k.pubHex.slice(0, 16)}-${releaseKey.mldsaPubHex.slice(0, 16)}.json`);
    fs.writeFileSync(f, JSON.stringify(b, null, 2) + "\n");
    changed.push(path.relative(wt, f));
    s = inspect(wt, { caKey, releaseKey, now });
    if (!s.binding) throw new Error("the new holder binding does not verify; stopping");
  }
  if (!s.leaseOk) {
    const w = await p.signCaLeasePq(s.lease, { ed25519PubHex: k.pubHex, mldsaPubHex: releaseKey.mldsaPubHex }, k.sign, holderSeed);
    const f = path.join(root, "ca-pq", "endorsements", `${s.lease.endorsementId}.json`);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, JSON.stringify(w, null, 2) + "\n");
    changed.push(path.relative(wt, f));
  }
  if (!s.statement) {
    const caBinding = p.makeCaKeyBinding(k.seed, unhex(caKey.mldsaSeedHex), now);
    const w = await p.signCaKeyPq(caBinding, { ed25519PubHex: k.pubHex, mldsaPubHex: releaseKey.mldsaPubHex }, k.sign, holderSeed, now);
    const f = path.join(root, "ca-pq", "ca-keys", `${k.pubHex}.json`);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, JSON.stringify(w, null, 2) + "\n");
    changed.push(path.relative(wt, f));
  }
  const bundleBefore = fs.readFileSync(path.join(root, "ca-pq", "bundle.json"), "utf8");
  writeCaPqBundle(root);
  if (fs.readFileSync(path.join(root, "ca-pq", "bundle.json"), "utf8") !== bundleBefore) changed.push(".maintainers/ca-pq/bundle.json");
  changed.push(...renderPins(wt, s.holder.keyId));
  holderSeed.fill(0);
  changed.push(...(await ensureReceiptCerts(wt, { keyFile, releaseKeyFile, now })));
  const r = await cmdCheck({ wt, keyFile, releaseKeyFile, now }, () => {});
  if (!r.ok) throw new Error(`after writing, the gym CA PQ material still fails: ${r.problems.join("; ")}`);
  out(changed.length ? `changed: ${changed.join(", ")}` : "unchanged");
  return { changed, holderKeyId: s.holder.keyId, caKeyId: caKey.keyId };
}

/**
 * Verifies the worktree, then plays the Worker and a gym box: the issuer the Worker builds from its two secrets and the
 * bundle (caHybridFromEnv) signs a feature-rights document, and the box's verifier accepts it under the gym pin, K's
 * gated lease and the holder bindings it reads from its checkout.
 */
export async function cmdCheck({ wt, keyFile = DEFAULT_CA_KEY_FILE, releaseKeyFile, now = Date.now() }, out = console.log) {
  const problems = [];
  const caKey = readCaKey(keyFile);
  const releaseKey = readReleaseKey(releaseKeyFile);
  const s = inspect(wt, { caKey, releaseKey, now });
  if (!s.pinOk) problems.push(`CA_LEASE_PQ_PIN does not name only the gym holder ${s.holder.keyId.slice(0, 16)}`);
  if (!s.binding) problems.push("no verifying ca-track binding for the gym holder in .maintainers/ca-pq/bindings");
  if (!s.leaseOk) problems.push("the gym's live lease has no verifying PQ companion");
  if (!s.statement) problems.push("no ca-key-pq statement naming the gym CA's ML-DSA key in .maintainers/ca-pq/ca-keys");
  if (!s.bundleOk) problems.push(".maintainers/ca-pq/bundle.json is stale");
  if (!problems.length) {
    const { caHybridFromEnv } = await import("@flagship/control-plane");
    const bundle = JSON.parse(fs.readFileSync(path.join(wt, ".maintainers", "ca-pq", "bundle.json"), "utf8"));
    const ca = caHybridFromEnv({ FLAGSHIP_CA_PRIV_HEX: GYM_K_SEED_HEX, FLAGSHIP_CA_MLDSA_SEED_HEX: caKey.mldsaSeedHex }, bundle.caKeys ?? []);
    if (!ca) problems.push("the Worker would answer rights-issuer-unavailable (caHybridFromEnv found no statement for K)");
    else {
      const authorized = p.gateCaLeasesPq([s.lease], bundle, { pin: s.pin, now }).accepted.map((e) => e.caPubkey);
      const doc = p.signFeatureRights(
        { subjectKind: "account", subjectId: "gym-ca-pq-check", incarnation: 1, keyEpoch: 0, audience: "s:home.gym-ca-pq-check.gym.flagship.services", plan: "free", policyRevision: 1, policyDigest: "00".repeat(32), paidThrough: 0, graceUntil: 0, issuedAt: now, expiresAt: now + 60_000, runningUntil: now + 60_000, rights: {} },
        ca,
      );
      const v = p.verifyFeatureRights(doc, { subjectKind: "account", subjectId: "gym-ca-pq-check", audience: "s:home.gym-ca-pq-check.gym.flagship.services", now, authorizedCaKeys: authorized, holderBindings: bundle.bindings, pin: s.pin });
      if (!v.ok) problems.push(`a feature-rights document signed as the gym Worker would does not verify at a gym box (${v.reason})`);
      const classical = p.verifyFeatureRights({ ...doc, signature: doc.signature.slice(0, 128) }, { subjectKind: "account", subjectId: "gym-ca-pq-check", now, authorizedCaKeys: authorized, holderBindings: bundle.bindings, pin: s.pin });
      if (classical.ok) problems.push("a classical-only signature passed: the strict check is not in force");
    }
  }
  if (problems.length) problems.forEach((x) => out(`✗ ${x}`));
  else out(`✓ gym CA hybrid: CA ${caKey.keyId.slice(0, 16)} named by holder ${s.holder.keyId.slice(0, 16)}; a feature-rights document verifies at a gym box`);
  return { ok: problems.length === 0, problems, holderKeyId: s.holder.keyId, caKeyId: caKey.keyId };
}

function parse(argv) {
  const [cmd, ...rest] = argv;
  const o = { cmd };
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--worktree") o.wt = path.resolve(rest[++i] ?? "");
    else throw new UsageError(`unknown argument ${rest[i]}`);
  }
  if ((cmd === "ensure" || cmd === "check") && !o.wt) throw new UsageError(`${cmd} needs --worktree <gym worktree>`);
  return o;
}

async function main() {
  const o = parse(process.argv.slice(2));
  if (o.cmd === "init") return void cmdInit();
  if (o.cmd === "seed-hex") return void process.stdout.write(readCaKey().mldsaSeedHex);
  if (o.cmd === "receipt-secret-hex") return void process.stdout.write(hex(receiptSecretOf(readCaKey())));
  if (o.cmd === "ensure") return void (await cmdEnsure({ wt: o.wt }));
  if (o.cmd === "check") {
    const r = await cmdCheck({ wt: o.wt });
    process.exit(r.ok ? 0 : 1);
  }
  throw new UsageError("usage: gym-ca-pq.mjs init | ensure --worktree <wt> | check --worktree <wt> | seed-hex | receipt-secret-hex");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch((e) => {
    console.error(`gym-ca-pq: ${e.message}`);
    process.exit(e instanceof UsageError ? 2 : 1);
  });
}
