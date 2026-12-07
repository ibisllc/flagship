// First run, end to end (0.5 runbook §12.1): a disposable account, a box, an app with one row and one attachment, a
// backup kept off the box, the account recovered on a second device, the app restored on a clean box. The pieces here
// are the harness's stand-ins for what a phone does, kept small and testable: the step log that names the first step
// that failed, the account-key recovery through `.com`'s recovery record, and the backup file.
//
// Recovery: the phone's cloud recovery seals the account key (and the admin root) under a passkey PRF over a salt the
// passphrase selects. The harness has a software passkey (lib/softPasskey.ts) for `.com`'s gate (since 0.5 the
// passkey's assertion alone releases the record) but no PRF, so it wraps with its own passphrase-derived key. `.com`
// only ever stores ciphertext, so the wrap is the client's business; the route, the signed record, the passkey check and
// the release are `.com`'s real ones. The second device knows the account name and the passphrase and holds the synced
// passkey: it fetches, unwraps, and derives the IRK and AID from the account key as the webapp does, so `.com` finds the
// IRK it already has (an instant pair, no re-pair wait).
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import type { SoftPasskey } from "./softPasskey.js";
import {
  ciphertextDigestHex,
  ed,
  openBackupWithUmk,
  parseBackupFileV3,
  signRecoveryRecord,
  verifyRecoveryRecordAdmin,
  type Keypair,
  type RecoveryRecordV2,
} from "@flagship/protocol";
import { splitBundle } from "./bundle.js";
import { Account, appAccountKeys, type Box } from "./fleet.js";
import { CONTROL, SkipError, assert, http, postJson, short, sleep, type Recorder } from "./harness.js";

// ── the step log ──────────────────────────────────────────────────────────────────────────────────────────

/**
 * Runs a scenario's steps in order on a recorder. After the first failure the later steps are recorded as not reached
 * (skipped, naming that step), so the group's result says exactly where a first run stops.
 */
export class Steps {
  firstFailure: string | null = null;
  readonly done: string[] = [];
  constructor(private readonly rec: Pick<Recorder, "check" | "skip">) {}

  async step<T>(name: string, fn: () => Promise<T>, describe: (v: T) => string = (v) => (typeof v === "string" ? v : "")): Promise<T | null> {
    if (this.firstFailure) {
      this.rec.skip(name, `not reached: the first run stopped at "${this.firstFailure}"`);
      return null;
    }
    let out: T | null = null;
    const ok = await this.rec.check(name, async () => {
      out = await fn();
      return describe(out as T);
    });
    if (ok) this.done.push(name);
    else this.firstFailure = name;
    return ok ? out : null;
  }

  summary(): string {
    return this.firstFailure ? `stopped at "${this.firstFailure}" after ${this.done.length} step(s)` : `all ${this.done.length} steps passed`;
  }
}

// ── account-key recovery (the passphrase path) ──────────────────────────────────────────────────────────

const WRAP_SALT = "flagship-gym/first-run/recovery-wrap/v1";

/** The wrap key, from the passphrase alone (scrypt). Nothing derived from it ever goes to `.com`. */
export function passphraseSecrets(passphrase: string): { wrapKey: Buffer } {
  const k = scryptSync(passphrase.normalize("NFKC"), WRAP_SALT, 32, { N: 1 << 14, r: 8, p: 1 });
  return { wrapKey: k };
}

/** AES-256-GCM, `iv || ciphertext || tag`. */
export function wrapSecret(wrapKey: Buffer, secret: Uint8Array, label: string): Buffer {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", wrapKey, iv);
  c.setAAD(Buffer.from(label));
  return Buffer.concat([iv, c.update(secret), c.final(), c.getAuthTag()]);
}

export function unwrapSecret(wrapKey: Buffer, wrapped: Buffer, label: string): Uint8Array {
  assert(wrapped.length > 28, "wrapped secret too short");
  const d = createDecipheriv("aes-256-gcm", wrapKey, wrapped.subarray(0, 12));
  d.setAAD(Buffer.from(label));
  d.setAuthTag(wrapped.subarray(wrapped.length - 16));
  return new Uint8Array(Buffer.concat([d.update(wrapped.subarray(12, wrapped.length - 16)), d.final()]));
}

/** The signed record and the two ciphertexts `POST /api/recovery` takes (first write: generation 1, genesis). */
export function recoveryUpload(acct: Pick<Account, "username" | "keys">, passphrase: string, adminRootPubHex: string, passkey: SoftPasskey, now = Date.now()) {
  const { wrapKey } = passphraseSecrets(passphrase);
  const wrappedUmk = wrapSecret(wrapKey, acct.keys.umk, "umk");
  const wrappedAdminRoot = wrapSecret(wrapKey, acct.keys.adminRoot.privateKey, "admin-root");
  const claim: RecoveryRecordV2 = {
    op: "put",
    username: acct.username,
    irkPubHex: bytesToHex(acct.keys.irk.publicKey),
    adminRootPubHex,
    credentialIdHex: passkey.credentialIdHex,
    wrappedUmkDigestHex: ciphertextDigestHex(wrappedUmk),
    adminRoot: { change: "replace", digestHex: ciphertextDigestHex(wrappedAdminRoot) },
    acmeKey: { change: "none" },
    kdfVersion: 1,
    algVersion: 1,
    policy: "passkey-and-passphrase",
    generation: 1,
    nonceHex: randomBytes(16).toString("hex"),
    priorDigestHex: "genesis",
    issuedAt: now,
  };
  return {
    claim,
    signature: bytesToHex(signRecoveryRecord(claim, acct.keys.irk)),
    // An account that pins an admin root also needs the admin's signature over the same bytes (webauthnRecovery.ts).
    ...(adminRootPubHex === "none" ? {} : { adminSignature: bytesToHex(signRecoveryRecordAsAdmin(claim, acct.keys.adminRoot)) }),
    wrappedUmk: wrappedUmk.toString("base64"),
    wrappedAdminRoot: wrappedAdminRoot.toString("base64"),
    passkeyAttestationObject: passkey.attestationObject,
  };
}

/** The admin root's signature over the record's canonical bytes (the same bytes the IRK signs). */
export function signRecoveryRecordAsAdmin(claim: RecoveryRecordV2, adminRoot: Keypair): Uint8Array {
  const sig = signRecoveryRecord(claim, adminRoot);
  if (!verifyRecoveryRecordAdmin(claim, sig, adminRoot.publicKey)) throw new Error("admin recovery signature does not verify");
  return sig;
}

/** First device: writes the account's recovery record. */
export async function setUpRecovery(acct: Account, passphrase: string, passkey: SoftPasskey): Promise<string> {
  const user = await http(`https://${CONTROL}/api/username/${acct.username}`);
  const adminRootPubHex = typeof user.json?.adminRootPub === "string" ? user.json.adminRootPub.toLowerCase() : "none";
  assert(adminRootPubHex === bytesToHex(acct.keys.adminRoot.publicKey), `the account pins admin root ${adminRootPubHex.slice(0, 16)}, not this device's`);
  const r = await postJson(`https://${CONTROL}/api/recovery`, recoveryUpload(acct, passphrase, adminRootPubHex, passkey));
  assert(r.status === 200, `recovery upload ${r.status}: ${short(r.text)}`);
  return `stored (passkeyChecked ${r.json?.passkeyChecked})`;
}

export interface RecoveredDevice {
  acct: Account;
  /** `.com`'s IRK for the account matched the one derived from the recovered key (no re-pair needed). */
  samePair: boolean;
  /** How the admin root came back: in the fetch (the only way since Q01 P25 deleted the admin-key recovery wait). */
  adminRoot: "in-fetch";
}

const keypair = (seed: Uint8Array): Keypair => ({ privateKey: seed, publicKey: ed.getPublicKey(seed) });

/**
 * Second device: only the account name and the passphrase. Fetches the record, unwraps the account key, gets the
 * admin root back in the fetch (a held-back admin root is a skip: its recovery is the recovery authority's now), derives the IRK and AID as the webapp does,
 * and makes fresh device-local keys (its own delegated and routing keys).
 */
export async function recoverOnSecondDevice(username: string, passphrase: string, passkey: SoftPasskey): Promise<RecoveredDevice> {
  const { wrapKey } = passphraseSecrets(passphrase);
  const ch = await postJson(`https://${CONTROL}/api/recovery/by-username/${encodeURIComponent(username)}/challenge`, {});
  if (ch.status === 429) throw new SkipError(`recovery challenge rate-limited (${short(ch.text, 80)})`);
  assert(ch.status === 200 && typeof ch.json?.challenge === "string", `recovery challenge ${ch.status}: ${short(ch.text)}`);
  const assertion = passkey.assert(ch.json.challenge, `https://${CONTROL}`);
  const r = await postJson(`https://${CONTROL}/api/recovery/by-username/${encodeURIComponent(username)}/fetch`, { issuedAt: Date.now(), passkey: { challenge: ch.json.challenge, assertion } });
  if (r.status === 429) throw new SkipError(`recovery fetch rate-limited (${short(r.text, 80)})`);
  assert(r.status === 200 && typeof r.json?.wrappedUmk === "string", `recovery fetch ${r.status}: ${short(r.text)}`);
  const umk = unwrapSecret(wrapKey, Buffer.from(r.json.wrappedUmk, "base64"), "umk");
  assert(umk.length === 32, "the recovered account key is not 32 bytes");
  if (typeof r.json.wrappedAdminRoot !== "string") {
    throw new SkipError("the fetch held the admin root back; the admin-key recovery wait was deleted in Q01 P25 (recovery authority replaces it)");
  }
  const wrappedAdmin: string = r.json.wrappedAdminRoot;
  const how: RecoveredDevice["adminRoot"] = "in-fetch";
  const adminSeed = unwrapSecret(wrapKey, Buffer.from(wrappedAdmin, "base64"), "admin-root");
  const { irk, aid } = appAccountKeys(umk);
  const acct = new Account(
    username,
    { umk, irk, aid, adminRoot: keypair(adminSeed), delegated: keypair(randomBytes(32)), rck: keypair(randomBytes(32)), primaryDevice: keypair(randomBytes(32)) },
    false,
  );
  const registered = typeof r.json.registeredIrkPubHex === "string" ? r.json.registeredIrkPubHex.toLowerCase() : "";
  return { acct, samePair: registered === bytesToHex(irk.publicKey), adminRoot: how };
}

// ── the backup file ───────────────────────────────────────────────────────────────────────────────────────

export interface SavedBackup {
  archiveId: string;
  bytes: number;
  sha256: string;
  bundleBytes: number;
  bundleSha256: string;
}

/** The one `.flagship` file, in 4 MiB pieces, checked against what the box listed (the phone's copy). */
export async function downloadBackupFile(box: Box, session: Record<string, string>, b: SavedBackup): Promise<Buffer> {
  const pieces: Buffer[] = [];
  let offset = 0;
  for (;;) {
    const r = await fetch(`https://${box.fqdn}/api/screens/server-archive/backups/${b.archiveId}/bundle?offset=${offset}`, { headers: session });
    assert(r.status === 200, `bundle at ${offset}: ${r.status}`);
    const buf = Buffer.from(await r.arrayBuffer());
    pieces.push(buf);
    offset += buf.length;
    if (buf.length === 0 || offset >= Number(r.headers.get("x-flagship-bundle-bytes"))) break;
  }
  const file = Buffer.concat(pieces);
  const sha = createHash("sha256").update(file).digest("hex");
  assert(sha === b.bundleSha256 && file.length === b.bundleBytes, `file sha ${sha.slice(0, 12)} / ${file.length} B, listed ${b.bundleSha256.slice(0, 12)} / ${b.bundleBytes} B`);
  return file;
}

/** Opens the file with an account key: its data part and the content key, or a reason. */
export function openBackupFile(file: Buffer, umk: Uint8Array, b: Pick<SavedBackup, "archiveId" | "bytes" | "sha256">, source: { accountId: string; serverId: string }): { data: Buffer; contentKey: Uint8Array } {
  const parts = splitBundle(file);
  const backup = parseBackupFileV3(parts.backupText);
  assert(backup.archiveId === b.archiveId, "the backup's archive ID differs from the listing");
  const opened = openBackupWithUmk(backup, umk, source);
  assert(opened.body.data.sha256 === b.sha256 && opened.body.data.bytes === b.bytes, "the encrypted metadata differs from the listing");
  assert(createHash("sha256").update(parts.data).digest("hex") === b.sha256 && parts.data.length === b.bytes, "the data part isn't the one the backup names");
  return { data: parts.data, contentKey: opened.contentKey };
}
