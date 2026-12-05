// The recovery surface's account logic (docs/architecture-v2/pq-suites.md §26.3, §28, §32, §34.4; owner decision D1;
// Q01 P12). Pure functions over the protocol ports in ./lib (copies of the webapp's, checked byte for byte by
// apps/web/tests/recoverySurfaceLib.test.ts and against the shared vectors), so the page code (recovery.js) and
// the flows (rsFlows.js) stay small and every step is testable without a browser.
//
// What only this origin ever holds, and only for one operation: the UMK, the recovery authority's seeds, the
// recovery passkey's PRF output and the key-surface admin credential's seeds. Nothing here posts any of them.

import { argon2id } from "./vendor/noble-hashes/argon2.js";
import { ed25519, gcm, hkdf, ml_kem768_x25519, sha256 } from "./vendor/noble-post-quantum/pq-seal.js";
import { credentialId, generateBrowserCredential, openBrowserCredential, recordHash, signCredential, wipeSecrets } from "./lib/credential.js";
import { stateHash, verifyHop } from "./lib/authState.js";
import { canonicalJson, hex, hexToBytes, pqKeyId } from "./lib/voiciCore.js";
import { mldsaPublicKey } from "./lib/mldsaWasm.js";

export const TAG_AUTH_STATE = "flagship/auth-state/v1";
export const TAG_COMMAND_V1 = "flagship/command/v1";
export const TAG_RECOVERY_ARGON2_V4 = "flagship/recovery-argon2/v4";
export const TAG_RECOVERY_SALT_V4 = "flagship/recovery-salt/v4";
export const TAG_RECOVERY_WRAP_V4 = "flagship/recovery-wrap/v4";
export const TAG_RECOVERY_RECORD_V4 = "flagship/recovery-record/v4";
/** The key-surface credential's at-rest wrap: PRF `eval.second` salt and the AES key's HKDF salt (this origin only). */
export const TAG_KEY_SURFACE_PRF = "flagship/key-surface-prf/v1";
export const TAG_KEY_SURFACE_WRAP = "flagship/key-surface-wrap/v1";
export const RECOVERY_DELAY_SEC = 259_200;
export const PASSPHRASE_MIN = 8;
/** What the key-surface admin credential holds (plan-v2 §1.1): it administers a browser-only account. */
export const KEY_SURFACE_PERMISSIONS = ["admin", "restore-unlock"];
/** What a browser app credential may be granted here (§28.4 kind limits: never admin or restore-unlock). */
export const BROWSER_GRANTABLE = ["order:apps", "order:debug", "order:lifecycle", "order:members", "unlock:*", "wallet"];
const ARGON2 = { m: 46 * 1024, t: 3, p: 1, dkLen: 32 };
const SUB_ROOTS = [
  ["directoryKey", "flagship/directory-key/v1"],
  ["householdKey", "flagship/household-key/v2"],
  ["threadSeedRoot", "flagship/thread-seed-root/v1"],
  ["vaultRoot", "flagship/vault-root/v1"],
  ["visitorRoot", "flagship/visitor-root/v1"],
];
const STORED_KS_V = 1;
const te = new TextEncoder();
const rand = (n = 32) => crypto.getRandomValues(new Uint8Array(n));
const HEX = (n) => new RegExp(`^[0-9a-f]{${n * 2}}$`);
const isAccountId = (s) => typeof s === "string" && HEX(16).test(s);

export class SurfaceRefusal extends Error {
  constructor(code, got) {
    super(code);
    this.code = code;
    if (got !== undefined) this.got = got;
  }
}

// ── UMK derivations (§26.3) ───────────────────────────────────────────────

export function umkDerive(umk, info) {
  return hkdf(sha256, umk, new Uint8Array(32), te.encode(info), 32);
}

/** The purpose sub-roots (§26.3.1) a browser credential receives sealed (hex values). */
export function subRootsOf(umk) {
  return Object.fromEntries(SUB_ROOTS.map(([name, info]) => [name, hex(umkDerive(umk, info))]));
}

/** The voucher wallet key (O-9; HKDF salt empty, as built). */
export function walletKeyOf(umk) {
  return hkdf(sha256, umk, new Uint8Array(0), te.encode("flagship/voucher-wallet/v1"), 32);
}

async function signerKey(edSeed, mldsaXi) {
  const edPub = hex(ed25519.getPublicKey(edSeed));
  const mldsaPub = hex(await mldsaPublicKey(mldsaXi));
  return { id: credentialId(hexToBytes(edPub), hexToBytes(mldsaPub)), edPub, mldsaPub };
}

/**
 * A fresh account: random accountId, UMK, the founder's person id and recovery authority with its escrow KEM seed
 * (§26.2, §28.1 R2). The caller wipes `umk` and `ra`.
 */
export function newAccountSecrets() {
  return { accountId: hex(rand(16)), umk: rand(), personId: hex(rand(16)), ra: { edSeed: rand(), mldsaXi: rand(), escrowKemSeed: rand() } };
}

// ── hops ──────────────────────────────────────────────────────────────────

const byId = (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
const sortedPerms = (p) => [...new Set(p)].sort();

async function hopSig(body, role, secrets, cred, person) {
  const s = await signCredential({ edSeed: secrets.edSeed, mldsaSeed: secrets.mldsaSeed }, TAG_AUTH_STATE, te.encode(canonicalJson(body)));
  if (role === "credential") return { role, cred, ed: s.ed, mldsa: s.mldsa };
  return person !== undefined ? { role, person, ed: s.ed, mldsa: s.mldsa } : { role, ed: s.ed, mldsa: s.mldsa };
}

/**
 * The genesis (§28.3 R2): the founder's person (admin, with its recovery factor set) and its key-surface admin
 * credential alone, no server, signed by the credential and the person's recovery authority. `ks` = { record, credId,
 * recordHash, secrets }. Interim (P12R): `escrowDigest` is 32 zero bytes until the per-person record binds it.
 */
export async function buildGenesis({ accountId, umk, personId, ra, ks, now }) {
  const escrowKemPub = ml_kem768_x25519.keygen(ra.escrowKemSeed).publicKey;
  const xwingPub = ml_kem768_x25519.keygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  const body = {
    v: 1,
    accountId,
    version: 1,
    prevHash: "0".repeat(64),
    transition: "genesis",
    issuedAt: now,
    umkEpoch: 1,
    umkProofKey: await signerKey(umkDerive(umk, "flagship/umk-proof/ed25519/v1"), umkDerive(umk, "flagship/umk-proof/mldsa65/v1")),
    accountBackupRecipient: { keyId: hex(pqKeyId(0x0001, xwingPub)), xwingPub: hex(xwingPub) },
    people: [{
      id: personId,
      level: "admin",
      recovery: { ...(await signerKey(ra.edSeed, ra.mldsaXi)), escrowKemPub: hex(escrowKemPub), escrowKemKeyId: hex(pqKeyId(0x0001, escrowKemPub)), escrowDigest: "00".repeat(32) },
    }],
    recoveryDelaySec: RECOVERY_DELAY_SEC,
    servers: [],
    credentials: [{ id: ks.credId, kind: "key-surface", recordHash: ks.recordHash, custody: "software", permissions: [...KEY_SURFACE_PERMISSIONS], person: personId }],
  };
  const sigs = [
    await hopSig(body, "credential", ks.secrets, ks.credId),
    await hopSig(body, "recovery-authority", { edSeed: ra.edSeed, mldsaSeed: ra.mldsaXi }, undefined, personId),
  ];
  return { body, sigs, records: [ks.record] };
}

/**
 * A `change` hop on `prev` (an accepted state) adding one credential with `permissions`, signed by the key-surface
 * credential. `issuedAt` is bumped past the previous hop's so a quick second hop still continues the chain. The new
 * credential belongs to the key surface's own person (R2 people).
 */
export async function buildEnrolChange({ prev, ks, added, permissions, now }) {
  const person = prev.body.credentials.find((c) => c.id === ks.credId)?.person;
  const entry = { id: added.credId, kind: added.record.kind, recordHash: added.recordHash, custody: added.record.custody, permissions: sortedPerms(permissions), person };
  const body = {
    ...structuredClone(prev.body),
    version: prev.body.version + 1,
    prevHash: prev.stateHash,
    transition: "change",
    issuedAt: Math.max(now, prev.body.issuedAt + 1),
    credentials: [...prev.body.credentials.filter((c) => c.id !== added.credId), entry].sort(byId),
  };
  // §26.8: the hop carries the record only when no entry of `prev` names it already.
  const carried = prev.body.credentials.some((c) => c.recordHash === added.recordHash);
  return { body, sigs: [await hopSig(body, "credential", ks.secrets, ks.credId)], records: carried ? [] : [added.record] };
}

/** Verifies `hops` on top of `from` (null: from genesis); the accepted state, or a SurfaceRefusal with the hop's code. */
export function chainFrom(from, hops, now) {
  let state = from;
  for (const hop of hops) {
    const r = verifyHop(state, hop, state ? new Map(state.records) : undefined, now);
    if (!r.ok) throw new SurfaceRefusal(r.code, r.got);
    state = r.state;
  }
  if (!state) throw new SurfaceRefusal("bad-encoding");
  return state;
}

// ── record v4, the escrow (§32.1) ─────────────────────────────────────────

export function recoveryMaster(passphrase, accountId) {
  if (!isAccountId(accountId) || typeof passphrase !== "string" || passphrase.length < PASSPHRASE_MIN) throw new SurfaceRefusal("bad-encoding");
  return argon2id(te.encode(passphrase), te.encode(`${TAG_RECOVERY_ARGON2_V4}|${accountId}`), ARGON2);
}

export function recoveryPrfSalt(master) {
  return hkdf(sha256, master, new Uint8Array(32), te.encode(TAG_RECOVERY_SALT_V4), 32);
}

export function recoveryRecipientKeyId(passkeyCredentialId) {
  return hex(sha256(passkeyCredentialId).slice(0, 16));
}

export function recoveryWrapKey(prfOut, accountId, recipientKeyId) {
  if (!(prfOut instanceof Uint8Array) || prfOut.length !== 32 || !isAccountId(accountId) || !isAccountId(recipientKeyId)) throw new SurfaceRefusal("bad-encoding");
  const info = new Uint8Array(32);
  info.set(hexToBytes(accountId), 0);
  info.set(hexToBytes(recipientKeyId), 16);
  return hkdf(sha256, prfOut, te.encode(TAG_RECOVERY_WRAP_V4), info, 32);
}

const recordAad = (accountId, recipientKeyId) => te.encode(`${TAG_RECOVERY_RECORD_V4}|${accountId}|${recipientKeyId}`);
const PLAIN_KEYS = "accountId,genesisHash,head,raEdSeed,raMldsaXi,umk,umkEpoch,v";

export function parseRecordPlaintext(x) {
  if (!x || typeof x !== "object" || Array.isArray(x)) throw new SurfaceRefusal("bad-encoding");
  if (x.v !== 4) throw new SurfaceRefusal("unsupported-version", String(x.v));
  const h32 = HEX(32);
  const posInt = (n) => Number.isSafeInteger(n) && n >= 1;
  const head = x.head;
  if (Object.keys(x).sort().join(",") !== PLAIN_KEYS || !isAccountId(x.accountId) || !h32.test(x.umk ?? "") || !posInt(x.umkEpoch) ||
      !h32.test(x.raEdSeed ?? "") || !h32.test(x.raMldsaXi ?? "") || !h32.test(x.genesisHash ?? "") ||
      !head || typeof head !== "object" || Object.keys(head).sort().join(",") !== "stateHash,version" || !posInt(head.version) || !h32.test(head.stateHash ?? "")) {
    throw new SurfaceRefusal("bad-encoding");
  }
  return x;
}

/** The escrow blob (hex: nonce ‖ AES-256-GCM); `nonce` for vectors only. */
export function sealRecordV4(plaintext, prfOut, recipientKeyId, nonce = rand(12)) {
  const p = parseRecordPlaintext(plaintext);
  const ct = gcm(recoveryWrapKey(prfOut, p.accountId, recipientKeyId), nonce, recordAad(p.accountId, recipientKeyId)).encrypt(te.encode(canonicalJson(p)));
  return hex(nonce) + hex(ct);
}

export function openRecordV4(blobHex, prfOut, accountId, recipientKeyId) {
  if (typeof blobHex !== "string" || !/^(?:[0-9a-f]{2})+$/.test(blobHex) || blobHex.length / 2 < 30 || blobHex.length / 2 > 4096) throw new SurfaceRefusal("bad-encoding");
  const blob = hexToBytes(blobHex);
  let plain;
  try {
    plain = gcm(recoveryWrapKey(prfOut, accountId, recipientKeyId), blob.slice(0, 12), recordAad(accountId, recipientKeyId)).decrypt(blob.slice(12));
  } catch {
    throw new SurfaceRefusal("decrypt-failed");
  }
  let obj;
  const text = (() => {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(plain);
    } catch {
      throw new SurfaceRefusal("bad-encoding");
    }
  })();
  try {
    obj = JSON.parse(text);
  } catch {
    throw new SurfaceRefusal("bad-encoding");
  }
  const p = parseRecordPlaintext(obj);
  if (canonicalJson(p) !== text || p.accountId !== accountId) throw new SurfaceRefusal("bad-encoding");
  return p;
}

// ── the key-surface admin credential at rest (this origin's IndexedDB) ────

/** PRF `eval.second` for the key-surface wrap: no passphrase, but user verification at every use (D1). */
export function keySurfacePrfSalt(accountId) {
  return sha256(te.encode(`${TAG_KEY_SURFACE_PRF}|${accountId}`));
}

function keySurfaceKey(prfOut, accountId, credId) {
  return hkdf(sha256, prfOut, te.encode(TAG_KEY_SURFACE_WRAP), new Uint8Array([...hexToBytes(accountId), ...hexToBytes(credId)]), 32);
}

/** A fresh key-surface credential (software custody, uv none, §27.3): `{ stored, record, credId, recordHash }`. */
export async function newKeySurfaceCredential(now) {
  return generateBrowserCredential({ kind: "key-surface", now: () => now });
}

/**
 * What IndexedDB keeps for the account: the credential's stored form with its seed ciphertext wrapped once more under
 * the passkey's PRF output, the secrets the key surface hands on (sub-roots, wallet key) under the same key, the
 * passkey's id, and the head it last accepted (the chain is verified from it).
 */
export function wrapKeySurface({ stored, prfOut, accountId, username, passkeyCredentialId, subRoots, walletKey, head }) {
  const key = keySurfaceKey(prfOut, accountId, stored.credId);
  const iv = rand(12);
  const inner = new Uint8Array([...stored.iv, ...stored.ct]);
  const secrets = te.encode(canonicalJson({ subRoots, walletKey: hex(walletKey) }));
  const iv2 = rand(12);
  return {
    v: STORED_KS_V,
    accountId,
    username,
    passkeyCredentialId,
    credential: { ...stored, iv: null, ct: null },
    seedsIv: iv,
    seedsCt: gcm(key, iv, hexToBytes(stored.credId)).encrypt(inner),
    secretsIv: iv2,
    secretsCt: gcm(key, iv2, hexToBytes(accountId)).encrypt(secrets),
    head,
  };
}

/** Opens the stored key surface with the passkey's PRF output: `{ secrets, record, credId, recordHash, subRoots, walletKey }`. */
export async function openKeySurface(saved, prfOut) {
  if (!saved || saved.v !== STORED_KS_V) throw new SurfaceRefusal("unsupported-version", String(saved?.v));
  const key = keySurfaceKey(prfOut, saved.accountId, saved.credential.credId);
  let inner;
  let extra;
  try {
    inner = gcm(key, saved.seedsIv, hexToBytes(saved.credential.credId)).decrypt(saved.seedsCt);
    extra = JSON.parse(new TextDecoder().decode(gcm(key, saved.secretsIv, hexToBytes(saved.accountId)).decrypt(saved.secretsCt)));
  } catch {
    throw new SurfaceRefusal("decrypt-failed");
  }
  const secrets = await openBrowserCredential({ ...saved.credential, iv: inner.slice(0, 12), ct: inner.slice(12) });
  inner.fill(0);
  const record = saved.credential.record;
  return { secrets, record, credId: saved.credential.credId, recordHash: recordHash(record), subRoots: extra.subRoots, walletKey: hexToBytes(extra.walletKey) };
}

export { wipeSecrets, stateHash };

/** An accepted state as IndexedDB keeps it (the record store as entries), and back. */
export function pinHead(state) {
  return { body: state.body, stateHash: state.stateHash, records: Array.from(state.records.entries()) };
}
export function unpinHead(p) {
  return { body: p.body, stateHash: p.stateHash, records: new Map(p.records) };
}

// ── a credential read token (§29.5 `com.read-token`) ──────────────────────

/** The `com.read-token` command the key-surface credential signs to read its account's chain. */
export async function readTokenCommand({ head, ks, now, nonce = hex(rand(16)) }) {
  // §29.4: every op carries an opId, u64be(intentAt) ‖ 8 random bytes.
  const intent = new Uint8Array(16);
  new DataView(intent.buffer).setBigUint64(0, BigInt(now));
  intent.set(rand(8), 8);
  const payload = { scope: "account", opId: hex(intent) };
  const cmd = {
    v: 1,
    op: "com.read-token",
    accountId: head.body.accountId,
    serverId: "*",
    signer: ks.credId,
    authVersion: head.body.version,
    stateHash: head.stateHash,
    payload,
    nonce,
    issuedAt: now,
    expiresAt: now + 240_000,
  };
  const canonical = [
    TAG_COMMAND_V1, cmd.op, cmd.accountId, cmd.serverId, cmd.signer, String(cmd.authVersion), cmd.stateHash,
    hex(sha256(te.encode(canonicalJson(payload)))), cmd.nonce, String(cmd.issuedAt), String(cmd.expiresAt),
  ].join("|");
  const s = await signCredential({ edSeed: ks.secrets.edSeed, mldsaSeed: ks.secrets.mldsaSeed }, TAG_COMMAND_V1, te.encode(canonical));
  return { ...cmd, sig: { cred: ks.credId, ed: s.ed, mldsa: s.mldsa } };
}

/** Narrows what an app asked for to what a browser may hold and the user kept ticked; sorted, unique. */
export function grantedPermissions(requested, kept) {
  return sortedPerms(requested.filter((p) => BROWSER_GRANTABLE.includes(p) && kept.includes(p)));
}
