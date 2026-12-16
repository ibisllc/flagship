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
import { parsePermission, stateHash, verifyHop } from "./lib/authState.js";
import { canonicalJson, hex, hexToBytes, hybridOpen, hybridSeal, hybridSealWithRandomness, pqKeyId } from "./lib/voiciCore.js";
import { deriveSubRoots } from "./lib/enrolmentV3.js";
import { mldsaPublicKey } from "./lib/mldsaWasm.js";

const concatBytes = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0);
  return out;
};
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
// `order:lifecycle` lets the surface write the account's display name at signup (`com.profile-write`, Q01 P28).
export const KEY_SURFACE_PERMISSIONS = ["admin", "order:lifecycle", "restore-unlock"];
/** Above the browser ceiling (§28.4 kind limits, §32.5 R2): never granted to a credential the app origin brings. */
export const ABOVE_BROWSER_CEILING = ["admin", "restore-unlock"];
/** True for a permission a browser credential may hold (any well-formed §28.4 permission below the ceiling). */
export function browserMayHold(p) {
  const q = parsePermission(p);
  return !!q && !ABOVE_BROWSER_CEILING.includes(q.name);
}
/** §32.5 R2: the surface's transaction window from its `ready`. */
export const TX_WINDOW_MS = 10 * 60_000;
export const TAG_RECOVERY_CONFIRM = "flagship/recovery-confirm/v1";
const ARGON2 = { m: 46 * 1024, t: 3, p: 1, dkLen: 32 };
const STORED_KS_V = 3;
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

/** The purpose sub-roots (§26.3.1 R2) from the sub-root key, by their §34.4 secret names (hex values). */
export function subRootsOf(srk) {
  return Object.fromEntries(Object.entries(deriveSubRoots(srk)).map(([name, b]) => [name, hex(b)]));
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
 * A fresh account: random accountId, UMK and sub-root key (§26.3.1 R2), the founder's person id and recovery authority
 * with its escrow KEM seed (§26.2, §28.1 R2). The caller wipes `umk`, `srk` and `ra`.
 */
export function newAccountSecrets() {
  return { accountId: hex(rand(16)), umk: rand(), srk: rand(), personId: hex(rand(16)), ra: newRecoverySeeds() };
}

/** A person's fresh recovery authority and escrow KEM seeds (OS RNG). */
export function newRecoverySeeds() {
  return { edSeed: rand(), mldsaXi: rand(), escrowKemSeed: rand() };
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
 * recordHash, secrets }. `digest` is `SHA-256(blob)` of the founder's record, which names the empty state (§32.1 fix).
 */
export async function buildGenesis({ accountId, umk, personId, ra, ks, now, digest }) {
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
      recovery: { ...(await signerKey(ra.edSeed, ra.mldsaXi)), escrowKemPub: hex(escrowKemPub), escrowKemKeyId: hex(pqKeyId(0x0001, escrowKemPub)), escrowDigest: digest },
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

/** A `change` on `prev` whose only difference is `credentials` (a revoke, permissions or label edit, §33.1), signed by the key surface. */
export async function buildCredentialChange({ prev, ks, credentials, now }) {
  const body = {
    ...structuredClone(prev.body),
    version: prev.body.version + 1,
    prevHash: prev.stateHash,
    transition: "change",
    issuedAt: Math.max(now, prev.body.issuedAt + 1),
    credentials,
  };
  return { body, sigs: [await hopSig(body, "credential", ks.secrets, ks.credId)], records: [] };
}

// ── server creation (Q01 P34 / owner decision 2026-12-05: browser-only owners create servers here) ───────────

export const TAG_RECIPE_AUTH_PIN = "flagship/recipe-auth-pin/v1";
const TAG_AUTH_CODE = "flagship/auth-code/v1";
const TAG_RCK_SERVER = "flagship/rck-server/v1";

/** The `server` of a `com.rck-register` command (packages/protocol routing.ts `rckRegisterServerRef`). */
export function rckRegisterServerRef(subdomain) {
  return hex(sha256(te.encode(`${TAG_RCK_SERVER}|${String(subdomain).toLowerCase()}`)));
}

/** The AuthCode's canonical bytes (packages/protocol `canonicalAuthCode`; no admin root: a surface account pins none). */
export function authCodeCanonicalBytes(c) {
  return te.encode([TAG_AUTH_CODE, c.version, c.serial, c.username, c.serverName, c.serverDomain, c.delegatedPubKey, c.userPubKey, c.issuedAt, c.expiresAt, ...(c.adminRootPubKey ? [`ar=${c.adminRootPubKey}`] : [])].join("|"));
}

/** `SHA-256("flagship/no-account-key/v1|" ‖ accountId)`: what a surface account's name row holds where the IRK was. */
export function noAccountKeyMarker(accountId) {
  return hex(sha256(te.encode(`flagship/no-account-key/v1|${accountId}`)));
}

/**
 * The `slots` of the `change` that reserves `domain` (packages/protocol serverJoin.ts `reserveJoinSlots`): replaces the
 * domain's earlier slot, drops expired ones, and names the server it replaces when the domain already has one.
 */
export function reserveJoinSlots(body, { domain, enrolKey, expiresAt, unlockMode, signer }, now) {
  const held = (body.servers ?? []).find((s) => s.domain === domain);
  const slot = { domain, enrolKey, expiresAt, unlockMode, by: signer, ...(held ? { replaces: held.serverId } : {}) };
  const kept = (body.slots ?? []).filter((x) => x.domain !== domain && x.expiresAt > now);
  return [...kept, slot].sort((a, b) => (a.domain < b.domain ? -1 : 1));
}

/** A `change` on `prev` whose only difference is `slots`, signed by the key surface (the reserved join slot, §28.12). */
export async function buildSlotsChange({ prev, ks, slots, now }) {
  const body = { ...structuredClone(prev.body), version: prev.body.version + 1, prevHash: prev.stateHash, transition: "change", issuedAt: Math.max(now, prev.body.issuedAt + 1) };
  if (slots.length === 0) delete body.slots;
  else body.slots = slots;
  return { body, sigs: [await hopSig(body, "credential", ks.secrets, ks.credId)], records: [] };
}

/**
 * The recipe's account pin (§28.5, §31.6): this surface's admin credential signs the state the new server starts from,
 * for this one order. `head` already holds the reserved slot named by `joinKeyId`.
 */
export async function signRecipeAuthPin({ head, genesisHash, ks, serverDomain, serial, joinKeyId, blobDigest, now }) {
  const body = { v: 1, accountId: head.body.accountId, genesisHash, headVersion: head.body.version, headHash: head.stateHash, serverDomain, serial, joinKeyId, issuedAt: now, blobDigest };
  const s = await signCredential({ edSeed: ks.secrets.edSeed, mldsaSeed: ks.secrets.mldsaSeed }, TAG_RECIPE_AUTH_PIN, te.encode(canonicalJson(body)));
  return { ...body, sig: { cred: ks.credId, ed: s.ed, mldsa: s.mldsa } };
}

/** `installBlobDigest` (packages/protocol installBlob.ts) of the recipe's wire blob. */
export function installBlobDigest(b) {
  const blob = [
    "flagship/install-blob/v1", b.version, b.serverDomain, b.username, b.serverName, b.phoneDelegatedPubKey, b.registrationUrl,
    b.authCode.serial, b.authCode.userPubKey, b.authCodeUserSignature, b.installerGitRef, b.rckPubKey,
    ...(b.bootUnlockMode !== undefined ? [b.bootUnlockMode] : []),
    ...(b.diskEncryption !== undefined ? [`de=${b.diskEncryption}`] : []),
  ].join("|");
  const parts = [te.encode(blob), authCodeCanonicalBytes(b.authCode)];
  return hex(sha256(concatBytes(...parts.flatMap((p) => [te.encode(`${p.length}|`), p]))));
}

/**
 * The account key's word that this credential may sign the recipe (§31.9), for one order's day. Throws if the key this
 * surface holds isn't the one the account names now.
 */
export async function signRecipeDelegation({ head, umk, ks, now }) {
  const key = { edSeed: umkDerive(umk, "flagship/umk-proof/ed25519/v1"), mldsaSeed: umkDerive(umk, "flagship/umk-proof/mldsa65/v1") };
  const held = await signerKey(key.edSeed, key.mldsaSeed);
  if (held.id !== head.body.umkProofKey.id) throw new SurfaceRefusal("recovery-mismatch");
  const body = { v: 1, accountId: head.body.accountId, accountKeyId: held.id, credId: ks.credId, recordHash: ks.recordHash, scope: "recipe-sign", notBefore: now - 300_000, notAfter: now + 86_400_000 };
  const s = await signCredential(key, "flagship/recipe-signer-delegation/v1", te.encode(canonicalJson(body)));
  return { ...body, sig: { cred: held.id, ed: s.ed, mldsa: s.mldsa } };
}

// ── names sealed under the directory key (§28.1.1; webapp lib/subRoots.js and accountMetadata.js) ─────────────

const NAME_MAX_BYTES = 256;
/** The display-name rule of every port (`validateProfileDisplayName`): trimmed, NFC, no control or direction marks. */
export function cleanDisplayName(input) {
  const value = String(input ?? "").trim().normalize("NFC");
  if (!value || /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u.test(value)) throw new SurfaceRefusal("bad-encoding");
  let graphemes = 0;
  for (const _ of new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(value)) graphemes += 1;
  if (graphemes > 64 || te.encode(value).length > NAME_MAX_BYTES) throw new SurfaceRefusal("bad-encoding");
  return value;
}

/** §28.1.1: a credential's sealed name, `nonce ‖ AES-256-GCM(HKDF(directory key, "flagship/credential-label/v1"), aad = accountId ‖ credId)`. */
export function sealCredentialLabel(directoryKey, accountId, credId, name, nonce = rand(12)) {
  const key = hkdf(sha256, directoryKey, new Uint8Array(32), te.encode("flagship/credential-label/v1"), 32);
  const aad = new Uint8Array([...hexToBytes(accountId), ...hexToBytes(credId)]);
  return hex(nonce) + hex(gcm(key, nonce, aad).encrypt(te.encode(cleanDisplayName(name))));
}

/**
 * The account display name for `com.profile-write` (§29.5): `{ nonceHex, ciphertextHex }` sealed as
 * `encryptAccountProfile` under the directory key's profile key (`subRoots.ts directoryProfileKey`), and its digest.
 */
export function sealAccountProfile(directoryKey, accountId, name, revision, nonce = rand(12)) {
  const key = hkdf(sha256, directoryKey, te.encode("flagship/account-metadata/v1"), te.encode("account-profile"), 32);
  const aad = te.encode(["flagship/account-metadata-aad/v1", accountId, "account-profile", "", revision, 1].join("|"));
  const pt = te.encode(`{"version":1,"displayName":${JSON.stringify(cleanDisplayName(name))}}`);
  const nonceHex = hex(nonce);
  const ciphertextHex = hex(gcm(key, nonce, aad).encrypt(pt));
  return { nonceHex, ciphertextHex, profileDigest: hex(sha256(hexToBytes(nonceHex + ciphertextHex))) };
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

/**
 * A `change` on `prev` in which the key-surface credential sets its own person's new factor set `set` (§32.1 R2:
 * immediate; signed by the credential and the new authority, `recovery-authority-new`).
 */
export async function buildFactorChange({ prev, ks, ra, set, now }) {
  const person = prev.body.credentials.find((c) => c.id === ks.credId)?.person;
  if (!person) throw new SurfaceRefusal("signer-unknown");
  const body = {
    ...structuredClone(prev.body),
    version: prev.body.version + 1,
    prevHash: prev.stateHash,
    transition: "change",
    issuedAt: Math.max(now, prev.body.issuedAt + 1),
    people: prev.body.people.map((p) => (p.id === person ? { ...p, recovery: set } : p)),
  };
  const sigs = [
    await hopSig(body, "credential", ks.secrets, ks.credId),
    await hopSig(body, "recovery-authority-new", { edSeed: ra.edSeed, mldsaSeed: ra.mldsaXi }, undefined, person),
  ];
  return { body, sigs, records: [] };
}

/** Every accepted state of `hops` from genesis, in order (the escrow anchor reads them). */
export function chainStates(hops, now) {
  const out = [];
  let state = null;
  for (const hop of hops) {
    const r = verifyHop(state, hop, state ? new Map(state.records) : undefined, now);
    if (!r.ok) throw new SurfaceRefusal(r.code, r.got);
    state = r.state;
    out.push(state);
  }
  if (!out.length) throw new SurfaceRefusal("bad-encoding");
  return out;
}

// ── the app origin's requests (§32.5 R2: the ceiling and the transaction) ─

/**
 * The ceiling on every ordinary-app message, whatever its type claims (§32.5 R2): any credential record it carries must
 * be `kind: "browser"` with `software` custody (`enrol-mismatch`), and anything it asks for must be below the browser
 * ceiling (`permission-denied`). Null when the message passes.
 */
export function ceilingRefusal(data) {
  const bodies = [data, data?.msg].filter((x) => x && typeof x === "object");
  for (const b of bodies) {
    if ("record" in b) {
      const r = b.record;
      if (!r || typeof r !== "object" || r.kind !== "browser" || r.custody !== "software") return "enrol-mismatch";
    }
    if ("requested" in b && (!Array.isArray(b.requested) || !b.requested.every(browserMayHold))) return "permission-denied";
    if ("permissions" in b && (!Array.isArray(b.permissions) || !b.permissions.every(browserMayHold))) return "permission-denied";
  }
  return null;
}

const lenBytes = (s) => te.encode(s);
/**
 * `txId = SHA-256("flagship/recovery-confirm/v1" ‖ surfaceNonce ‖ recordHash ‖ canonicalJson(requested) ‖ utf8(label) ‖
 * utf8(app origin))` (§32.5 R2 step 3), hex.
 */
export function recoveryTxId({ surfaceNonce, recordHash: rh, requested, label, appOrigin }) {
  if (!(surfaceNonce instanceof Uint8Array) || surfaceNonce.length !== 32 || !HEX(32).test(rh ?? "")) throw new SurfaceRefusal("bad-encoding");
  const parts = [lenBytes(TAG_RECOVERY_CONFIRM), surfaceNonce, hexToBytes(rh), lenBytes(canonicalJson(requested)), lenBytes(String(label ?? "")), lenBytes(String(appOrigin))];
  const all = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of parts) {
    all.set(x, o);
    o += x.length;
  }
  return hex(sha256(all));
}

/** The WebAuthn challenge of the confirmation ceremony: `SHA-256(txId ‖ canonicalJson(final permissions))` (step 6). */
export function confirmChallenge(txId, finalPermissions) {
  const a = hexToBytes(txId);
  const b = te.encode(canonicalJson(sortedPerms(finalPermissions)));
  const all = new Uint8Array(a.length + b.length);
  all.set(a, 0);
  all.set(b, a.length);
  return sha256(all);
}

// ── record v4 per admin person and the UMK seal (§32.1 R2) ───────────────

export const TAG_ESCROW_UMK = "flagship/escrow-umk/v1";
const ZERO32 = "0".repeat(64);
/** The empty-state anchor a signup record names (§32.1 anchor fix: the record names the state it was written against). */
export const ANCHOR_EMPTY = Object.freeze({ genesisHash: ZERO32, head: Object.freeze({ version: 0, stateHash: ZERO32 }) });

export function recoveryMaster(passphrase, accountId, personId) {
  if (!isAccountId(accountId) || !isAccountId(personId) || typeof passphrase !== "string" || passphrase.length < PASSPHRASE_MIN) throw new SurfaceRefusal("bad-encoding");
  return argon2id(te.encode(passphrase), te.encode(`${TAG_RECOVERY_ARGON2_V4}|${accountId}|${personId}`), ARGON2);
}

export function recoveryPrfSalt(master) {
  return hkdf(sha256, master, new Uint8Array(32), te.encode(TAG_RECOVERY_SALT_V4), 32);
}

export function recoveryRecipientKeyId(passkeyCredentialId) {
  return hex(sha256(passkeyCredentialId).slice(0, 16));
}

export function recoveryWrapKey(prfOut, accountId, personId, recipientKeyId) {
  if (!(prfOut instanceof Uint8Array) || prfOut.length !== 32 || !isAccountId(accountId) || !isAccountId(personId) || !isAccountId(recipientKeyId)) {
    throw new SurfaceRefusal("bad-encoding");
  }
  const info = new Uint8Array(48);
  info.set(hexToBytes(accountId), 0);
  info.set(hexToBytes(personId), 16);
  info.set(hexToBytes(recipientKeyId), 32);
  return hkdf(sha256, prfOut, te.encode(TAG_RECOVERY_WRAP_V4), info, 32);
}

const recordAad = (accountId, personId, recipientKeyId) => te.encode(`${TAG_RECOVERY_RECORD_V4}|${accountId}|${personId}|${recipientKeyId}`);
const PLAIN_KEYS = "accountId,escrowKemSeed,genesisHash,head,personId,raEdSeed,raMldsaXi,v";

export function parseRecordPlaintext(x) {
  if (!x || typeof x !== "object" || Array.isArray(x)) throw new SurfaceRefusal("bad-encoding");
  if (x.v !== 4) throw new SurfaceRefusal("unsupported-version", String(x.v));
  const h32 = HEX(32);
  const head = x.head;
  if (Object.keys(x).sort().join(",") !== PLAIN_KEYS || !isAccountId(x.accountId) || !isAccountId(x.personId) ||
      !h32.test(x.raEdSeed ?? "") || !h32.test(x.raMldsaXi ?? "") || !h32.test(x.escrowKemSeed ?? "") || !h32.test(x.genesisHash ?? "") ||
      !head || typeof head !== "object" || Array.isArray(head) || Object.keys(head).sort().join(",") !== "stateHash,version" ||
      !Number.isSafeInteger(head.version) || head.version < 0 || !h32.test(head.stateHash ?? "")) {
    throw new SurfaceRefusal("bad-encoding");
  }
  const empty = head.version === 0;
  if (empty !== (head.stateHash === ZERO32) || empty !== (x.genesisHash === ZERO32)) throw new SurfaceRefusal("bad-encoding");
  return x;
}

/** A person's record blob (hex: nonce ‖ AES-256-GCM); `nonce` for vectors only. */
export function sealRecordV4(plaintext, prfOut, recipientKeyId, nonce = rand(12)) {
  const p = parseRecordPlaintext(plaintext);
  const ct = gcm(recoveryWrapKey(prfOut, p.accountId, p.personId, recipientKeyId), nonce, recordAad(p.accountId, p.personId, recipientKeyId)).encrypt(te.encode(canonicalJson(p)));
  return hex(nonce) + hex(ct);
}

const blobOk = (b) => typeof b === "string" && /^(?:[0-9a-f]{2})+$/.test(b) && b.length / 2 >= 30 && b.length / 2 <= 4096;

/** `escrowDigest = SHA-256(blob bytes)`, hex. */
export function escrowDigest(blobHex) {
  if (!blobOk(blobHex)) throw new SurfaceRefusal("bad-encoding");
  return hex(sha256(hexToBytes(blobHex)));
}

export function openRecordV4(blobHex, prfOut, accountId, personId, recipientKeyId) {
  if (!blobOk(blobHex)) throw new SurfaceRefusal("bad-encoding");
  const blob = hexToBytes(blobHex);
  let plain;
  try {
    plain = gcm(recoveryWrapKey(prfOut, accountId, personId, recipientKeyId), blob.slice(0, 12), recordAad(accountId, personId, recipientKeyId)).decrypt(blob.slice(12));
  } catch (e) {
    if (e instanceof SurfaceRefusal) throw e;
    throw new SurfaceRefusal("decrypt-failed");
  }
  let text;
  let obj;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
    obj = JSON.parse(text);
  } catch {
    throw new SurfaceRefusal("bad-encoding");
  }
  const p = parseRecordPlaintext(obj);
  if (canonicalJson(p) !== text || p.accountId !== accountId || p.personId !== personId) throw new SurfaceRefusal("bad-encoding");
  return p;
}

function u64be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}
function umkSealContext(accountId, personId, umkEpoch) {
  if (!isAccountId(accountId) || !isAccountId(personId) || !Number.isSafeInteger(umkEpoch) || umkEpoch < 1) throw new SurfaceRefusal("bad-encoding");
  return [hexToBytes(accountId), hexToBytes(personId), u64be(umkEpoch)];
}

/** `flagship/escrow-umk/v1`: UMK ‖ SRK sealed to the person's escrow KEM key (hex). `eseed` for vectors only. */
export function sealEscrowUmk({ escrowKemPub, accountId, personId, umkEpoch, umk, srk, issuedAt, eseed }) {
  if (umk?.length !== 32 || srk?.length !== 32 || !Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new SurfaceRefusal("bad-encoding");
  const ctx = umkSealContext(accountId, personId, umkEpoch);
  const plain = new Uint8Array(64);
  plain.set(umk, 0);
  plain.set(srk, 32);
  const opts = { purpose: TAG_ESCROW_UMK, senderKeyId: new Uint8Array(32), issuedAt };
  try {
    return hex(eseed ? hybridSealWithRandomness(escrowKemPub, opts, ctx, plain, eseed) : hybridSeal(escrowKemPub, opts, ctx, plain));
  } catch (e) {
    if (e instanceof SurfaceRefusal) throw e;
    throw new SurfaceRefusal("bad-encoding");
  } finally {
    plain.fill(0);
  }
}

/** Opens the UMK seal with the record's escrow KEM seed: `{ umk, srk }` (the caller wipes both). */
export function openEscrowUmk(escrowKemSeed, accountId, personId, umkEpoch, sealHex) {
  if (typeof sealHex !== "string" || !/^(?:[0-9a-f]{2})+$/.test(sealHex) || sealHex.length / 2 > 2048) throw new SurfaceRefusal("bad-encoding");
  const ctx = umkSealContext(accountId, personId, umkEpoch);
  let plain;
  try {
    plain = hybridOpen(escrowKemSeed, TAG_ESCROW_UMK, ctx, hexToBytes(sealHex)).plaintext;
  } catch {
    throw new SurfaceRefusal("decrypt-failed");
  }
  if (plain.length !== 64) {
    plain.fill(0);
    throw new SurfaceRefusal("bad-encoding");
  }
  const out = { umk: plain.slice(0, 32), srk: plain.slice(32) };
  plain.fill(0);
  return out;
}

/**
 * §33.5 (finding 7): every UMK the download carries, the current seal first, then each previous one newest first.
 * A seal that does not open is skipped; none opening is `decrypt-failed`. The caller wipes all.
 */
export function openEscrowUmks(escrowKemSeed, accountId, personId, rec) {
  const prev = Array.isArray(rec.previousUmkSeals) ? [...rec.previousUmkSeals].sort((a, b) => b.umkEpoch - a.umkEpoch) : [];
  const out = [];
  const seen = new Set();
  for (const t of [{ umkEpoch: rec.umkEpoch, umkSeal: rec.umkSeal }, ...prev]) {
    if (!Number.isSafeInteger(t?.umkEpoch) || t.umkEpoch < 1 || seen.has(t.umkEpoch)) continue;
    seen.add(t.umkEpoch);
    try {
      out.push({ umkEpoch: t.umkEpoch, ...openEscrowUmk(escrowKemSeed, accountId, personId, t.umkEpoch, t.umkSeal) });
    } catch {
      // A damaged or foreign seal costs only that epoch.
    }
  }
  if (out.length === 0) throw new SurfaceRefusal("decrypt-failed");
  return out;
}

/** The person's recovery-set public keys from the record's seeds (`people[P].recovery` minus the digest). */
export async function recoverySetOf(edSeed, mldsaXi, escrowKemSeed) {
  const k = await signerKey(edSeed, mldsaXi);
  const kem = ml_kem768_x25519.keygen(escrowKemSeed).publicKey;
  return { ...k, escrowKemPub: hex(kem), escrowKemKeyId: hex(pqKeyId(0x0001, kem)) };
}

/** The UMK proof key and the account backup recipient a UMK derives (§26.3, §31.1). */
export async function umkPublicKeys(umk) {
  const xwing = ml_kem768_x25519.keygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  return {
    umkProofKey: await signerKey(umkDerive(umk, "flagship/umk-proof/ed25519/v1"), umkDerive(umk, "flagship/umk-proof/mldsa65/v1")),
    accountBackupRecipient: { keyId: hex(pqKeyId(0x0001, xwing)), xwingPub: hex(xwing) },
  };
}

/**
 * Derive and compare (§32.1, §32.7 step 5): the record's authority and escrow KEM keys, `SHA-256(blob)` and (with the
 * UMK) the UMK proof key and account backup recipient against what `state` (the effective head body) names.
 */
export async function compareRecoveryWithState({ plaintext, blobHex, umk, state }) {
  try {
    if (plaintext.accountId !== state.accountId) return "recovery-mismatch";
    const person = state.people.find((x) => x.id === plaintext.personId);
    if (!person || person.level !== "admin" || !person.recovery) return "recovery-mismatch";
    const want = await recoverySetOf(hexToBytes(plaintext.raEdSeed), hexToBytes(plaintext.raMldsaXi), hexToBytes(plaintext.escrowKemSeed));
    const r = person.recovery;
    if (r.id !== want.id || r.edPub !== want.edPub || r.mldsaPub !== want.mldsaPub || r.escrowKemPub !== want.escrowKemPub || r.escrowKemKeyId !== want.escrowKemKeyId) return "recovery-mismatch";
    if (r.escrowDigest !== escrowDigest(blobHex)) return "recovery-mismatch";
    if (umk) {
      const u = await umkPublicKeys(umk);
      const k = state.umkProofKey;
      const b = state.accountBackupRecipient;
      if (k.id !== u.umkProofKey.id || k.edPub !== u.umkProofKey.edPub || k.mldsaPub !== u.umkProofKey.mldsaPub) return "recovery-mismatch";
      if (b.keyId !== u.accountBackupRecipient.keyId || b.xwingPub !== u.accountBackupRecipient.xwingPub) return "recovery-mismatch";
    }
    return "ok";
  } catch {
    return "recovery-mismatch";
  }
}

/**
 * The escrow anchor (§32.1 anchor fix): `states` is the verified chain from genesis (states[i] has version i + 1). The
 * record's `head` is in the chain (version 0: before genesis), and an entry after it introduces the person's set with
 * the record's authority and this blob's digest, which survives unchanged to the head. "ok" or `recovery-mismatch`.
 */
export async function escrowAnchor(states, plaintext, blobHex) {
  try {
    if (!states.length) return "recovery-mismatch";
    const hv = plaintext.head.version;
    if (hv > 0 && (states[0].stateHash !== plaintext.genesisHash || hv > states.length || states[hv - 1].stateHash !== plaintext.head.stateHash)) return "recovery-mismatch";
    const digest = escrowDigest(blobHex);
    const authority = (await signerKey(hexToBytes(plaintext.raEdSeed), hexToBytes(plaintext.raMldsaXi))).id;
    const setOf = (st) => st?.body.people.find((x) => x.id === plaintext.personId)?.recovery;
    const matches = (st) => {
      const r = setOf(st);
      return !!r && r.escrowDigest === digest && r.id === authority;
    };
    for (let i = hv; i < states.length; i++) {
      if (!matches(states[i])) continue;
      if (i > 0 && matches(states[i - 1])) continue;
      for (let j = i; j < states.length; j++) if (!matches(states[j])) return "recovery-mismatch";
      return "ok";
    }
    return "recovery-mismatch";
  } catch {
    return "recovery-mismatch";
  }
}

// ── the key-surface admin credential at rest (this origin's IndexedDB) ────

/** PRF `eval.second` for the key-surface wrap: no passphrase, but user verification at every use (D1). */
export function keySurfacePrfSalt(accountId) {
  return sha256(te.encode(`${TAG_KEY_SURFACE_PRF}|${accountId}`));
}

function keySurfaceKey(prfOut, accountId, credId) {
  return hkdf(sha256, prfOut, te.encode(TAG_KEY_SURFACE_WRAP), new Uint8Array([...hexToBytes(accountId), ...hexToBytes(credId)]), 32);
}

/** A fresh key-surface credential (software custody, §27.3): `{ stored, record, credId, recordHash }`. */
export async function newKeySurfaceCredential(now) {
  return generateBrowserCredential({ kind: "key-surface", now: () => now });
}

/**
 * What IndexedDB keeps for the account: the credential's stored form with its seed ciphertext wrapped once more under
 * the passkey's PRF output, the account's UMK ‖ SRK under the same key (orchestrator decision 2026-12-05, §32.5: a
 * browser-only owner who forgot the passphrase but kept this key surface can still set new factors, as an admin phone
 * can), the passkey's id, and the head it last accepted (the chain is verified from it). The sub-roots and the wallet
 * key are derived from them on open.
 */
export function wrapKeySurface({ stored, prfOut, accountId, personId, username, passkeyCredentialId, umk, srk, head }) {
  if (!(umk instanceof Uint8Array) || umk.length !== 32 || !(srk instanceof Uint8Array) || srk.length !== 32) throw new SurfaceRefusal("bad-encoding");
  const key = keySurfaceKey(prfOut, accountId, stored.credId);
  const iv = rand(12);
  const inner = new Uint8Array([...stored.iv, ...stored.ct]);
  const secrets = new Uint8Array(64);
  secrets.set(umk, 0);
  secrets.set(srk, 32);
  const iv2 = rand(12);
  try {
    return {
      v: STORED_KS_V,
      accountId,
      personId,
      username,
      passkeyCredentialId,
      credential: { ...stored, iv: null, ct: null },
      seedsIv: iv,
      seedsCt: gcm(key, iv, hexToBytes(stored.credId)).encrypt(inner),
      secretsIv: iv2,
      secretsCt: gcm(key, iv2, keySurfaceSecretsAad(accountId, personId)).encrypt(secrets),
      head,
    };
  } finally {
    secrets.fill(0);
    inner.fill(0);
  }
}

/** AAD of the UMK ‖ SRK wrap: the tag, the account and the person, so a record cannot be moved between them. */
function keySurfaceSecretsAad(accountId, personId) {
  return te.encode(`${TAG_KEY_SURFACE_WRAP}|umk-srk|${accountId}|${personId}`);
}

/** The credential's inner seed ciphertext (`{ iv, ct }` of its stored form), unwrapped from the passkey's wrap, for a rewrap. */
export function unwrapKeySurfaceSeeds(saved, prfOut) {
  if (!saved || saved.v !== STORED_KS_V) throw new SurfaceRefusal("unsupported-version", String(saved?.v));
  let inner;
  try {
    inner = gcm(keySurfaceKey(prfOut, saved.accountId, saved.credential.credId), saved.seedsIv, hexToBytes(saved.credential.credId)).decrypt(saved.seedsCt);
  } catch {
    throw new SurfaceRefusal("decrypt-failed");
  }
  return { iv: inner.slice(0, 12), ct: inner.slice(12) };
}

/**
 * Opens the stored key surface with the passkey's PRF output: `{ secrets, record, credId, recordHash, umk, srk,
 * subRoots, walletKey }`. The caller wipes `umk`, `srk`, `walletKey` and the credential secrets (`closeKeySurface`).
 */
export async function openKeySurface(saved, prfOut) {
  if (!saved || saved.v !== STORED_KS_V) throw new SurfaceRefusal("unsupported-version", String(saved?.v));
  const key = keySurfaceKey(prfOut, saved.accountId, saved.credential.credId);
  let inner;
  let both;
  try {
    inner = gcm(key, saved.seedsIv, hexToBytes(saved.credential.credId)).decrypt(saved.seedsCt);
    both = gcm(key, saved.secretsIv, keySurfaceSecretsAad(saved.accountId, saved.personId)).decrypt(saved.secretsCt);
  } catch {
    throw new SurfaceRefusal("decrypt-failed");
  }
  if (both.length !== 64) throw new SurfaceRefusal("bad-encoding");
  const umk = both.slice(0, 32);
  const srk = both.slice(32);
  both.fill(0);
  const secrets = await openBrowserCredential({ ...saved.credential, iv: inner.slice(0, 12), ct: inner.slice(12) });
  inner.fill(0);
  const record = saved.credential.record;
  return { secrets, record, credId: saved.credential.credId, recordHash: recordHash(record), umk, srk, subRoots: subRootsOf(srk), walletKey: walletKeyOf(umk) };
}

/** Wipes everything `openKeySurface` returned. */
export function closeKeySurface(ks) {
  if (!ks) return;
  wipeSecrets(ks.secrets);
  for (const b of [ks.umk, ks.srk, ks.walletKey]) if (b instanceof Uint8Array) b.fill(0);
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
  return surfaceCommand({ head, ks, now, nonce, op: "com.read-token", payload: { scope: "account" } });
}

/** A command v1 (§29.2) of `op` signed by the key-surface credential on `head`; the payload gets its opId (§29.4). */
export async function surfaceCommand({ head, ks, now, op, payload: fields, nonce = hex(rand(16)) }) {
  // §29.4: every op carries an opId, u64be(intentAt) ‖ 8 random bytes.
  const intent = new Uint8Array(16);
  new DataView(intent.buffer).setBigUint64(0, BigInt(now));
  intent.set(rand(8), 8);
  const payload = { ...fields, opId: hex(intent) };
  const cmd = {
    v: 1,
    op,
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
  return sortedPerms(requested.filter((p) => browserMayHold(p) && kept.includes(p)));
}
