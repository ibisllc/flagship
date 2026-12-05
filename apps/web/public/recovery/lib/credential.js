// Per-device hybrid credentials in the browser (docs/architecture-v2/pq-suites.md §26.2, §27). Port of
// packages/protocol/src/credential.ts: the record and its id, the §27.2 verification order, the §27.4 proof of
// possession with its KEM confirmation, and this browser profile's own credential.
//
// A browser credential is generated here from the OS RNG (nothing derived from the UMK) and kept at rest
// encrypted under a non-extractable WebCrypto AES-GCM key: IndexedDB stores the CryptoKey object, whose bytes JS can
// never read. Custody label: always "software" (§27.3), passkey-protected or not.
// Vectors: packages/protocol/test-vectors/credential/ (apps/web/tests/webappCredential.test.ts).

import { ed25519, hkdf, ml_kem768_x25519, sha256, x25519 } from "../vendor/noble-post-quantum/pq-seal.js";
import { ml_dsa65 } from "../vendor/noble-post-quantum/pq-verify.js";
import { mldsaPublicKey, mldsaSign } from "./mldsaWasm.js";

export const TAG_CREDENTIAL_ID = "flagship/credential-id/v1";
export const TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1";
export const TAG_ENROL_POP = "flagship/enrol-pop/v1";
export const TAG_ENROL_KEM_CONFIRM = "flagship/enrol-kem-confirm/v1";
const SUITE_TAG = "flagship/hybrid-sig/ed25519-mldsa65/v1";
const SUITE_ID = 0x0002;

export const CREDENTIAL_KINDS = ["phone", "watch", "browser", "key-surface", "share"];
/** Weakest first (§27.3). */
export const CUSTODY_ORDER = ["software", "hardware-wrapped", "hardware"];
/** §27.1 `uv` (O-12): a live user verification at every signature, or not. */
export const UV_VALUES = ["per-use", "none"];
/** Kinds whose record carries a checkpoint key (§27.1, O-13). */
export const CHECKPOINT_KEY_KINDS = ["phone", "key-surface"];
/** Every browser credential, with or without a passkey wrap (§27.3, D1). */
export const BROWSER_CUSTODY = "software";

const ED_PUB = 32;
const MLDSA_PUB = 1952;
const KEM_PUB = 1216;
const ED_SIG = 64;
const MLDSA_SIG = 3309;
const CRED_ID = 16;
const STORED_V = 1;

const enc = new TextEncoder();
const HEX = /^(?:[0-9a-f]{2})*$/;
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const isHex = (s, n) => typeof s === "string" && s.length === n * 2 && HEX.test(s);
const asBytes = (b) => (typeof b === "string" ? unhex(b) : b);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function equalCt(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function isPlainObject(x) {
  return typeof x === "object" && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
}

// ── keys ──────────────────────────────────────────────────────────────────

function strictPoint(b) {
  try {
    const p = ed25519.Point.fromBytes(b, false);
    return p.toBytes().every((x, i) => x === b[i]) && !p.isSmallOrder() && p.isTorsionFree();
  } catch {
    return false;
  }
}

const X25519_PROBE = new Uint8Array(32).fill(0x5a);

function kemKeyOk(pk) {
  if (pk.length !== KEM_PUB) return false;
  for (let i = 0; i < 1152; i += 3) {
    if ((pk[i] | ((pk[i + 1] & 0x0f) << 8)) >= 3329) return false;
    if (((pk[i + 1] >> 4) | (pk[i + 2] << 4)) >= 3329) return false;
  }
  try {
    x25519.getSharedSecret(X25519_PROBE, pk.subarray(1184));
    return true;
  } catch {
    return false;
  }
}

function hybridMessage(pk, purpose, payload) {
  const tag = enc.encode(SUITE_TAG);
  const p = enc.encode(purpose);
  const n = payload.length;
  return concat(Uint8Array.of(tag.length), tag, Uint8Array.of(SUITE_ID >> 8, SUITE_ID & 0xff), pk, Uint8Array.of(p.length), p,
    Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff), payload);
}

// ── ids and the record (§26.2, §27.1) ─────────────────────────────────────

/** credId: SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16], lowercase hex. */
export function credentialId(edPub, mldsaPub) {
  return hex(sha256(concat(enc.encode(TAG_CREDENTIAL_ID), asBytes(edPub), asBytes(mldsaPub))).slice(0, CRED_ID));
}

/** Canonical JSON of a valid record: keys sorted, every value an enum, lowercase hex, an integer or such an object. */
function canonicalRecord(r) {
  const keys = Object.keys(r).sort();
  const val = (x) => (typeof x === "number" ? String(x) : typeof x === "object" ? canonicalRecord(x) : `"${x}"`);
  return "{" + keys.map((k) => `"${k}":${val(r[k])}`).join(",") + "}";
}

/** recordHash = SHA-256(lp8("flagship/credential-record/v1") ‖ canonicalJson(record)), lowercase hex. */
export function recordHash(record) {
  const tag = enc.encode(TAG_CREDENTIAL_RECORD);
  return hex(sha256(concat(Uint8Array.of(tag.length), tag, enc.encode(canonicalRecord(record)))));
}

const BASE_KEYS = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "uv", "v"];

/** `{ ok: true, record, credId, recordHash }` or `{ ok: false, code, got? }`. */
export function parseCredentialRecord(json) {
  let r = json;
  if (typeof json === "string") {
    try {
      r = JSON.parse(json);
    } catch {
      return { ok: false, code: "bad-encoding" };
    }
  }
  if (!isPlainObject(r) || !("v" in r)) return { ok: false, code: "bad-encoding" };
  if (r.v !== 1) return { ok: false, code: "unsupported-version", got: String(r.v) };
  if (typeof r.kind !== "string") return { ok: false, code: "bad-encoding" };
  if (!CREDENTIAL_KINDS.includes(r.kind)) return { ok: false, code: "unsupported-version", got: r.kind };
  const hasCkpt = CHECKPOINT_KEY_KINDS.includes(r.kind);
  const want = (r.kind === "watch" ? BASE_KEYS : [...BASE_KEYS, "kemBackupPub", ...(hasCkpt ? ["checkpointKey"] : [])]).sort();
  const have = Object.keys(r).sort();
  if (have.length !== want.length || have.some((k, i) => k !== want[i])) return { ok: false, code: "bad-encoding" };
  if (!isHex(r.edPub, ED_PUB) || !isHex(r.mldsaPub, MLDSA_PUB) || !isHex(r.kemUnlockPub, KEM_PUB)) return { ok: false, code: "bad-encoding" };
  if (r.kind !== "watch" && !isHex(r.kemBackupPub, KEM_PUB)) return { ok: false, code: "bad-encoding" };
  if (!CUSTODY_ORDER.includes(r.custody)) return { ok: false, code: "bad-encoding" };
  if (!UV_VALUES.includes(r.uv)) return { ok: false, code: "bad-encoding" };
  if (typeof r.createdAt !== "number" || !Number.isSafeInteger(r.createdAt) || r.createdAt < 0) return { ok: false, code: "bad-encoding" };
  const ck = r.checkpointKey;
  if (hasCkpt) {
    if (!isPlainObject(ck) || Object.keys(ck).sort().join(",") !== "edPub,mldsaPub") return { ok: false, code: "bad-encoding" };
    if (!isHex(ck.edPub, ED_PUB) || !isHex(ck.mldsaPub, MLDSA_PUB)) return { ok: false, code: "bad-encoding" };
  }
  if (!strictPoint(unhex(r.edPub)) || !kemKeyOk(unhex(r.kemUnlockPub)) || (r.kind !== "watch" && !kemKeyOk(unhex(r.kemBackupPub)))) {
    return { ok: false, code: "bad-public-key" };
  }
  if (hasCkpt && (!strictPoint(unhex(ck.edPub)) || ck.edPub === r.edPub || ck.mldsaPub === r.mldsaPub)) return { ok: false, code: "bad-public-key" };
  return { ok: true, record: r, credId: credentialId(r.edPub, r.mldsaPub), recordHash: recordHash(r) };
}

export function custodyMeets(label, min) {
  const a = CUSTODY_ORDER.indexOf(label);
  const b = CUSTODY_ORDER.indexOf(min);
  return a >= 0 && b >= 0 && a >= b;
}

// ── verification (§27.2) ──────────────────────────────────────────────────

function sigMissing(sig) {
  if (!isPlainObject(sig)) return "signature-missing";
  if (sig.ed === undefined || sig.ed === "" || sig.mldsa === undefined || sig.mldsa === "") return "signature-missing";
  const keys = Object.keys(sig).sort();
  if (keys.join(",") !== "cred,ed,mldsa") return "bad-encoding";
  if (!isHex(sig.cred, CRED_ID) || typeof sig.ed !== "string" || typeof sig.mldsa !== "string") return "bad-encoding";
  return null;
}

/** §27.2 steps 1 and 3-5 against one credential's keys; `sig.cred` must be these keys' id ("signer-unknown"). */
export function verifyCredentialSignature(keys, purpose, payload, sig) {
  const missing = sigMissing(sig);
  if (missing) return missing;
  const ed = asBytes(keys.edPub);
  const ml = asBytes(keys.mldsaPub);
  if (ed.length !== ED_PUB || ml.length !== MLDSA_PUB || !strictPoint(ed)) return "bad-public-key";
  if (sig.cred !== credentialId(ed, ml)) return "signer-unknown";
  if (!HEX.test(sig.ed) || !HEX.test(sig.mldsa)) return "bad-encoding";
  if (sig.ed.length !== ED_SIG * 2 || sig.mldsa.length !== MLDSA_SIG * 2) return "bad-signature";
  const m = hybridMessage(concat(ed, ml), purpose, payload);
  const edSig = unhex(sig.ed);
  let edOk = false;
  let mlOk = false;
  try {
    edOk = strictPoint(edSig.subarray(0, 32)) && ed25519.verify(edSig, m, ed, { zip215: false });
  } catch {
    edOk = false;
  }
  try {
    mlOk = ml_dsa65.verify(unhex(sig.mldsa), m, ml, { context: enc.encode(SUITE_TAG) });
  } catch {
    mlOk = false;
  }
  if (edOk && mlOk) return "ok";
  return edOk || mlOk ? "mixed-credential" : "bad-signature";
}

/** §27.2 in full: `known` maps credId → { edPub, mldsaPub } (the credentials of the state used for the check). */
export function verifyCredentialSignatureAmong(known, purpose, payload, sig) {
  const missing = sigMissing(sig);
  if (missing) return missing;
  const keys = known.get(sig.cred);
  if (!keys) return "signer-unknown";
  return verifyCredentialSignature(keys, purpose, payload, sig);
}

// ── proof of possession and KEM confirmation (§27.4) ──────────────────────

export function popStatement(accountId, credId, recHash, challenge, transcript) {
  if (!isHex(accountId, 16) || !isHex(credId, CRED_ID) || !isHex(recHash, 32) || !isHex(challenge, 32)) throw new Error("bad-encoding");
  if (transcript !== null && !isHex(transcript, 32)) throw new Error("bad-encoding");
  return [TAG_ENROL_POP, accountId, credId, recHash, challenge, transcript ?? "none"].join("|");
}

function hmacSha256(key, msg) {
  const k = key.length > 64 ? sha256(key) : key;
  const pad = (b) => {
    const out = new Uint8Array(64).fill(b);
    for (let i = 0; i < k.length; i++) out[i] ^= k[i];
    return out;
  };
  return sha256(concat(pad(0x5c), sha256(concat(pad(0x36), msg))));
}

export function kemConfirm({ accountId, credId, challenge, recordHash: rh, ssU, ssB }) {
  if (!isHex(accountId, 16) || !isHex(credId, CRED_ID) || !isHex(challenge, 32) || !isHex(rh, 32)) throw new Error("bad-encoding");
  const ikm = ssB ? concat(ssU, ssB) : ssU;
  const confKey = hkdf(sha256, ikm, enc.encode(TAG_ENROL_KEM_CONFIRM), concat(unhex(accountId), unhex(credId), unhex(challenge)), 32);
  try {
    return hmacSha256(confKey, concat(enc.encode(`${TAG_ENROL_KEM_CONFIRM}|`), unhex(rh)));
  } finally {
    confKey.fill(0);
  }
}

/** Approver, step 1: one X-Wing encapsulation per KEM key in the record; `eseeds` (64 bytes each) for vectors only. */
export function kemConfirmChallenge(record, eseeds) {
  const encap = (pkHex, eseed) => {
    const { cipherText, sharedSecret } = eseed ? ml_kem768_x25519.encapsulate(unhex(pkHex), eseed) : ml_kem768_x25519.encapsulate(unhex(pkHex));
    return { ct: cipherText, ss: sharedSecret };
  };
  const u = encap(record.kemUnlockPub, eseeds?.unlock);
  if (record.kemBackupPub === undefined) return { ctU: u.ct, ssU: u.ss };
  const b = encap(record.kemBackupPub, eseeds?.backup);
  return { ctU: u.ct, ssU: u.ss, ctB: b.ct, ssB: b.ss };
}

/** New device, step 2: decapsulate and compute kemConfirm. */
export function kemConfirmRespond({ kemUnlockSeed, kemBackupSeed }, p) {
  const ssU = ml_kem768_x25519.decapsulate(p.ctU, kemUnlockSeed);
  const ssB = p.ctB ? ml_kem768_x25519.decapsulate(p.ctB, kemBackupSeed) : undefined;
  try {
    return kemConfirm({ ...p, ssU, ssB });
  } finally {
    ssU.fill(0);
    ssB?.fill(0);
  }
}

/** Verifies `{ ed, mldsa }` under a record's checkpoint key (§27.1, §28.7). */
export function verifyCheckpointKeySignature(record, purpose, payload, sig) {
  const ck = record.checkpointKey;
  if (!ck) return "signer-unknown";
  if (!isPlainObject(sig)) return "signature-missing";
  if (sig.ed === undefined || sig.ed === "" || sig.mldsa === undefined || sig.mldsa === "") return "signature-missing";
  if (typeof sig.ed !== "string" || typeof sig.mldsa !== "string") return "bad-encoding";
  return verifyCredentialSignature(ck, purpose, payload, { cred: credentialId(ck.edPub, ck.mldsaPub), ed: sig.ed, mldsa: sig.mldsa });
}

/**
 * Approver, step 3 (§27.4): "ok", "signature-missing", "bad-encoding", "pop-bad-signature" or "kem-confirm-failed".
 * `popCheckpoint` (the checkpoint key's `{ ed, mldsa }` over the same statement) is required exactly when the record
 * has a checkpoint key.
 */
export function verifyEnrolmentProof({ record, accountId, challenge, transcript, ssU, ssB, pop, popCheckpoint, kemConfirm: confirm }) {
  const parsed = parseCredentialRecord(record);
  if (!parsed.ok) return parsed.code;
  if ((parsed.record.kemBackupPub === undefined) !== (ssB === undefined)) return "kem-confirm-failed";
  const statement = popStatement(accountId, parsed.credId, parsed.recordHash, challenge, transcript);
  const v = verifyCredentialSignature(parsed.record, TAG_ENROL_POP, enc.encode(statement), pop);
  if (v === "signature-missing" || v === "bad-encoding") return v;
  if (v !== "ok") return "pop-bad-signature";
  if ((parsed.record.checkpointKey === undefined) !== (popCheckpoint === undefined)) return "pop-bad-signature";
  if (parsed.record.checkpointKey && verifyCheckpointKeySignature(parsed.record, TAG_ENROL_POP, enc.encode(statement), popCheckpoint) !== "ok") {
    return "pop-bad-signature";
  }
  const want = kemConfirm({ accountId, credId: parsed.credId, challenge, recordHash: parsed.recordHash, ssU, ssB });
  const got = typeof confirm === "string" ? (isHex(confirm, 32) ? unhex(confirm) : new Uint8Array(0)) : confirm;
  return equalCt(want, got) ? "ok" : "kem-confirm-failed";
}

// ── this browser's credential ─────────────────────────────────────────────

/** The record for seeds held in memory (vectors, and a credential just unwrapped). */
export async function credentialFromSecrets(secrets, kind, custody, createdAt, uv = "none") {
  const record = {
    v: 1,
    kind,
    edPub: hex(ed25519.getPublicKey(secrets.edSeed)),
    mldsaPub: hex(await mldsaPublicKey(secrets.mldsaSeed)),
    kemUnlockPub: hex(ml_kem768_x25519.keygen(secrets.kemUnlockSeed).publicKey),
    custody,
    uv,
    createdAt,
  };
  if (CHECKPOINT_KEY_KINDS.includes(kind)) {
    if (!secrets.ckptEdSeed || !secrets.ckptMldsaSeed) throw new Error("checkpoint key seeds required");
    record.checkpointKey = { edPub: hex(ed25519.getPublicKey(secrets.ckptEdSeed)), mldsaPub: hex(await mldsaPublicKey(secrets.ckptMldsaSeed)) };
  }
  if (kind !== "watch") record.kemBackupPub = hex(ml_kem768_x25519.keygen(secrets.kemBackupSeed).publicKey);
  const p = parseCredentialRecord(record);
  if (!p.ok) throw new Error(p.code);
  return p;
}

/** Signs with seeds in memory; `deterministic` (vectors) makes the ML-DSA half deterministic. */
export async function signCredential(secrets, purpose, payload, { deterministic = false } = {}) {
  const ed = ed25519.getPublicKey(secrets.edSeed);
  const ml = await mldsaPublicKey(secrets.mldsaSeed);
  const m = hybridMessage(concat(ed, ml), purpose, payload);
  const sig = {
    cred: credentialId(ed, ml),
    ed: hex(ed25519.sign(m, secrets.edSeed)),
    mldsa: hex(await mldsaSign(secrets.mldsaSeed, m, enc.encode(SUITE_TAG), { deterministic })),
  };
  const v = verifyCredentialSignature({ edPub: ed, mldsaPub: ml }, purpose, payload, sig);
  if (v !== "ok") throw Object.assign(new Error(v), { code: v });
  return sig;
}

/** Signs with the checkpoint key's seeds (§28.7 checkpoints, the enrolment `popCheckpoint`): `{ ed, mldsa }`. */
export async function signWithCheckpointKey(secrets, purpose, payload, opts = {}) {
  if (!secrets.ckptEdSeed || !secrets.ckptMldsaSeed) throw new Error("no checkpoint key");
  const s = await signCredential({ edSeed: secrets.ckptEdSeed, mldsaSeed: secrets.ckptMldsaSeed }, purpose, payload, opts);
  return { ed: s.ed, mldsa: s.mldsa };
}

const SEED_FIELDS = ["edSeed", "mldsaSeed", "kemUnlockSeed", "kemBackupSeed"];
const CKPT_FIELDS = ["ckptEdSeed", "ckptMldsaSeed"];
const fieldsFor = (kind) => (CHECKPOINT_KEY_KINDS.includes(kind) ? [...SEED_FIELDS, ...CKPT_FIELDS] : SEED_FIELDS);

/**
 * A new credential for this browser profile ("browser" on the app origin, "key-surface" on the recovery origin).
 * Returns `{ stored, record, credId, recordHash }`; `stored` is what goes into IndexedDB: the record, and the seeds
 * (four, plus the checkpoint key's two for "key-surface") AES-GCM-encrypted (AAD = credId) under a fresh
 * non-extractable key. Software custody, so `uv` is "none".
 */
export async function generateBrowserCredential({ kind = "browser", now = Date.now } = {}) {
  if (kind !== "browser" && kind !== "key-surface") throw new Error("bad-kind");
  const fields = fieldsFor(kind);
  const secrets = Object.fromEntries(fields.map((f) => [f, crypto.getRandomValues(new Uint8Array(32))]));
  try {
    const p = await credentialFromSecrets(secrets, kind, BROWSER_CUSTODY, now());
    const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = concat(...fields.map((f) => secrets[f]));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: unhex(p.credId) }, wrapKey, plain));
    plain.fill(0);
    const stored = { v: STORED_V, record: p.record, credId: p.credId, wrapKey, iv, ct };
    return { stored, record: p.record, credId: p.credId, recordHash: p.recordHash };
  } finally {
    for (const f of fields) secrets[f].fill(0);
  }
}

/** Opens a stored credential's seeds for one operation; the caller wipes them (`wipeSecrets`). */
export async function openBrowserCredential(stored) {
  if (!stored || stored.v !== STORED_V) throw Object.assign(new Error("unsupported-version"), { code: "unsupported-version", got: String(stored?.v) });
  const p = parseCredentialRecord(stored.record);
  if (!p.ok || p.credId !== stored.credId) throw Object.assign(new Error("bad-encoding"), { code: "bad-encoding" });
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: stored.iv, additionalData: unhex(stored.credId) }, stored.wrapKey, stored.ct));
  const fields = fieldsFor(p.record.kind);
  if (plain.length !== fields.length * 32) {
    plain.fill(0);
    throw Object.assign(new Error("bad-encoding"), { code: "bad-encoding" });
  }
  const out = Object.fromEntries(fields.map((f, i) => [f, plain.slice(i * 32, i * 32 + 32)]));
  plain.fill(0);
  return out;
}

async function kvOf(kv) {
  if (kv) return kv;
  const { kvGet, kvPut } = await import("../keystore.js");
  return { get: kvGet, put: kvPut };
}

/** Keeps a stored credential in IndexedDB under `recordKey` (the CryptoKey object itself, never its bytes). */
export async function saveBrowserCredential(recordKey, stored, kv) {
  await (await kvOf(kv)).put(recordKey, stored);
}

/** The stored credential under `recordKey`, or null; a record of another version is refused, never read. */
export async function loadBrowserCredential(recordKey, kv) {
  const rec = await (await kvOf(kv)).get(recordKey);
  if (!rec) return null;
  if (rec.v !== STORED_V) throw Object.assign(new Error("unsupported-version"), { code: "unsupported-version", got: String(rec.v) });
  return rec;
}

export function wipeSecrets(secrets) {
  for (const f of [...SEED_FIELDS, ...CKPT_FIELDS]) secrets?.[f]?.fill(0);
}

/** Signs `payload` under `purpose` with a stored browser credential; the seeds live only for this call. */
export async function signWithBrowserCredential(stored, purpose, payload) {
  const s = await openBrowserCredential(stored);
  try {
    return await signCredential(s, purpose, payload);
  } finally {
    wipeSecrets(s);
  }
}
