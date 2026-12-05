// Per-device hybrid credentials in the browser (docs/architecture-v2/pq-suites.md §26.2, §27). Port of
// packages/protocol/src/credential.ts: the record and its id, the §27.2 verification order, the §27.4 proof of
// possession with its KEM confirmation, and this browser profile's own credential. R2: 32-byte ids, no `uv`, no
// checkpoint key, distinct KEM keys, a KEM confirmation over the ciphertext digests, duplicate-member-safe parsing.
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
/** The only kinds that may hold `admin` (§28.4). */
export const ADMIN_KINDS = ["phone", "key-surface"];
/** Every browser credential, with or without a passkey wrap (§27.3, D1). */
export const BROWSER_CUSTODY = "software";

const ED_PUB = 32;
const MLDSA_PUB = 1952;
const KEM_PUB = 1216;
const ED_SIG = 64;
const MLDSA_SIG = 3309;
const CRED_ID = 32;
/** 2 since R2 (no checkpoint-key seeds); a stored credential of another version is refused, never read. */
const STORED_V = 2;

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

/** True when some object in `text` (valid JSON) names a member twice (compared after unescaping), §26.8. */
export function hasDuplicateMember(text) {
  const stack = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (expectKey && top) {
        const key = JSON.parse(text.slice(i, j + 1));
        if (top.has(key)) return true;
        top.add(key);
        expectKey = false;
      }
      i = j;
    } else if (ch === "{") {
      stack.push(new Set());
      expectKey = true;
    } else if (ch === "[") {
      stack.push(null);
      expectKey = false;
    } else if (ch === "}" || ch === "]") {
      stack.pop();
      expectKey = false;
    } else if (ch === ",") {
      expectKey = stack[stack.length - 1] instanceof Set;
    }
  }
  return false;
}

/** `JSON.parse` that also refuses a duplicate member name (§26.8); throws SyntaxError for either fault. */
export function parseJsonStrict(text) {
  const v = JSON.parse(text);
  if (hasDuplicateMember(text)) throw new SyntaxError("duplicate JSON member");
  return v;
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

/** credId: SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub), all 32 bytes, lowercase hex. */
export function credentialId(edPub, mldsaPub) {
  return hex(sha256(concat(enc.encode(TAG_CREDENTIAL_ID), asBytes(edPub), asBytes(mldsaPub))));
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

const BASE_KEYS = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "v"];

/** `{ ok: true, record, credId, recordHash }` or `{ ok: false, code, got? }`. */
export function parseCredentialRecord(json) {
  let r = json;
  if (typeof json === "string") {
    try {
      r = parseJsonStrict(json);
    } catch {
      return { ok: false, code: "bad-encoding" };
    }
  }
  if (!isPlainObject(r) || !("v" in r)) return { ok: false, code: "bad-encoding" };
  if (r.v !== 1) return { ok: false, code: "unsupported-version", got: String(r.v) };
  if (typeof r.kind !== "string") return { ok: false, code: "bad-encoding" };
  if (!CREDENTIAL_KINDS.includes(r.kind)) return { ok: false, code: "unsupported-version", got: r.kind };
  const want = (r.kind === "watch" ? BASE_KEYS : [...BASE_KEYS, "kemBackupPub"]).sort();
  const have = Object.keys(r).sort();
  if (have.length !== want.length || have.some((k, i) => k !== want[i])) return { ok: false, code: "bad-encoding" };
  if (!isHex(r.edPub, ED_PUB) || !isHex(r.mldsaPub, MLDSA_PUB) || !isHex(r.kemUnlockPub, KEM_PUB)) return { ok: false, code: "bad-encoding" };
  if (r.kind !== "watch" && !isHex(r.kemBackupPub, KEM_PUB)) return { ok: false, code: "bad-encoding" };
  if (!CUSTODY_ORDER.includes(r.custody)) return { ok: false, code: "bad-encoding" };
  if (typeof r.createdAt !== "number" || !Number.isSafeInteger(r.createdAt) || r.createdAt < 0) return { ok: false, code: "bad-encoding" };
  if (!strictPoint(unhex(r.edPub)) || !kemKeyOk(unhex(r.kemUnlockPub)) || (r.kind !== "watch" && !kemKeyOk(unhex(r.kemBackupPub)))) {
    return { ok: false, code: "bad-public-key" };
  }
  if (r.kind !== "watch" && r.kemBackupPub === r.kemUnlockPub) return { ok: false, code: "bad-public-key" };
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
  // §26.2 R2: not lowercase hex is bad-encoding (step 1); a wrong length of lowercase hex is bad-signature (step 3).
  if (!/^[0-9a-f]*$/.test(sig.ed) || !/^[0-9a-f]*$/.test(sig.mldsa)) return "bad-encoding";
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

/** §27.4 (R2): HMAC over recordHash ‖ SHA-256(ctU) ‖ SHA-256(ctB); ctB with ssB or neither. */
export function kemConfirm({ accountId, credId, challenge, recordHash: rh, ssU, ctU, ssB, ctB }) {
  if (!isHex(accountId, 16) || !isHex(credId, CRED_ID) || !isHex(challenge, 32) || !isHex(rh, 32)) throw new Error("bad-encoding");
  if (!(ctU instanceof Uint8Array) || (ssB === undefined) !== (ctB === undefined)) throw new Error("bad-encoding");
  const ikm = ssB ? concat(ssU, ssB) : ssU;
  const confKey = hkdf(sha256, ikm, enc.encode(TAG_ENROL_KEM_CONFIRM), concat(unhex(accountId), unhex(credId), unhex(challenge)), 32);
  try {
    const cts = ctB ? concat(sha256(ctU), sha256(ctB)) : sha256(ctU);
    return hmacSha256(confKey, concat(enc.encode(`${TAG_ENROL_KEM_CONFIRM}|`), unhex(rh), cts));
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

/** Approver, step 3 (§27.4): "ok", "signature-missing", "bad-encoding", "pop-bad-signature" or "kem-confirm-failed". */
export function verifyEnrolmentProof({ record, accountId, challenge, transcript, ssU, ctU, ssB, ctB, pop, kemConfirm: confirm }) {
  const parsed = parseCredentialRecord(record);
  if (!parsed.ok) return parsed.code;
  if ((parsed.record.kemBackupPub === undefined) !== (ssB === undefined) || (ssB === undefined) !== (ctB === undefined)) return "kem-confirm-failed";
  const statement = popStatement(accountId, parsed.credId, parsed.recordHash, challenge, transcript);
  const v = verifyCredentialSignature(parsed.record, TAG_ENROL_POP, enc.encode(statement), pop);
  if (v === "signature-missing" || v === "bad-encoding") return v;
  if (v !== "ok") return "pop-bad-signature";
  const want = kemConfirm({ accountId, credId: parsed.credId, challenge, recordHash: parsed.recordHash, ssU, ctU, ssB, ctB });
  const got = typeof confirm === "string" ? (isHex(confirm, 32) ? unhex(confirm) : new Uint8Array(0)) : confirm;
  return equalCt(want, got) ? "ok" : "kem-confirm-failed";
}

// ── this browser's credential ─────────────────────────────────────────────

/** The record for seeds held in memory (vectors, and a credential just unwrapped). */
export async function credentialFromSecrets(secrets, kind, custody, createdAt) {
  const record = {
    v: 1,
    kind,
    edPub: hex(ed25519.getPublicKey(secrets.edSeed)),
    mldsaPub: hex(await mldsaPublicKey(secrets.mldsaSeed)),
    kemUnlockPub: hex(ml_kem768_x25519.keygen(secrets.kemUnlockSeed).publicKey),
    custody,
    createdAt,
  };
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

const SEED_FIELDS = ["edSeed", "mldsaSeed", "kemUnlockSeed", "kemBackupSeed"];

/**
 * A new credential for this browser profile ("browser" on the app origin, "key-surface" on the recovery origin).
 * Returns `{ stored, record, credId, recordHash }`; `stored` is what goes into IndexedDB: the record, and the seeds
 * (four) AES-GCM-encrypted (AAD = credId) under a fresh non-extractable key. Software custody.
 */
export async function generateBrowserCredential({ kind = "browser", now = Date.now } = {}) {
  if (kind !== "browser" && kind !== "key-surface") throw new Error("bad-kind");
  const fields = SEED_FIELDS;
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
  const fields = SEED_FIELDS;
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
  for (const f of SEED_FIELDS) secrets?.[f]?.fill(0);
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
