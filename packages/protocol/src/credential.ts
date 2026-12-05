/**
 * Per-device hybrid credentials (docs/architecture-v2/pq-suites.md §26.2, §27): the credential record and its id,
 * signing and verification with the §27.2 refusal order, the custody labels, and the enrolment proof of possession
 * with its KEM confirmation (§27.4). Vectors: test-vectors/credential/ (scripts/q01-vectors/credential.mjs).
 *
 * One version only (§26.1): any other `v` or `kind` is refused with `unsupported-version`, never read.
 */
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";
import {
  HYBRID_SEAL_PUBLIC_KEY_LEN,
  HYBRID_SEAL_RANDOMNESS_LEN,
  TAG_HYBRID_SIG_ED25519_MLDSA65_V1,
  ed25519VerifyStrict,
  hybridSealKeygen,
  hybridSigKeygen,
  hybridSigMessage,
  parseHybridSealPublicKey,
  parseHybridSigPublicKey,
} from "./pqHybrid.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_CREDENTIAL_ID = "flagship/credential-id/v1";
export const TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1";
export const TAG_ENROL_POP = "flagship/enrol-pop/v1";
export const TAG_ENROL_KEM_CONFIRM = "flagship/enrol-kem-confirm/v1";

export const CREDENTIAL_KINDS = ["phone", "watch", "browser", "key-surface", "share"] as const;
export type CredentialKind = (typeof CREDENTIAL_KINDS)[number];

/** Weakest first (§27.3): a label compares by its index. */
export const CUSTODY_ORDER = ["software", "hardware-wrapped", "hardware"] as const;
export type Custody = (typeof CUSTODY_ORDER)[number];

/** §27.1 `uv` (owner decision O-12): a live user verification at every signature, or not. */
export const UV_VALUES = ["per-use", "none"] as const;
export type CredentialUv = (typeof UV_VALUES)[number];

/** Kinds whose record carries a checkpoint key (§27.1, owner decision O-13). */
export const CHECKPOINT_KEY_KINDS: readonly CredentialKind[] = ["phone", "key-surface"];

export const CREDENTIAL_ED_PUB_LEN = 32;
export const CREDENTIAL_MLDSA_PUB_LEN = 1952;
export const CREDENTIAL_ED_SIG_LEN = 64;
export const CREDENTIAL_MLDSA_SIG_LEN = 3309;
export const CREDENTIAL_ID_LEN = 16;

export interface CredentialRecord {
  v: 1;
  kind: CredentialKind;
  edPub: string;
  mldsaPub: string;
  kemUnlockPub: string;
  /** Absent for `watch`, required for every other kind. */
  kemBackupPub?: string;
  custody: Custody;
  uv: CredentialUv;
  /** The no-prompt checkpoint key (§27.1): required for `phone` and `key-surface`, absent otherwise. */
  checkpointKey?: { edPub: string; mldsaPub: string };
  createdAt: number;
}

/** The wire signature object every credential-signed structure carries (§27.2). */
export interface CredentialSig {
  cred: string;
  ed: string;
  mldsa: string;
}

export type CredentialRefusal =
  | "unsupported-version"
  | "bad-encoding"
  | "bad-public-key"
  | "signature-missing"
  | "bad-signature"
  | "mixed-credential"
  | "signer-unknown"
  | "pop-bad-signature"
  | "kem-confirm-failed";

export type ParsedCredential =
  | { ok: true; record: CredentialRecord; credId: string; recordHash: string }
  | { ok: false; code: CredentialRefusal; got?: string };

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const HEX = /^(?:[0-9a-f]{2})*$/;

function unhex(s: string): Bytes {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function isHex(s: unknown, bytes: number): s is string {
  return typeof s === "string" && s.length === bytes * 2 && HEX.test(s);
}

function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function equalCt(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

const asBytes = (b: Bytes | string): Bytes => (typeof b === "string" ? unhex(b) : b);

// ── ids (§26.2, §27.1) ─────────────────────────────────────────────────────

/** `credId` (and `signerKeyId`): SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16], lowercase hex. */
export function credentialId(edPub: Bytes | string, mldsaPub: Bytes | string): string {
  const ed = asBytes(edPub);
  const ml = asBytes(mldsaPub);
  if (ed.length !== CREDENTIAL_ED_PUB_LEN || ml.length !== CREDENTIAL_MLDSA_PUB_LEN) throw new Error("credentialId: key length");
  return hex(sha256(concat(enc.encode(TAG_CREDENTIAL_ID), ed, ml)).slice(0, CREDENTIAL_ID_LEN));
}

/** `recordHash` = SHA-256(lp8("flagship/credential-record/v1") ‖ canonicalJson(record)), lowercase hex. */
export function recordHash(record: CredentialRecord): string {
  const tag = enc.encode(TAG_CREDENTIAL_RECORD);
  return hex(sha256(concat(Uint8Array.of(tag.length), tag, enc.encode(canonicalJson(record)))));
}

// ── the record (§27.1) ─────────────────────────────────────────────────────

const BASE_KEYS = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "uv", "v"];

function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
}

/**
 * Parses and validates a credential record (a JSON value, or its text). Order: shape, `v`, `kind`, the field set,
 * encodings, then the public keys.
 */
export function parseCredentialRecord(json: unknown): ParsedCredential {
  let r: unknown = json;
  if (typeof json === "string") {
    try {
      r = JSON.parse(json);
    } catch {
      return { ok: false, code: "bad-encoding" };
    }
  }
  if (!isPlainObject(r)) return { ok: false, code: "bad-encoding" };
  if (!("v" in r)) return { ok: false, code: "bad-encoding" };
  if (r.v !== 1) return { ok: false, code: "unsupported-version", got: String(r.v) };
  if (typeof r.kind !== "string") return { ok: false, code: "bad-encoding" };
  if (!(CREDENTIAL_KINDS as readonly string[]).includes(r.kind)) return { ok: false, code: "unsupported-version", got: r.kind };
  const hasCkpt = CHECKPOINT_KEY_KINDS.includes(r.kind as CredentialKind);
  const want = (r.kind === "watch" ? BASE_KEYS : [...BASE_KEYS, "kemBackupPub", ...(hasCkpt ? ["checkpointKey"] : [])]).sort();
  const have = Object.keys(r).sort();
  if (have.length !== want.length || have.some((k, i) => k !== want[i])) return { ok: false, code: "bad-encoding" };
  if (!isHex(r.edPub, CREDENTIAL_ED_PUB_LEN) || !isHex(r.mldsaPub, CREDENTIAL_MLDSA_PUB_LEN)) return { ok: false, code: "bad-encoding" };
  if (!isHex(r.kemUnlockPub, HYBRID_SEAL_PUBLIC_KEY_LEN)) return { ok: false, code: "bad-encoding" };
  if (r.kind !== "watch" && !isHex(r.kemBackupPub, HYBRID_SEAL_PUBLIC_KEY_LEN)) return { ok: false, code: "bad-encoding" };
  if (typeof r.custody !== "string" || !(CUSTODY_ORDER as readonly string[]).includes(r.custody)) return { ok: false, code: "bad-encoding" };
  if (typeof r.uv !== "string" || !(UV_VALUES as readonly string[]).includes(r.uv)) return { ok: false, code: "bad-encoding" };
  if (typeof r.createdAt !== "number" || !Number.isSafeInteger(r.createdAt) || r.createdAt < 0) return { ok: false, code: "bad-encoding" };
  const ck = r.checkpointKey as Record<string, unknown> | undefined;
  if (hasCkpt) {
    if (!isPlainObject(ck)) return { ok: false, code: "bad-encoding" };
    const ckKeys = Object.keys(ck).sort();
    if (ckKeys.length !== 2 || ckKeys[0] !== "edPub" || ckKeys[1] !== "mldsaPub") return { ok: false, code: "bad-encoding" };
    if (!isHex(ck.edPub, CREDENTIAL_ED_PUB_LEN) || !isHex(ck.mldsaPub, CREDENTIAL_MLDSA_PUB_LEN)) return { ok: false, code: "bad-encoding" };
  }
  try {
    parseHybridSigPublicKey(concat(unhex(r.edPub), unhex(r.mldsaPub)));
    if (hasCkpt) {
      parseHybridSigPublicKey(concat(unhex(ck!.edPub as string), unhex(ck!.mldsaPub as string)));
      if (ck!.edPub === r.edPub || ck!.mldsaPub === r.mldsaPub) throw new Error("checkpoint key equals the signing pair");
    }
    parseHybridSealPublicKey(unhex(r.kemUnlockPub as string));
    if (r.kind !== "watch") parseHybridSealPublicKey(unhex(r.kemBackupPub as string));
  } catch {
    return { ok: false, code: "bad-public-key" };
  }
  const record = r as unknown as CredentialRecord;
  return { ok: true, record, credId: credentialId(record.edPub, record.mldsaPub), recordHash: recordHash(record) };
}

/** True when `label` is at least `min` in CUSTODY_ORDER (§27.3 `policy.minCustody`). */
export function custodyMeets(label: Custody, min: Custody): boolean {
  return CUSTODY_ORDER.indexOf(label) >= CUSTODY_ORDER.indexOf(min);
}

/** The label of a credential whose two halves have custodies `a` and `b`: the weaker one (§27.3). */
export function weakerCustody(a: Custody, b: Custody): Custody {
  return custodyMeets(a, b) ? b : a;
}

// ── secrets and records ────────────────────────────────────────────────────

/** A credential's private seeds: Ed25519 RFC 8032 seed, ML-DSA-65 ξ, and the X-Wing seeds. */
export interface CredentialSecrets {
  edSeed: Bytes;
  mldsaSeed: Bytes;
  kemUnlockSeed: Bytes;
  /** Absent for `watch`. */
  kemBackupSeed?: Bytes;
  /** The checkpoint key's seeds (§27.1): present for `phone` and `key-surface`. */
  ckptEdSeed?: Bytes;
  ckptMldsaSeed?: Bytes;
}

/** Fresh, independent seeds from the OS RNG (§27.1: nothing is derived from the UMK or any account secret). */
export function generateCredentialSecrets(kind: CredentialKind): CredentialSecrets {
  const r = (): Bytes => crypto.getRandomValues(new Uint8Array(32));
  const s: CredentialSecrets = { edSeed: r(), mldsaSeed: r(), kemUnlockSeed: r() };
  if (kind !== "watch") s.kemBackupSeed = r();
  if (CHECKPOINT_KEY_KINDS.includes(kind)) {
    s.ckptEdSeed = r();
    s.ckptMldsaSeed = r();
  }
  return s;
}

/** The record for software-held seeds (vectors, the browser, a wrapped seed once opened). */
export function credentialFromSecrets(
  secrets: CredentialSecrets,
  kind: CredentialKind,
  custody: Custody,
  createdAt: number,
  uv: CredentialUv = "none",
): { record: CredentialRecord; credId: string; recordHash: string } {
  const pk = hybridSigKeygen(secrets.edSeed, secrets.mldsaSeed).publicKey;
  const record: CredentialRecord = {
    v: 1,
    kind,
    edPub: hex(pk.subarray(0, CREDENTIAL_ED_PUB_LEN)),
    mldsaPub: hex(pk.subarray(CREDENTIAL_ED_PUB_LEN)),
    kemUnlockPub: hex(hybridSealKeygen(secrets.kemUnlockSeed).publicKey),
    custody,
    uv,
    createdAt,
  };
  if (CHECKPOINT_KEY_KINDS.includes(kind)) {
    if (!secrets.ckptEdSeed || !secrets.ckptMldsaSeed) throw new Error("credentialFromSecrets: checkpoint key seeds required");
    const ck = hybridSigKeygen(secrets.ckptEdSeed, secrets.ckptMldsaSeed).publicKey;
    record.checkpointKey = { edPub: hex(ck.subarray(0, CREDENTIAL_ED_PUB_LEN)), mldsaPub: hex(ck.subarray(CREDENTIAL_ED_PUB_LEN)) };
  }
  if (kind !== "watch") {
    if (!secrets.kemBackupSeed) throw new Error("credentialFromSecrets: kemBackupSeed required");
    record.kemBackupPub = hex(hybridSealKeygen(secrets.kemBackupSeed).publicKey);
  }
  const parsed = parseCredentialRecord(record);
  if (!parsed.ok) throw new Error(`credentialFromSecrets: ${parsed.code}`);
  return { record, credId: parsed.credId, recordHash: parsed.recordHash };
}

// ── signing and verification (§27.2) ───────────────────────────────────────

/** Signs `payload` under `purpose` with software seeds; `deterministic` (vectors) uses ML-DSA rnd = 0^32. */
export function signCredential(
  secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed">,
  purpose: string,
  payload: Bytes,
  opts: { deterministic?: boolean } = {},
): CredentialSig {
  const pk = hybridSigKeygen(secrets.edSeed, secrets.mldsaSeed).publicKey;
  const m = hybridSigMessage(pk, purpose, payload);
  const ml = ml_dsa65.keygen(secrets.mldsaSeed);
  try {
    const mlSig = ml_dsa65.sign(m, ml.secretKey, {
      context: enc.encode(TAG_HYBRID_SIG_ED25519_MLDSA65_V1),
      ...(opts.deterministic ? { extraEntropy: false as const } : {}),
    });
    return {
      cred: credentialId(pk.subarray(0, CREDENTIAL_ED_PUB_LEN), pk.subarray(CREDENTIAL_ED_PUB_LEN)),
      ed: hex(ed25519.sign(m, secrets.edSeed)),
      mldsa: hex(mlSig),
    };
  } finally {
    ml.secretKey.fill(0);
  }
}

/** A bare hybrid signature `{ ed, mldsa }` by a key that is not the credential's signing pair (the checkpoint key). */
export interface HybridHalves {
  ed: string;
  mldsa: string;
}

/** Signs with the checkpoint key's seeds (§27.1, §28.7, the enrolment `popCheckpoint`). */
export function signWithCheckpointKey(
  secrets: Pick<CredentialSecrets, "ckptEdSeed" | "ckptMldsaSeed">,
  purpose: string,
  payload: Bytes,
  opts: { deterministic?: boolean } = {},
): HybridHalves {
  if (!secrets.ckptEdSeed || !secrets.ckptMldsaSeed) throw new Error("signWithCheckpointKey: no checkpoint key");
  const s = signCredential({ edSeed: secrets.ckptEdSeed, mldsaSeed: secrets.ckptMldsaSeed }, purpose, payload, opts);
  return { ed: s.ed, mldsa: s.mldsa };
}

/** Verifies `{ ed, mldsa }` under a record's checkpoint key (§27.2 steps 3-5; `signature-missing`, `bad-encoding`). */
export function verifyCheckpointKeySignature(record: CredentialRecord, purpose: string, payload: Bytes, sig: unknown): "ok" | CredentialRefusal {
  const ck = record.checkpointKey;
  if (!ck) return "signer-unknown";
  if (!isPlainObject(sig)) return "signature-missing";
  if (sig.ed === undefined || sig.ed === "" || sig.mldsa === undefined || sig.mldsa === "") return "signature-missing";
  if (typeof sig.ed !== "string" || typeof sig.mldsa !== "string") return "bad-encoding";
  return verifyCredentialSignature(ck, purpose, payload, { cred: credentialId(ck.edPub, ck.mldsaPub), ed: sig.ed, mldsa: sig.mldsa });
}

/**
 * Signs when the two halves live apart (a Secure Enclave or Keystore ML-DSA key, a wrapped Ed25519 seed): both
 * sign the same M' (§5.2). The result is verified before it is returned.
 */
export async function signCredentialSplit(
  keys: { edPub: Bytes | string; mldsaPub: Bytes | string },
  purpose: string,
  payload: Bytes,
  edSign: (m: Bytes) => Promise<Bytes> | Bytes,
  mldsaSign: (m: Bytes, context: Bytes) => Promise<Bytes> | Bytes,
): Promise<CredentialSig> {
  const ed = asBytes(keys.edPub);
  const ml = asBytes(keys.mldsaPub);
  const m = hybridSigMessage(concat(ed, ml), purpose, payload);
  const sig: CredentialSig = {
    cred: credentialId(ed, ml),
    ed: hex(await edSign(m)),
    mldsa: hex(await mldsaSign(m, enc.encode(TAG_HYBRID_SIG_ED25519_MLDSA65_V1))),
  };
  const v = verifyCredentialSignature({ edPub: ed, mldsaPub: ml }, purpose, payload, sig);
  if (v !== "ok") throw new Error(`signCredentialSplit: ${v}`);
  return sig;
}

const SIG_KEYS = ["cred", "ed", "mldsa"];

/**
 * §27.2 steps 1 and 3-5 against one credential's keys (the caller has done step 2, finding `sig.cred` in its
 * state). A `sig.cred` that is not these keys' id is `signer-unknown`.
 */
export function verifyCredentialSignature(
  keys: { edPub: Bytes | string; mldsaPub: Bytes | string },
  purpose: string,
  payload: Bytes,
  sig: unknown,
): "ok" | CredentialRefusal {
  const missing = sigMissing(sig);
  if (missing) return missing;
  const s = sig as CredentialSig;
  const ed = asBytes(keys.edPub);
  const ml = asBytes(keys.mldsaPub);
  let pk: Bytes;
  try {
    pk = parseHybridSigPublicKey(concat(ed, ml));
  } catch {
    return "bad-public-key";
  }
  if (s.cred !== credentialId(ed, ml)) return "signer-unknown";
  return verifyHalves(pk, purpose, payload, s);
}

/** §27.2 in full: `known` maps a credId to its keys (the credentials of the state used for the check). */
export function verifyCredentialSignatureAmong(
  known: ReadonlyMap<string, { edPub: Bytes | string; mldsaPub: Bytes | string }>,
  purpose: string,
  payload: Bytes,
  sig: unknown,
): "ok" | CredentialRefusal {
  const missing = sigMissing(sig);
  if (missing) return missing;
  const keys = known.get((sig as CredentialSig).cred);
  if (!keys) return "signer-unknown";
  return verifyCredentialSignature(keys, purpose, payload, sig);
}

function sigMissing(sig: unknown): CredentialRefusal | null {
  if (!isPlainObject(sig)) return "signature-missing";
  if (sig.ed === undefined || sig.ed === "" || sig.mldsa === undefined || sig.mldsa === "") return "signature-missing";
  const keys = Object.keys(sig).sort();
  if (keys.length !== SIG_KEYS.length || keys.some((k, i) => k !== SIG_KEYS[i])) return "bad-encoding";
  if (!isHex(sig.cred, CREDENTIAL_ID_LEN) || typeof sig.ed !== "string" || typeof sig.mldsa !== "string") return "bad-encoding";
  return null;
}

function verifyHalves(pk: Bytes, purpose: string, payload: Bytes, s: CredentialSig): "ok" | CredentialRefusal {
  if (!HEX.test(s.ed) || !HEX.test(s.mldsa)) return "bad-encoding";
  if (s.ed.length !== CREDENTIAL_ED_SIG_LEN * 2 || s.mldsa.length !== CREDENTIAL_MLDSA_SIG_LEN * 2) return "bad-signature";
  const m = hybridSigMessage(pk, purpose, payload);
  const edOk = ed25519VerifyStrict(unhex(s.ed), m, pk.subarray(0, CREDENTIAL_ED_PUB_LEN));
  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(unhex(s.mldsa), m, pk.subarray(CREDENTIAL_ED_PUB_LEN), {
      context: enc.encode(TAG_HYBRID_SIG_ED25519_MLDSA65_V1),
    });
  } catch {
    mlOk = false;
  }
  if (edOk && mlOk) return "ok";
  return edOk || mlOk ? "mixed-credential" : "bad-signature";
}

// ── proof of possession and KEM confirmation (§27.4) ───────────────────────

/** The PoP statement: `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>`. */
export function popStatement(accountId: string, credId: string, recHash: string, challenge: string, transcript: string | null): string {
  if (!isHex(accountId, 16) || !isHex(credId, CREDENTIAL_ID_LEN) || !isHex(recHash, 32) || !isHex(challenge, 32)) {
    throw new Error("popStatement: bad-encoding");
  }
  if (transcript !== null && !isHex(transcript, 32)) throw new Error("popStatement: bad-encoding");
  return [TAG_ENROL_POP, accountId, credId, recHash, challenge, transcript ?? "none"].join("|");
}

/** The new device's PoP signature (purpose `flagship/enrol-pop/v1`). */
export function signPop(
  secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed">,
  statement: string,
  opts: { deterministic?: boolean } = {},
): CredentialSig {
  return signCredential(secrets, TAG_ENROL_POP, enc.encode(statement), opts);
}

/** `kemConfirm` = HMAC-SHA256(confKey, "flagship/enrol-kem-confirm/v1|" ‖ recordHash(32)), §27.4 step 2. */
export function kemConfirm(p: { accountId: string; credId: string; challenge: string; recordHash: string; ssU: Bytes; ssB?: Bytes }): Bytes {
  if (!isHex(p.accountId, 16) || !isHex(p.credId, CREDENTIAL_ID_LEN) || !isHex(p.challenge, 32) || !isHex(p.recordHash, 32)) {
    throw new Error("kemConfirm: bad-encoding");
  }
  if (p.ssU.length !== 32 || (p.ssB !== undefined && p.ssB.length !== 32)) throw new Error("kemConfirm: bad-encoding");
  const ikm = p.ssB ? concat(p.ssU, p.ssB) : p.ssU;
  const info = concat(unhex(p.accountId), unhex(p.credId), unhex(p.challenge));
  const confKey = hkdf(sha256, ikm, enc.encode(TAG_ENROL_KEM_CONFIRM), info, 32);
  try {
    return hmac(sha256, confKey, concat(enc.encode(`${TAG_ENROL_KEM_CONFIRM}|`), unhex(p.recordHash)));
  } finally {
    confKey.fill(0);
  }
}

/** Approver, step 1: one X-Wing encapsulation to each KEM key in the record. `eseeds` are for vectors only. */
export function kemConfirmChallenge(
  record: CredentialRecord,
  eseeds?: { unlock: Bytes; backup?: Bytes },
): { ctU: Bytes; ssU: Bytes; ctB?: Bytes; ssB?: Bytes } {
  const encap = (pkHex: string, eseed?: Bytes) => {
    const pk = parseHybridSealPublicKey(unhex(pkHex));
    const coins = eseed ?? crypto.getRandomValues(new Uint8Array(HYBRID_SEAL_RANDOMNESS_LEN));
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pk, coins);
    return { ct: cipherText, ss: sharedSecret };
  };
  const u = encap(record.kemUnlockPub, eseeds?.unlock);
  if (record.kemBackupPub === undefined) return { ctU: u.ct, ssU: u.ss };
  const b = encap(record.kemBackupPub, eseeds?.backup);
  return { ctU: u.ct, ssU: u.ss, ctB: b.ct, ssB: b.ss };
}

/** New device, step 2: decapsulate the approver's challenges and compute `kemConfirm`. */
export function kemConfirmRespond(
  secrets: Pick<CredentialSecrets, "kemUnlockSeed" | "kemBackupSeed">,
  p: { accountId: string; credId: string; challenge: string; recordHash: string; ctU: Bytes; ctB?: Bytes },
): Bytes {
  const ssU = ml_kem768_x25519.decapsulate(p.ctU, secrets.kemUnlockSeed);
  let ssB: Bytes | undefined;
  if (p.ctB !== undefined) {
    if (!secrets.kemBackupSeed) throw new Error("kemConfirmRespond: no backup key");
    ssB = ml_kem768_x25519.decapsulate(p.ctB, secrets.kemBackupSeed);
  }
  try {
    return kemConfirm({ ...p, ssU, ...(ssB ? { ssB } : {}) });
  } finally {
    ssU.fill(0);
    ssB?.fill(0);
  }
}

/**
 * Approver, step 3: the PoP must verify under the record's own keys over the approver's challenge, transcript and
 * record (`pop-bad-signature` otherwise; a missing signature stays `signature-missing`), then the KEM confirmation
 * must match in constant time (`kem-confirm-failed`).
 */
export function verifyEnrolmentProof(p: {
  record: CredentialRecord;
  accountId: string;
  challenge: string;
  transcript: string | null;
  ssU: Bytes;
  ssB?: Bytes;
  pop: unknown;
  /** Required exactly when the record has a checkpoint key (§27.4). */
  popCheckpoint?: unknown;
  kemConfirm: Bytes | string;
}): "ok" | CredentialRefusal {
  const parsed = parseCredentialRecord(p.record);
  if (!parsed.ok) return parsed.code;
  if ((parsed.record.kemBackupPub === undefined) !== (p.ssB === undefined)) return "kem-confirm-failed";
  const statement = popStatement(p.accountId, parsed.credId, parsed.recordHash, p.challenge, p.transcript);
  const v = verifyCredentialSignature(parsed.record, TAG_ENROL_POP, enc.encode(statement), p.pop);
  if (v === "signature-missing" || v === "bad-encoding") return v;
  if (v !== "ok") return "pop-bad-signature";
  if ((parsed.record.checkpointKey === undefined) !== (p.popCheckpoint === undefined)) return "pop-bad-signature";
  if (parsed.record.checkpointKey && verifyCheckpointKeySignature(parsed.record, TAG_ENROL_POP, enc.encode(statement), p.popCheckpoint) !== "ok") {
    return "pop-bad-signature";
  }
  const want = kemConfirm({ accountId: p.accountId, credId: parsed.credId, challenge: p.challenge, recordHash: parsed.recordHash, ssU: p.ssU, ...(p.ssB ? { ssB: p.ssB } : {}) });
  const got = typeof p.kemConfirm === "string" ? (isHex(p.kemConfirm, 32) ? unhex(p.kemConfirm) : new Uint8Array(0)) : p.kemConfirm;
  return equalCt(want, got) ? "ok" : "kem-confirm-failed";
}
