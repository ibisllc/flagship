/**
 * STAND-IN for P01's `credential.ts` (pq-suites.md §26.6.3): only the three functions `authState.ts` may use, plus
 * the record check its hop rule needs (§28.3 step 1), written from §26.2, §27.1 and §27.2. Delete this file when
 * P01's `credential.ts` lands and import from there; the `credential` and `auth-state` vectors decide any
 * disagreement.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha256";
import {
  ed25519VerifyStrict,
  hybridSigMessage,
  parseHybridSealPublicKey,
  parseHybridSigPublicKey,
  TAG_HYBRID_SIG_ED25519_MLDSA65_V1,
} from "./pqHybrid.js";
import { canonicalJson, hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export const CREDENTIAL_KINDS = ["phone", "watch", "browser", "key-surface", "share"] as const;
export type CredentialKind = (typeof CREDENTIAL_KINDS)[number];
export const CUSTODY_ORDER = ["software", "hardware-wrapped", "hardware"] as const;
export type Custody = (typeof CUSTODY_ORDER)[number];

export interface CredentialRecord {
  v: 1;
  kind: CredentialKind;
  edPub: string;
  mldsaPub: string;
  kemUnlockPub: string;
  kemBackupPub?: string;
  custody: Custody;
  createdAt: number;
}

export type CredentialSigCode = "signature-missing" | "bad-signature" | "mixed-credential";

/** credId = SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16], lowercase hex (§26.2). */
export function credentialId(edPub: Bytes, mldsaPub: Bytes): string {
  const tag = enc.encode("flagship/credential-id/v1");
  const m = new Uint8Array(tag.length + edPub.length + mldsaPub.length);
  m.set(tag, 0);
  m.set(edPub, tag.length);
  m.set(mldsaPub, tag.length + edPub.length);
  return hex(sha256(m).subarray(0, 16));
}

/** recordHash = SHA-256(lp8("flagship/credential-record/v1") ‖ canonicalJson(record)), lowercase hex (§27.1). */
export function recordHash(record: CredentialRecord): string {
  const tag = enc.encode("flagship/credential-record/v1");
  const body = enc.encode(canonicalJson(record));
  const m = new Uint8Array(1 + tag.length + body.length);
  m[0] = tag.length;
  m.set(tag, 1);
  m.set(body, 1 + tag.length);
  return hex(sha256(m));
}

/** §27.2 steps 1, 3-5 (step 2, signer lookup, is the caller's): "ok" or the refusal code. */
export function verifyCredentialSignature(
  keys: { edPub: Bytes; mldsaPub: Bytes },
  purpose: string,
  payload: Bytes,
  sig: { ed?: unknown; mldsa?: unknown } | undefined,
): "ok" | CredentialSigCode {
  if (!sig || typeof sig.ed !== "string" || sig.ed === "" || typeof sig.mldsa !== "string" || sig.mldsa === "") {
    return "signature-missing";
  }
  if (!isLowerHex(sig.ed, 64) || !isLowerHex(sig.mldsa, 3309)) return "bad-signature";
  const pk = new Uint8Array(32 + 1952);
  pk.set(keys.edPub, 0);
  pk.set(keys.mldsaPub, 32);
  const m = hybridSigMessage(pk, purpose, payload);
  const edOk = ed25519VerifyStrict(hexToBytes(sig.ed), m, keys.edPub);
  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(hexToBytes(sig.mldsa), m, keys.mldsaPub, { context: enc.encode(TAG_HYBRID_SIG_ED25519_MLDSA65_V1) });
  } catch {
    mlOk = false;
  }
  if (edOk && mlOk) return "ok";
  return edOk || mlOk ? "mixed-credential" : "bad-signature";
}

const RECORD_KEYS = new Set(["v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "kemBackupPub", "custody", "createdAt"]);

/**
 * Shape of a credential record (§27.1). Throws `{ code }`: `unsupported-version`, `bad-encoding`; key validity
 * (`bad-public-key`) is `checkRecordKeys`, run after every encoding check of a hop (§28.3 step 1).
 */
export function parseRecordShape(x: unknown): CredentialRecord {
  const bad = (code: string, got?: string): never => {
    throw Object.assign(new Error(code), { code, got });
  };
  if (!x || typeof x !== "object" || Array.isArray(x)) bad("bad-encoding");
  const r = x as Record<string, unknown>;
  if (r.v !== 1) bad("unsupported-version", String(r.v));
  if (!CREDENTIAL_KINDS.includes(r.kind as CredentialKind)) bad("unsupported-version", String(r.kind));
  for (const k of Object.keys(r)) if (!RECORD_KEYS.has(k)) bad("bad-encoding");
  if (!isLowerHex(r.edPub, 32) || !isLowerHex(r.mldsaPub, 1952) || !isLowerHex(r.kemUnlockPub, 1216)) bad("bad-encoding");
  if (r.kind === "watch") {
    if (r.kemBackupPub !== undefined && !isLowerHex(r.kemBackupPub, 1216)) bad("bad-encoding");
  } else if (!isLowerHex(r.kemBackupPub, 1216)) bad("bad-encoding");
  if (!CUSTODY_ORDER.includes(r.custody as Custody)) bad("bad-encoding");
  if (typeof r.createdAt !== "number" || !Number.isSafeInteger(r.createdAt) || r.createdAt < 0) bad("bad-encoding");
  return r as unknown as CredentialRecord;
}

/** §4.2 / §5.3 step 1 for every key of a record. Throws `{ code: "bad-public-key" }`. */
export function checkRecordKeys(r: CredentialRecord): void {
  try {
    parseHybridSigPublicKey(hexToBytes(r.edPub + r.mldsaPub));
    parseHybridSealPublicKey(hexToBytes(r.kemUnlockPub));
    if (r.kemBackupPub !== undefined) parseHybridSealPublicKey(hexToBytes(r.kemBackupPub));
  } catch {
    throw Object.assign(new Error("bad-public-key"), { code: "bad-public-key" });
  }
}
