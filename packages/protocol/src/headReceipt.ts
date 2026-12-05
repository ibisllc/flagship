/**
 * Head receipts, the receipt key and recovery decisions (pq-suites.md §26.7, §32.3; Q01 P46).
 *
 * `.com` signs short-lived statements of an account's effective head with a dedicated hybrid key that the cold CA key
 * certifies for at most 90 days. Holders accept sensitive work only with a receipt younger than 24 h on their own
 * elapsed clock (`freshness`), and compare every two statements they see (`crossCheck`): two signed views that cannot
 * both be true are an equivocation proof anyone can check (`verifyEquivocationProof`).
 *
 * The receipt key cannot change the state; it can only say what the head is. It signs nothing but
 * `flagship/head-receipt/v1` and `flagship/recovery-decision/v1`.
 */
import { sha256 } from "@noble/hashes/sha256";
import {
  AUTH_SKEW_MS,
  RECEIPT_MAX_AGE_MS,
  decisionFields,
  receiptFreshness,
  type RecoveryDecisionVerifier,
  type VerifiedHeadReceipt,
  type VerifiedRecoveryDecision,
} from "./authState.js";
import { hybridSigKeygen, hybridSign, hybridSignExternal, hybridVerify, pqKeyId } from "./pqHybrid.js";
import type { Bytes } from "./types.js";
import { canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";

export const TAG_HEAD_RECEIPT = "flagship/head-receipt/v1";
export const TAG_RECOVERY_DECISION = "flagship/recovery-decision/v1";
export const TAG_HEAD_RECEIPT_KEY = "flagship/head-receipt-key/v1";
export const TAG_EQUIVOCATION_PROOF = "flagship/equivocation-proof/v1";
/** §26.7.1: a receipt-key certificate covers at most 90 days. */
export const RECEIPT_KEY_MAX_SPAN_MS = 90 * 86_400_000;
const SUITE_HYBRID = 0x0002;
const ED_PUB_HEX = 64;
const MLDSA_PUB_BYTES = 1952;

export type HeadReceiptRefusal = "bad-encoding" | "unsupported-version" | "receipt-bad";

// ── wire shapes ───────────────────────────────────────────────────────────

export interface ReceiptSig {
  role: "head-receipt" | "recovery-decision";
  /** The receipt key's keyId(0x0002, ed ‖ mldsa), hex. */
  key: string;
  ed: string;
  mldsa: string;
}

export interface HeadReceiptFields {
  accountId: string;
  version: number;
  stateHash: string;
  /** `"none"` or `"<proposalHash hex>:<cancelBy>"` (a recovery waiting, §32.3). */
  pending: string;
  issuedAt: number;
}
export interface HeadReceiptWire extends HeadReceiptFields {
  v: 1;
  sig: ReceiptSig;
}

export interface RecoveryDecisionWire extends VerifiedRecoveryDecision {
  v: 1;
  sig: ReceiptSig;
}

export interface ReceiptKeyCertFields {
  keyId: string;
  edPub: string;
  mldsaPub: string;
  notBefore: number;
  notAfter: number;
}
/** The CA's hybrid signature travels with its public key; the verifier checks its keyId against the baked pin. */
export interface ReceiptKeyCertWire extends ReceiptKeyCertFields {
  v: 1;
  ca: { edPub: string; mldsaPub: string; ed: string; mldsa: string };
}

/** The CA keys a holder trusts to certify receipt keys: keyId(0x0002, ed ‖ mldsa) of each (production: the ca-track pin). */
export interface ReceiptCaPin {
  keyIds: readonly string[];
}

/** A receipt key whose certificate verified: what `verifyHeadReceipt` and `verifyRecoveryDecision` take. */
export interface ReceiptKey {
  keyId: string;
  publicKey: Bytes;
  notBefore: number;
  notAfter: number;
}

// ── helpers ───────────────────────────────────────────────────────────────

const enc = new TextEncoder();
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isPosInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const PENDING_RE = /^(none|[0-9a-f]{64}:(0|[1-9][0-9]{0,15}))$/;

function exactKeys(o: Record<string, unknown>, required: readonly string[]): boolean {
  const keys = Object.keys(o);
  return keys.length === required.length && required.every((k) => Object.prototype.hasOwnProperty.call(o, k));
}

function sigShape(x: unknown, role: ReceiptSig["role"]): x is ReceiptSig {
  return isObj(x) && exactKeys(x, ["role", "key", "ed", "mldsa"]) && x.role === role && isLowerHex(x.key, 32) && isLowerHex(x.ed, 64) && isLowerHex(x.mldsa, 3309);
}

function hybridPub(edPubHex: string, mldsaPubHex: string): Bytes {
  const out = new Uint8Array(32 + MLDSA_PUB_BYTES);
  out.set(hexToBytes(edPubHex), 0);
  out.set(hexToBytes(mldsaPubHex), 32);
  return out;
}

function joinSig(s: { ed: string; mldsa: string }): Bytes {
  const ed = hexToBytes(s.ed);
  const ml = hexToBytes(s.mldsa);
  const out = new Uint8Array(ed.length + ml.length);
  out.set(ed, 0);
  out.set(ml, ed.length);
  return out;
}

function verifies(pk: Bytes, purpose: string, payload: Bytes, sig: { ed: string; mldsa: string }): boolean {
  try {
    hybridVerify(pk, purpose, payload, joinSig(sig));
    return true;
  } catch {
    return false;
  }
}

/** The receipt key's id: keyId(0x0002, ed ‖ mldsa), hex. */
export function receiptKeyId(publicKey: Bytes): string {
  return hex(pqKeyId(SUITE_HYBRID, publicKey));
}

// ── canonical statements ──────────────────────────────────────────────────

/** `flagship/head-receipt/v1|<accountId>|<version>|<stateHash>|<pending>|<issuedAt>` (§26.7.2). */
export function headReceiptBytes(r: HeadReceiptFields): Bytes {
  return enc.encode([TAG_HEAD_RECEIPT, r.accountId, String(r.version), r.stateHash, r.pending, String(r.issuedAt)].join("|"));
}

/** `flagship/recovery-decision/v1|<accountId>|<proposalHash>|<outcome>|<baseVersion>|<baseHash>|<cancelBy>|<decidedAt>|<cancelDigest|none>` (§32.3). */
export function recoveryDecisionBytes(d: VerifiedRecoveryDecision): Bytes {
  return enc.encode(
    [TAG_RECOVERY_DECISION, d.accountId, d.proposalHash, d.outcome, String(d.baseVersion), d.baseHash, String(d.cancelBy), String(d.decidedAt), d.cancelDigest].join("|"),
  );
}

/** `flagship/head-receipt-key/v1|<keyId>|<edPub hex>|<mldsaPub hex>|<notBefore>|<notAfter>` (§26.7.1): what the cold CA key signs. */
export function receiptKeyCertBytes(c: ReceiptKeyCertFields): Bytes {
  return enc.encode([TAG_HEAD_RECEIPT_KEY, c.keyId, c.edPub, c.mldsaPub, String(c.notBefore), String(c.notAfter)].join("|"));
}

/** `cancelDigest = SHA-256(canonicalJson(cancel))` for a `cancelled` decision (§32.3). */
export function cancelDigest(cancel: unknown): string {
  return hex(sha256(canonicalJsonBytes(cancel)));
}

// ── the certificate ───────────────────────────────────────────────────────

function certFields(x: unknown): ReceiptKeyCertWire | HeadReceiptRefusal {
  if (!isObj(x)) return "bad-encoding";
  if (x.v !== 1) return "unsupported-version";
  if (!exactKeys(x, ["v", "keyId", "edPub", "mldsaPub", "notBefore", "notAfter", "ca"])) return "bad-encoding";
  if (!isLowerHex(x.keyId, 32) || !isLowerHex(x.edPub, 32) || !isLowerHex(x.mldsaPub, MLDSA_PUB_BYTES) || !isTime(x.notBefore) || !isTime(x.notAfter)) {
    return "bad-encoding";
  }
  const ca = x.ca;
  if (!isObj(ca) || !exactKeys(ca, ["edPub", "mldsaPub", "ed", "mldsa"]) || !isLowerHex(ca.edPub, 32) || !isLowerHex(ca.mldsaPub, MLDSA_PUB_BYTES) ||
    !isLowerHex(ca.ed, 64) || !isLowerHex(ca.mldsa, 3309)) {
    return "bad-encoding";
  }
  return x as unknown as ReceiptKeyCertWire;
}

/**
 * Verifies a receipt-key certificate (§26.7.1): signed by a pinned CA key (both halves), `keyId` is the key's own id,
 * the span is at most 90 days, it has started (`now + SKEW`) and receipts it covers can still be young
 * (`now ≤ notAfter + 24 h`). Receipts are then checked against `[notBefore, notAfter]` themselves.
 */
export function verifyReceiptKeyCert(cert: unknown, caPin: ReceiptCaPin, now: number): { ok: true; key: ReceiptKey } | { ok: false; code: HeadReceiptRefusal } {
  const c = certFields(cert);
  if (typeof c === "string") return { ok: false, code: c };
  const caPub = hybridPub(c.ca.edPub, c.ca.mldsaPub);
  const pinned = new Set(caPin.keyIds.map((k) => k.toLowerCase()));
  if (!pinned.has(receiptKeyId(caPub))) return { ok: false, code: "receipt-bad" };
  const pk = hybridPub(c.edPub, c.mldsaPub);
  if (receiptKeyId(pk) !== c.keyId) return { ok: false, code: "receipt-bad" };
  if (c.notAfter <= c.notBefore || c.notAfter - c.notBefore > RECEIPT_KEY_MAX_SPAN_MS) return { ok: false, code: "receipt-bad" };
  if (c.notBefore > now + AUTH_SKEW_MS || now > c.notAfter + RECEIPT_MAX_AGE_MS) return { ok: false, code: "receipt-bad" };
  if (!verifies(caPub, TAG_HEAD_RECEIPT_KEY, receiptKeyCertBytes(c), c.ca)) return { ok: false, code: "receipt-bad" };
  return { ok: true, key: { keyId: c.keyId, publicKey: pk, notBefore: c.notBefore, notAfter: c.notAfter } };
}

/** Every certificate in `certs` that verifies (a box's checkout plus `GET /api/receipt-keys`); the rest do not count. */
export function receiptKeysFrom(certs: readonly unknown[], caPin: ReceiptCaPin, now: number): ReceiptKey[] {
  const out = new Map<string, ReceiptKey>();
  for (const c of certs) {
    const r = verifyReceiptKeyCert(c, caPin, now);
    if (r.ok) out.set(`${r.key.keyId}|${r.key.notBefore}|${r.key.notAfter}`, r.key);
  }
  return [...out.values()];
}

/** The key a statement names, valid at the statement's own time. */
function keyFor(keys: readonly ReceiptKey[], keyId: string, at: number): ReceiptKey | undefined {
  return keys.find((k) => k.keyId === keyId && k.notBefore <= at && at <= k.notAfter);
}

// ── receipts ──────────────────────────────────────────────────────────────

export function parseHeadReceipt(x: unknown): HeadReceiptWire | HeadReceiptRefusal {
  if (!isObj(x)) return "bad-encoding";
  if (x.v !== 1) return "unsupported-version";
  if (!exactKeys(x, ["v", "accountId", "version", "stateHash", "pending", "issuedAt", "sig"])) return "bad-encoding";
  if (!isLowerHex(x.accountId, 16) || !isPosInt(x.version) || !isLowerHex(x.stateHash, 32) || typeof x.pending !== "string" || !PENDING_RE.test(x.pending) ||
    !isTime(x.issuedAt) || !sigShape(x.sig, "head-receipt")) {
    return "bad-encoding";
  }
  return x as unknown as HeadReceiptWire;
}

/** Verifies a receipt's signature under a receipt key certified at its `issuedAt` (§26.7.2); returns its fields. */
export function verifyHeadReceipt(r: unknown, keys: readonly ReceiptKey[]): { ok: true; receipt: HeadReceiptFields } | { ok: false; code: HeadReceiptRefusal } {
  const w = parseHeadReceipt(r);
  if (typeof w === "string") return { ok: false, code: w };
  const key = keyFor(keys, w.sig.key, w.issuedAt);
  if (!key || !verifies(key.publicKey, TAG_HEAD_RECEIPT, headReceiptBytes(w), w.sig)) return { ok: false, code: "receipt-bad" };
  const { v: _v, sig: _s, ...fields } = w;
  return { ok: true, receipt: fields };
}

/** `pending` of a receipt as `{ proposalHash, cancelBy }`, or null for `"none"`. */
export function receiptPending(pending: string): { proposalHash: string; cancelBy: number } | null {
  if (pending === "none") return null;
  const [proposalHash, cancelBy] = pending.split(":");
  return { proposalHash: proposalHash!, cancelBy: Number(cancelBy) };
}

// ── decisions ─────────────────────────────────────────────────────────────

/**
 * Verifies a `flagship/recovery-decision/v1` (§32.3) under a receipt key certified at its `decidedAt` and returns the
 * fields `decisionFields` returns. This is the authenticated evidence of `.com`'s decision that boxes and keyd act on.
 */
export function verifyRecoveryDecision(d: unknown, keys: readonly ReceiptKey[]): VerifiedRecoveryDecision | { ok: false; code: HeadReceiptRefusal } {
  const f = decisionFields(d);
  if ("ok" in f) return f;
  const sig = (d as { sig?: unknown }).sig;
  if (!sigShape(sig, "recovery-decision")) return { ok: false, code: "receipt-bad" };
  const key = keyFor(keys, sig.key, f.decidedAt);
  if (!key || !verifies(key.publicKey, TAG_RECOVERY_DECISION, recoveryDecisionBytes(f), sig)) return { ok: false, code: "receipt-bad" };
  return f;
}

/** `effectiveHead`'s `verifyDecision` over a set of certified receipt keys. */
export function decisionVerifier(keys: readonly ReceiptKey[]): RecoveryDecisionVerifier {
  return (d) => verifyRecoveryDecision(d, keys);
}

// ── signing (`.com`, the fixture CA and the certificate tool) ─────────────

/** The receipt key from `HEAD_RECEIPT_KEY` (hex of edSeed(32) ‖ mldsaSeed(32)). */
export function receiptKeyFromSecret(secret: Bytes): { secretKey: Bytes; publicKey: Bytes; keyId: string; edPub: string; mldsaPub: string } {
  if (secret.length !== 64) throw new Error("HEAD_RECEIPT_KEY must be 64 bytes");
  const { publicKey, secretKey } = hybridSigKeygen(secret.subarray(0, 32), secret.subarray(32));
  return { secretKey, publicKey, keyId: receiptKeyId(publicKey), edPub: hex(publicKey.subarray(0, 32)), mldsaPub: hex(publicKey.subarray(32)) };
}

function signWith(secretKey: Bytes, role: ReceiptSig["role"], purpose: string, payload: Bytes, deterministic?: boolean): ReceiptSig {
  const { publicKey } = hybridSigKeygen(secretKey.subarray(0, 32), secretKey.subarray(32));
  const s = hybridSign(secretKey, purpose, payload, { deterministic });
  return { role, key: receiptKeyId(publicKey), ed: hex(s.subarray(0, 64)), mldsa: hex(s.subarray(64)) };
}

export function signHeadReceipt(fields: HeadReceiptFields, receiptSecret: Bytes, opts: { deterministic?: boolean } = {}): HeadReceiptWire {
  return { v: 1, ...fields, sig: signWith(receiptSecret, "head-receipt", TAG_HEAD_RECEIPT, headReceiptBytes(fields), opts.deterministic) };
}

export function signRecoveryDecision(fields: VerifiedRecoveryDecision, receiptSecret: Bytes, opts: { deterministic?: boolean } = {}): RecoveryDecisionWire {
  const f = decisionFields({ v: 1, ...fields });
  if ("ok" in f) throw new Error(`bad decision: ${f.code}`);
  return { v: 1, ...f, sig: signWith(receiptSecret, "recovery-decision", TAG_RECOVERY_DECISION, recoveryDecisionBytes(f), opts.deterministic) };
}

/** The certificate statement for a receipt public key (what the certificate tool prints for the YubiKey). */
export function receiptKeyCertStatement(publicKey: Bytes, notBefore: number, notAfter: number): ReceiptKeyCertFields {
  if (notAfter <= notBefore || notAfter - notBefore > RECEIPT_KEY_MAX_SPAN_MS) throw new Error("a receipt-key certificate covers at most 90 days");
  return { keyId: receiptKeyId(publicKey), edPub: hex(publicKey.subarray(0, 32)), mldsaPub: hex(publicKey.subarray(32)), notBefore, notAfter };
}

/** Certifies with CA seeds in memory (fixtures and the gym CA only). */
export function signReceiptKeyCert(statement: ReceiptKeyCertFields, caEdSeed: Bytes, caMldsaSeed: Bytes, opts: { deterministic?: boolean } = {}): ReceiptKeyCertWire {
  const { publicKey, secretKey } = hybridSigKeygen(caEdSeed, caMldsaSeed);
  const s = hybridSign(secretKey, TAG_HEAD_RECEIPT_KEY, receiptKeyCertBytes(statement), opts);
  return { v: 1, ...statement, ca: { edPub: hex(publicKey.subarray(0, 32)), mldsaPub: hex(publicKey.subarray(32)), ed: hex(s.subarray(0, 64)), mldsa: hex(s.subarray(64)) } };
}

/** Certifies with the cold CA key: the YubiKey signs the Ed25519 half, the PQ seed the ML-DSA half (checked before return). */
export async function signReceiptKeyCertExternal(
  statement: ReceiptKeyCertFields,
  ca: { edPub: string; mldsaPub: string },
  ed25519Sign: (m: Bytes) => Promise<Bytes>,
  mldsaSeed: Bytes,
): Promise<ReceiptKeyCertWire> {
  const s = await hybridSignExternal(hybridPub(ca.edPub, ca.mldsaPub), TAG_HEAD_RECEIPT_KEY, receiptKeyCertBytes(statement), ed25519Sign, mldsaSeed);
  return { v: 1, ...statement, ca: { edPub: ca.edPub, mldsaPub: ca.mldsaPub, ed: hex(s.subarray(0, 64)), mldsa: hex(s.subarray(64)) } };
}

// ── freshness (§26.7.3, §26.7.4) ──────────────────────────────────────────

/** A receipt a holder keeps, with its own measurements of when it first verified it. */
export interface HeldReceipt {
  receipt: unknown;
  /** `trustedNow` at first verification. */
  firstVerifiedAt: number;
  /** The elapsed clock at first verification (TPM clock, CLOCK_BOOTTIME + accumulator, a monotonic process clock). */
  firstVerifiedElapsedMs: number;
  /** False for a receipt verified before the holder's last restart (§26.7.4: it never counts). */
  verifiedThisBoot?: boolean;
}

export interface FreshnessClock {
  /** The holder's trusted wall clock, or null when it cannot be established (§26.7.4: then nothing is fresh). */
  trustedNow: number | null;
  /** The elapsed clock now, on the same scale as `firstVerifiedElapsedMs`. */
  elapsedMs: number;
  keys: readonly ReceiptKey[];
}

/**
 * §26.7.3 `freshness`: verifies each held receipt (signature and certificate; `issuedAt ≤ trustedNow + SKEW`), adds the
 * holder's measurements and calls `receiptFreshness`. Without a trustworthy `trustedNow` the answer is
 * `auth-state-stale`.
 */
export function freshness(
  effectiveHead: { accountId: string; version: number; stateHash: string },
  receipts: readonly HeldReceipt[],
  clock: FreshnessClock,
): "fresh" | "needs-fetch" | "auth-state-stale" {
  if (clock.trustedNow === null || !isTime(clock.trustedNow)) return "auth-state-stale";
  const verified: VerifiedHeadReceipt[] = [];
  for (const h of receipts) {
    const r = verifyHeadReceipt(h.receipt, clock.keys);
    if (!r.ok || r.receipt.issuedAt > clock.trustedNow + AUTH_SKEW_MS) continue;
    verified.push({
      ...r.receipt,
      firstVerifiedAt: h.firstVerifiedAt,
      elapsedSinceVerifyMs: clock.elapsedMs - h.firstVerifiedElapsedMs,
      ...(h.verifiedThisBoot === undefined ? {} : { verifiedThisBoot: h.verifiedThisBoot }),
    });
  }
  return receiptFreshness(effectiveHead, verified);
}

// ── cross-check and equivocation proofs (§26.7.2) ─────────────────────────

/** A signed statement by the receipt key: a head receipt or a recovery decision (its wire form). */
export type ReceiptStatement = HeadReceiptWire | RecoveryDecisionWire;
export type EquivocationReason = "same-version" | "rollback" | "decisions" | "hidden-pending";

export interface EquivocationProof {
  v: 1;
  accountId: string;
  reason: EquivocationReason;
  /** The two statements in canonical order (by their canonical-JSON bytes). */
  a: ReceiptStatement;
  b: ReceiptStatement;
}

type Verified = { kind: "receipt"; r: HeadReceiptFields } | { kind: "decision"; d: VerifiedRecoveryDecision };

function verifyStatement(x: unknown, keys: readonly ReceiptKey[]): Verified | null {
  if (isObj(x) && "outcome" in x) {
    const d = verifyRecoveryDecision(x, keys);
    return "ok" in d ? null : { kind: "decision", d };
  }
  const r = verifyHeadReceipt(x, keys);
  return r.ok ? { kind: "receipt", r: r.receipt } : null;
}

function accountOf(v: Verified): string {
  return v.kind === "receipt" ? v.r.accountId : v.d.accountId;
}

/** The conflict between two verified statements of one account, if any (rules (a)-(d) of §26.7.2). */
function conflict(x: Verified, y: Verified): EquivocationReason | null {
  if (x.kind === "receipt" && y.kind === "receipt") {
    const [a, b] = x.r.issuedAt <= y.r.issuedAt ? [x.r, y.r] : [y.r, x.r];
    if (a.version === b.version && a.stateHash !== b.stateHash) return "same-version";
    if (a.issuedAt < b.issuedAt - AUTH_SKEW_MS && a.version > b.version) return "rollback";
    // Every decision moves the head (a cancel adopts the retire hop, an effect S'), so at one head a waiting proposal
    // can only stay named: one that vanishes, or turns into another, without a new head was hidden from someone.
    if (a.version === b.version && a.stateHash === b.stateHash && a.pending !== b.pending && a.pending !== "none" && b.issuedAt > a.issuedAt + AUTH_SKEW_MS) {
      return "hidden-pending";
    }
    return null;
  }
  if (x.kind === "decision" && y.kind === "decision") {
    return x.d.proposalHash === y.d.proposalHash && x.d.outcome !== y.d.outcome ? "decisions" : null;
  }
  const r = x.kind === "receipt" ? x.r : (y as { r: HeadReceiptFields }).r;
  const d = x.kind === "decision" ? x.d : (y as { d: VerifiedRecoveryDecision }).d;
  const p = receiptPending(r.pending);
  // Receipts name a proposal until its decision: one still naming it well after the decision is a second view.
  if (p && p.proposalHash === d.proposalHash && r.issuedAt > d.decidedAt + AUTH_SKEW_MS) return "hidden-pending";
  return null;
}

function canonicalOrder(a: ReceiptStatement, b: ReceiptStatement): [ReceiptStatement, ReceiptStatement] {
  const ka = hex(canonicalJsonBytes(a));
  const kb = hex(canonicalJsonBytes(b));
  return ka <= kb ? [a, b] : [b, a];
}

/**
 * Compares two statements by the receipt key (§26.7.2). Both must verify (`receipt-bad` otherwise); statements of two
 * accounts never conflict. A conflict returns the equivocation proof the holder keeps, alerts on and sends to `.com`'s
 * transparency inbox.
 */
export function crossCheck(
  a: unknown,
  b: unknown,
  keys: readonly ReceiptKey[],
): { ok: true } | { ok: false; code: "equivocation"; proof: EquivocationProof } | { ok: false; code: "receipt-bad" } {
  const x = verifyStatement(a, keys);
  const y = verifyStatement(b, keys);
  if (!x || !y) return { ok: false, code: "receipt-bad" };
  if (accountOf(x) !== accountOf(y)) return { ok: true };
  const reason = conflict(x, y);
  if (!reason) return { ok: true };
  const [pa, pb] = canonicalOrder(a as ReceiptStatement, b as ReceiptStatement);
  return { ok: false, code: "equivocation", proof: { v: 1, accountId: accountOf(x), reason, a: pa, b: pb } };
}

/** Anyone can check a proof: both statements verify under certified receipt keys and conflict for the stated reason. */
export function verifyEquivocationProof(p: unknown, keys: readonly ReceiptKey[]): { ok: true; proof: EquivocationProof } | { ok: false; code: HeadReceiptRefusal } {
  if (!isObj(p)) return { ok: false, code: "bad-encoding" };
  if (p.v !== 1) return { ok: false, code: "unsupported-version" };
  if (!exactKeys(p, ["v", "accountId", "reason", "a", "b"]) || !isLowerHex(p.accountId, 16)) return { ok: false, code: "bad-encoding" };
  const r = crossCheck(p.a, p.b, keys);
  if (r.ok || r.code !== "equivocation" || r.proof.accountId !== p.accountId || r.proof.reason !== p.reason) return { ok: false, code: "receipt-bad" };
  return { ok: true, proof: r.proof };
}

/** The proof's id: SHA-256 over its canonical JSON (the inbox stores each proof once). */
export function equivocationProofId(p: EquivocationProof): string {
  return hex(sha256(new Uint8Array([...enc.encode(TAG_EQUIVOCATION_PROOF), 0x7c, ...canonicalJsonBytes(p)])));
}
