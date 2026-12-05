// Verify-only browser port of packages/protocol/src/headReceipt.ts (pq-suites.md §26.7, §32.3; Q01 P46): the receipt-key
// certificate, head receipts, recovery decisions, receipt freshness, the cross-check and equivocation proofs.
// Shared vectors: packages/protocol/test-vectors/head-receipt (apps/web/tests/webappHeadReceiptVectors.test.ts).
// The browser signs none of these. Pure and synchronous; hex lowercase.

import { sha256 } from "../vendor/noble-post-quantum/pq-verify.js";
import { canonicalJsonBytes, hex, hexToBytes, isLowerHex, pqKeyId } from "./voiciCore.js";
import { AUTH_SKEW_MS, RECEIPT_MAX_AGE_MS, decisionFields, receiptFreshness, verifyCredentialSignature } from "./authState.js";

export const TAG_HEAD_RECEIPT = "flagship/head-receipt/v1";
export const TAG_RECOVERY_DECISION = "flagship/recovery-decision/v1";
export const TAG_HEAD_RECEIPT_KEY = "flagship/head-receipt-key/v1";
export const TAG_EQUIVOCATION_PROOF = "flagship/equivocation-proof/v1";
export const RECEIPT_KEY_MAX_SPAN_MS = 90 * 86_400_000;
const SUITE_HYBRID = 0x0002;
const MLDSA_PUB_BYTES = 1952;
const PENDING_RE = /^(none|[0-9a-f]{64}:(0|[1-9][0-9]{0,14}))$/;
const te = new TextEncoder();

const isObj = (x) => typeof x === "object" && x !== null && !Array.isArray(x);
const isTime = (x) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isPosInt = (x) => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function exactKeys(o, required) {
  return Object.keys(o).length === required.length && required.every((k) => has(o, k));
}

function sigShape(x, role) {
  return isObj(x) && exactKeys(x, ["role", "key", "ed", "mldsa"]) && x.role === role && isLowerHex(x.key, 32) && isLowerHex(x.ed, 64) && isLowerHex(x.mldsa, 3309);
}

function hybridPub(edPubHex, mldsaPubHex) {
  const out = new Uint8Array(32 + MLDSA_PUB_BYTES);
  out.set(hexToBytes(edPubHex), 0);
  out.set(hexToBytes(mldsaPubHex), 32);
  return out;
}

const verifies = (key, purpose, payload, sig) => verifyCredentialSignature({ edPub: key.edPub, mldsaPub: key.mldsaPub }, purpose, payload, sig) === "ok";

/** keyId(0x0002, ed ‖ mldsa), hex. */
export const receiptKeyId = (publicKey) => hex(pqKeyId(SUITE_HYBRID, publicKey));

// ── canonical statements ──────────────────────────────────────────────────

export const headReceiptBytes = (r) =>
  te.encode([TAG_HEAD_RECEIPT, r.accountId, String(r.version), r.stateHash, r.pending, String(r.issuedAt)].join("|"));

export const recoveryDecisionBytes = (d) =>
  te.encode([TAG_RECOVERY_DECISION, d.accountId, d.proposalHash, d.outcome, String(d.baseVersion), d.baseHash, String(d.cancelBy), String(d.decidedAt), d.cancelDigest].join("|"));

export const receiptKeyCertBytes = (c) =>
  te.encode([TAG_HEAD_RECEIPT_KEY, c.keyId, c.edPub, c.mldsaPub, String(c.notBefore), String(c.notAfter)].join("|"));

export const cancelDigest = (cancel) => hex(sha256(canonicalJsonBytes(cancel)));

// ── the certificate ───────────────────────────────────────────────────────

function certFields(x) {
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
  return x;
}

/** verifyReceiptKeyCert of headReceipt.ts. caPin: { keyIds }. Key: { keyId, edPub, mldsaPub, publicKey, notBefore, notAfter }. */
export function verifyReceiptKeyCert(cert, caPin, now) {
  const c = certFields(cert);
  if (typeof c === "string") return { ok: false, code: c };
  const pinned = new Set(caPin.keyIds.map((k) => k.toLowerCase()));
  if (!pinned.has(receiptKeyId(hybridPub(c.ca.edPub, c.ca.mldsaPub)))) return { ok: false, code: "receipt-bad" };
  const pk = hybridPub(c.edPub, c.mldsaPub);
  if (receiptKeyId(pk) !== c.keyId) return { ok: false, code: "receipt-bad" };
  if (c.notAfter <= c.notBefore || c.notAfter - c.notBefore > RECEIPT_KEY_MAX_SPAN_MS) return { ok: false, code: "receipt-bad" };
  if (c.notBefore > now + AUTH_SKEW_MS || now > c.notAfter + RECEIPT_MAX_AGE_MS) return { ok: false, code: "receipt-bad" };
  if (!verifies(c.ca, TAG_HEAD_RECEIPT_KEY, receiptKeyCertBytes(c), c.ca)) return { ok: false, code: "receipt-bad" };
  return { ok: true, key: { keyId: c.keyId, edPub: c.edPub, mldsaPub: c.mldsaPub, publicKey: pk, notBefore: c.notBefore, notAfter: c.notAfter } };
}

export function receiptKeysFrom(certs, caPin, now) {
  const out = new Map();
  for (const c of certs) {
    const r = verifyReceiptKeyCert(c, caPin, now);
    if (r.ok) out.set(`${r.key.keyId}|${r.key.notBefore}|${r.key.notAfter}`, r.key);
  }
  return [...out.values()];
}

const keyFor = (keys, keyId, at) => keys.find((k) => k.keyId === keyId && k.notBefore <= at && at <= k.notAfter);

// ── receipts ──────────────────────────────────────────────────────────────

export function parseHeadReceipt(x) {
  if (!isObj(x)) return "bad-encoding";
  if (x.v !== 1) return "unsupported-version";
  if (!exactKeys(x, ["v", "accountId", "version", "stateHash", "pending", "issuedAt", "sig"])) return "bad-encoding";
  if (!isLowerHex(x.accountId, 16) || !isPosInt(x.version) || !isLowerHex(x.stateHash, 32) || typeof x.pending !== "string" || !PENDING_RE.test(x.pending) ||
    !isTime(x.issuedAt) || !sigShape(x.sig, "head-receipt")) {
    return "bad-encoding";
  }
  return x;
}

export function verifyHeadReceipt(r, keys) {
  const w = parseHeadReceipt(r);
  if (typeof w === "string") return { ok: false, code: w };
  const key = keyFor(keys, w.sig.key, w.issuedAt);
  if (!key || !verifies(key, TAG_HEAD_RECEIPT, headReceiptBytes(w), w.sig)) return { ok: false, code: "receipt-bad" };
  const { v: _v, sig: _s, ...fields } = w;
  return { ok: true, receipt: fields };
}

export function receiptPending(pending) {
  if (pending === "none") return null;
  const [proposalHash, cancelBy] = pending.split(":");
  return { proposalHash, cancelBy: Number(cancelBy) };
}

// ── decisions ─────────────────────────────────────────────────────────────

/** verifyRecoveryDecision of headReceipt.ts: the decision fields, or { ok: false, code }. */
export function verifyRecoveryDecision(d, keys) {
  const f = decisionFields(d);
  if ("ok" in f) return f;
  const sig = d.sig;
  if (!sigShape(sig, "recovery-decision")) return { ok: false, code: "receipt-bad" };
  const key = keyFor(keys, sig.key, f.decidedAt);
  if (!key || !verifies(key, TAG_RECOVERY_DECISION, recoveryDecisionBytes(f), sig)) return { ok: false, code: "receipt-bad" };
  return f;
}

/** effectiveHead's `verifyDecision` hook over certified receipt keys. */
export const decisionVerifier = (keys) => (d) => verifyRecoveryDecision(d, keys);

// ── freshness (§26.7.3, §26.7.4) ──────────────────────────────────────────

/** freshness of headReceipt.ts. held: [{ receipt, firstVerifiedAt, firstVerifiedElapsedMs, verifiedThisBoot? }]; clock: { trustedNow, elapsedMs, keys }. */
export function freshness(effectiveHead, receipts, clock) {
  if (clock.trustedNow === null || !isTime(clock.trustedNow)) return "auth-state-stale";
  const verified = [];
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

function verifyStatement(x, keys) {
  if (isObj(x) && "outcome" in x) {
    const d = verifyRecoveryDecision(x, keys);
    return "ok" in d ? null : { kind: "decision", d };
  }
  const r = verifyHeadReceipt(x, keys);
  return r.ok ? { kind: "receipt", r: r.receipt } : null;
}

const accountOf = (v) => (v.kind === "receipt" ? v.r.accountId : v.d.accountId);

function conflict(x, y) {
  if (x.kind === "receipt" && y.kind === "receipt") {
    const [a, b] = x.r.issuedAt <= y.r.issuedAt ? [x.r, y.r] : [y.r, x.r];
    if (a.version === b.version && a.stateHash !== b.stateHash) return "same-version";
    if (a.issuedAt < b.issuedAt - AUTH_SKEW_MS && a.version > b.version) return "rollback";
    // Every decision moves the head, so at one head a waiting proposal can only stay named.
    if (a.version === b.version && a.stateHash === b.stateHash && a.pending !== b.pending && a.pending !== "none" && b.issuedAt > a.issuedAt + AUTH_SKEW_MS) {
      return "hidden-pending";
    }
    return null;
  }
  if (x.kind === "decision" && y.kind === "decision") {
    return x.d.proposalHash === y.d.proposalHash && x.d.outcome !== y.d.outcome ? "decisions" : null;
  }
  const r = x.kind === "receipt" ? x.r : y.r;
  const d = x.kind === "decision" ? x.d : y.d;
  const p = receiptPending(r.pending);
  if (p && p.proposalHash === d.proposalHash && r.issuedAt > d.decidedAt + AUTH_SKEW_MS) return "hidden-pending";
  return null;
}

function canonicalOrder(a, b) {
  const ka = hex(canonicalJsonBytes(a));
  const kb = hex(canonicalJsonBytes(b));
  return ka <= kb ? [a, b] : [b, a];
}

/** crossCheck of headReceipt.ts: { ok: true } | { ok: false, code: "equivocation", proof } | { ok: false, code: "receipt-bad" }. */
export function crossCheck(a, b, keys) {
  const x = verifyStatement(a, keys);
  const y = verifyStatement(b, keys);
  if (!x || !y) return { ok: false, code: "receipt-bad" };
  if (accountOf(x) !== accountOf(y)) return { ok: true };
  const reason = conflict(x, y);
  if (!reason) return { ok: true };
  const [pa, pb] = canonicalOrder(a, b);
  return { ok: false, code: "equivocation", proof: { v: 1, accountId: accountOf(x), reason, a: pa, b: pb } };
}

export function verifyEquivocationProof(p, keys) {
  if (!isObj(p)) return { ok: false, code: "bad-encoding" };
  if (p.v !== 1) return { ok: false, code: "unsupported-version" };
  if (!exactKeys(p, ["v", "accountId", "reason", "a", "b"]) || !isLowerHex(p.accountId, 16)) return { ok: false, code: "bad-encoding" };
  const r = crossCheck(p.a, p.b, keys);
  if (r.ok || r.code !== "equivocation" || r.proof.accountId !== p.accountId || r.proof.reason !== p.reason) return { ok: false, code: "receipt-bad" };
  return { ok: true, proof: r.proof };
}

export function equivocationProofId(p) {
  const t = te.encode(TAG_EQUIVOCATION_PROOF);
  const body = canonicalJsonBytes(p);
  const m = new Uint8Array(t.length + 1 + body.length);
  m.set(t, 0);
  m[t.length] = 0x7c;
  m.set(body, t.length + 1);
  return hex(sha256(m));
}
