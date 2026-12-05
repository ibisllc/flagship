// The newest verified head receipt of this browser's session (docs/architecture-v2/pq-suites.md §26.7, §29.5; Q01
// P14 part 2). The webapp keeps one receipt record beside its chain and asks `receiptFreshness` (lib/authState.js,
// P02R's hook) whether it makes the session's head fresh before an F action.
//
// A record is the hook's input with this browser's first-verify time:
//   { accountId, version, stateHash, pending, issuedAt, firstVerifiedAt, interim, raw }
// `elapsedSinceVerifyMs` is computed at use from the wall clock (a browser has no elapsed clock across reloads).
//
// Receipts are verified with lib/headReceipt.js (P46) under the receipt keys `.com` serves at `/api/receipt-keys`, each
// certified by the cold CA key this shell pins (CA_LEASE_PQ_PIN). Once any certified key exists, only a receipt that
// verifies counts: a missing or bad one leaves the session stale.
//
// INTERIM until the owner's receipt-key ceremony (release/head-receipt-keys.json is empty, so `.com` signs nothing yet):
// with **no** certified key the session uses an interim receipt, `.com`'s answer naming exactly the head this browser
// verified hop by hop over its own read-token request, or the head an approver just published to it (enrolment).
// `interim: true` marks it; the bridge closes by itself the moment a certified key is served.

import { receiptFreshness, stateHash } from "./authState.js";
import { receiptKeysFrom, verifyHeadReceipt } from "./headReceipt.js";
import { CA_LEASE_PQ_PIN } from "./maintainerTrust.js";
import { controlApex } from "./apex.js";

const KEYS_TTL_MS = 3_600_000;
let keyCache = null; // { keys, at }

/** The certified receipt keys (§26.7.1), fetched at most once an hour; [] when `.com` serves none or is unreachable. */
export async function receiptKeys({ fetchImpl = globalThis.fetch, apex = controlApex(), now = Date.now, caPin = CA_LEASE_PQ_PIN } = {}) {
  if (keyCache && now() - keyCache.at < KEYS_TTL_MS) return keyCache.keys;
  let certs = [];
  try {
    const r = await fetchImpl(`${apex}/api/receipt-keys`, { cache: "no-store" });
    const body = r.ok ? await r.json() : null;
    certs = Array.isArray(body?.certs) ? body.certs : [];
  } catch {
    if (keyCache) return keyCache.keys;
  }
  const keys = receiptKeysFrom(certs, caPin, now());
  keyCache = { keys, at: now() };
  return keys;
}

/** Tests: forget the cached keys (or install a set). */
export function setReceiptKeysForTests(keys, at = Date.now()) {
  keyCache = keys ? { keys, at } : null;
}

/** `(receipt) → record fields | "receipt-bad"` under `keys`; null when there is no receipt to check. */
export function verifyReceipt(receipt, keys = []) {
  if (receipt == null) return null;
  if (keys.length === 0) return "receipt-bad";
  const v = verifyHeadReceipt(receipt, keys);
  return v.ok ? v.receipt : "receipt-bad";
}

/** A verified receipt for `state` as a stored record, or null when there is none or it does not verify. */
export function receiptRecord(receipt, state, now, keys = []) {
  const v = verifyReceipt(receipt, keys);
  if (!v || v === "receipt-bad") return null;
  if (v.accountId !== state.body.accountId) return null;
  return { ...v, firstVerifiedAt: now, interim: false, raw: receipt };
}

/** INTERIM (no certified receipt key yet): `.com`'s head equal to the head this browser verified, as issued now. */
export function interimReceiptFor(head, state, now, keys = []) {
  if (keys.length > 0) return null;
  if (!head || head.version !== state.body.version || head.stateHash !== state.stateHash) return null;
  return { accountId: state.body.accountId, version: state.body.version, stateHash: state.stateHash, pending: "none", issuedAt: now, firstVerifiedAt: now, interim: true, raw: null };
}

/**
 * The verifier acceptEnrolResult takes during an enrolment: the result's signed receipt under `keys`; INTERIM, with no
 * certified key yet, the approver (an admin phone over QR pipe v3, or the recovery surface) has just published the
 * result's head, so its newest hop is taken as fresh. `keep(record)` receives what the session stores.
 */
export function enrolReceiptVerifier(message, at, keep = () => {}, keys = []) {
  return (receipt) => {
    const signed = verifyReceipt(receipt, keys);
    if (signed === "receipt-bad") return "receipt-bad";
    if (signed) {
      keep({ ...signed, firstVerifiedAt: at, interim: false, raw: receipt });
      return { ...signed, firstVerifiedAt: at, elapsedSinceVerifyMs: 0, verifiedThisBoot: true };
    }
    if (keys.length > 0) return "receipt-bad";
    const last = Array.isArray(message?.hops) ? message.hops[message.hops.length - 1] : null;
    if (!last?.body) return "receipt-bad";
    const rec = { accountId: last.body.accountId, version: last.body.version, stateHash: stateHash(last.body), pending: "none", issuedAt: at, firstVerifiedAt: at, interim: true, raw: null };
    keep(rec);
    return { ...rec, elapsedSinceVerifyMs: 0, verifiedThisBoot: true };
  };
}

/** "fresh" | "needs-fetch" | "auth-state-stale" for the session's head under its stored receipt (§26.7.3). */
export function sessionFreshness(session, now = Date.now()) {
  const st = session?.authState;
  const r = session?.receipt;
  if (!st) return "auth-state-stale";
  const effective = { accountId: st.body.accountId, version: st.body.version, stateHash: st.stateHash };
  if (!r) return "auth-state-stale";
  return receiptFreshness(effective, [{ ...r, elapsedSinceVerifyMs: Math.max(0, now - r.firstVerifiedAt), verifiedThisBoot: true }]);
}

export const isFresh = (session, now = Date.now()) => sessionFreshness(session, now) === "fresh";
