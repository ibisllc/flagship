// The newest verified head receipt of this browser's session (docs/architecture-v2/pq-suites.md §26.7, §29.5; Q01
// P14 part 2). The webapp keeps one receipt record beside its chain and asks `receiptFreshness` (lib/authState.js,
// P02R's hook) whether it makes the session's head fresh before an F action.
//
// A record is the hook's input with this browser's first-verify time:
//   { accountId, version, stateHash, pending, issuedAt, firstVerifiedAt, interim, raw }
// `elapsedSinceVerifyMs` is computed at use from the wall clock (a browser has no elapsed clock across reloads).
//
// INTERIM until P46 merges (`.com` signs no receipt yet): `verifyReceipt` refuses every signed receipt it is handed
// (it cannot check one) and the session uses an **interim receipt**: `.com`'s answer naming exactly the head this
// browser verified hop by hop, over its own read-token request, or the head an approver just published to it
// (enrolment). P46 replaces `verifyReceipt` with lib/headReceipt.js and deletes `interimReceiptFor` and
// `interimEnrolReceipt`.

import { receiptFreshness, stateHash } from "./authState.js";

/** P46's verifier slot: `(receipt) → record | "receipt-bad"`. Until P46 nothing signed verifies here. */
export function verifyReceipt(receipt) {
  return receipt == null ? null : "receipt-bad";
}

/** A verified receipt for `state` as a stored record, or null when there is none or it does not verify. */
export function receiptRecord(receipt, state, now) {
  const v = verifyReceipt(receipt);
  if (!v || v === "receipt-bad") return null;
  if (v.accountId !== state.body.accountId) return null;
  return { ...v, firstVerifiedAt: now, interim: false, raw: receipt };
}

/** INTERIM (P46): `.com`'s head equal to the head this browser verified, as a receipt issued now. */
export function interimReceiptFor(head, state, now) {
  if (!head || head.version !== state.body.version || head.stateHash !== state.stateHash) return null;
  return { accountId: state.body.accountId, version: state.body.version, stateHash: state.stateHash, pending: "none", issuedAt: now, firstVerifiedAt: now, interim: true, raw: null };
}

/**
 * INTERIM (P46): the verifier acceptEnrolResult takes during an enrolment. The approver (an admin phone over QR pipe
 * v3, or the recovery surface) has just published the result's head; with no signed receipt yet its newest hop is
 * taken as fresh. `keep(record)` receives what the session stores.
 */
export function interimEnrolReceipt(message, at, keep = () => {}) {
  return (receipt) => {
    const signed = verifyReceipt(receipt);
    if (signed === "receipt-bad") return "receipt-bad";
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
