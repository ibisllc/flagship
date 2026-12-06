/**
 * `.com`'s head receipts and transparency inbox (pq-suites.md §26.7, §32.3; Q01 P46).
 *
 * `.com` signs, with the receipt key (`HEAD_RECEIPT_KEY`), what its effective head is (`flagship/head-receipt/v1`) and
 * how each recovery ended (`flagship/recovery-decision/v1`). A receipt is cached per account and reissued at most once a
 * minute or when the head or the pending recovery changes. Holders that catch two statements that cannot both be true
 * post the pair to the public inbox, which keeps every proof that verifies under a certified receipt key.
 *
 * Routes (apps/com): `GET /api/accounts/:id/head-receipt` (public: a receipt reveals a version counter and a hash),
 * `GET /api/receipt-keys` (the certificates), `POST /api/transparency/equivocation`,
 * `GET /api/transparency/equivocation?account=<id>`.
 */
import {
  cancelDigest,
  crossCheck,
  receiptKeysFrom,
  verifyHeadReceipt,
  signHeadReceipt,
  signRecoveryDecision,
  verifyEquivocationProof,
  equivocationProofId,
  type HeadReceiptWire,
  type ReceiptCaPin,
  type RecoveryDecisionWire,
  type VerifiedRecoveryDecision,
} from "@flagship/protocol";
import type { AuthStateStorage, EquivocationProofStorage, RecoveryPendingRow } from "@flagship/storage";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

/** A receipt is reissued at most this often per account while nothing changes (§26.7.2). */
export const RECEIPT_REISSUE_MS = 60_000;
/** Proofs served per account. */
export const EQUIVOCATION_LIST_LIMIT = 50;

export interface HeadReceiptDeps {
  store: AuthStateStorage;
  /** edSeed(32) ‖ mldsaSeed(32) of the receipt key; unset ⇒ `.com` issues no receipts (holders then stall sensitive work). */
  receiptSecret?: Uint8Array;
  now?: () => number;
}

const NO_STORE = { "cache-control": "private, no-store" } as const;
const nowOf = (deps: { now?: () => number }): number => (deps.now ?? (() => Date.now()))();

const cache = new Map<string, { key: string; at: number; receipt: HeadReceiptWire }>();

/** Test seam: forget cached receipts. */
export function clearReceiptCache(): void {
  cache.clear();
}

/** `pending` for a receipt: a recovery waiting on `.com`, else "none". */
export function pendingOf(row: RecoveryPendingRow | undefined | null): string {
  return row && row.state === "pending" ? `${row.proposalHash}:${row.cancelBy}` : "none";
}

/** The receipt for `accountId`'s current effective head, or null without a receipt key or a state. */
export async function issueHeadReceipt(deps: HeadReceiptDeps, accountId: string): Promise<HeadReceiptWire | null> {
  if (!deps.receiptSecret) return null;
  const [head, pending] = await Promise.all([deps.store.head(accountId), deps.store.recoveryPending(accountId)]);
  if (!head) return null;
  const now = nowOf(deps);
  const p = pendingOf(pending);
  const key = `${head.version}|${head.stateHash}|${p}`;
  const hit = cache.get(accountId);
  if (hit && hit.key === key && now - hit.at < RECEIPT_REISSUE_MS && hit.at <= now) return hit.receipt;
  const receipt = signHeadReceipt({ accountId, version: head.version, stateHash: head.stateHash, pending: p, issuedAt: now }, deps.receiptSecret);
  cache.set(accountId, { key, at: now, receipt });
  return receipt;
}

/** `receipt` to add to a reply body, when `.com` has a receipt key. */
export async function receiptField(deps: HeadReceiptDeps, accountId: string): Promise<{ receipt?: HeadReceiptWire }> {
  const r = await issueHeadReceipt(deps, accountId);
  return r ? { receipt: r } : {};
}

/** Signs a recovery decision; null without a receipt key (the interim unsigned fields stay). */
export function signDecision(deps: HeadReceiptDeps, fields: VerifiedRecoveryDecision): RecoveryDecisionWire | null {
  return deps.receiptSecret ? signRecoveryDecision(fields, deps.receiptSecret) : null;
}

/** The `cancelled` decision fields for a cancel `.com` committed (§32.3: cancelDigest over the cancel as kept). */
export function cancelledDecision(row: RecoveryPendingRow, cancel: unknown, decidedAt: number): VerifiedRecoveryDecision {
  return {
    accountId: row.accountId,
    proposalHash: row.proposalHash,
    outcome: "cancelled",
    baseVersion: row.baseVersion,
    baseHash: row.baseHash,
    cancelBy: row.cancelBy,
    decidedAt,
    cancelDigest: cancelDigest(cancel),
  };
}

/** `GET /api/accounts/:id/head-receipt`: 503 `receipt-unavailable` while `.com` has no receipt key. */
export async function handleGetHeadReceipt(deps: HeadReceiptDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  if (!deps.receiptSecret) return { status: 503, body: { error: "receipt-unavailable", code: "receipt-unavailable" }, headers: { ...NO_STORE } };
  const r = await issueHeadReceipt(deps, accountId);
  if (!r) return { status: 404, body: { error: "auth-state-unknown", code: "auth-state-unknown" }, headers: { ...NO_STORE } };
  return ok({ receipt: r }, { ...NO_STORE });
}

/** `GET /api/receipt-keys`: every receipt-key certificate `.com` knows (boxes also read them from their checkout). */
export function handleGetReceiptKeys(certs: readonly unknown[]): HandlerResponseWithHeaders {
  return ok({ certs }, { "cache-control": "public, max-age=300" });
}

export interface TransparencyDeps {
  proofs: EquivocationProofStorage;
  certs: readonly unknown[];
  caPin: ReceiptCaPin;
  now?: () => number;
}

/**
 * `POST /api/transparency/equivocation` with `{ proof }` (§26.7.2): kept when both statements verify under a
 * certified receipt key and conflict as the proof says. 201 when new, 200 when already kept, 400 otherwise.
 */
export async function handlePostEquivocation(deps: TransparencyDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const proof = (body as { proof?: unknown } | null)?.proof;
  const v = verifyEquivocationProof(proof, receiptKeysFrom(deps.certs, deps.caPin, now));
  if (!v.ok) return { status: 400, body: { error: v.code, code: v.code }, headers: { ...NO_STORE } };
  const id = equivocationProofId(v.proof);
  const added = await deps.proofs.put({ id, accountId: v.proof.accountId, reason: v.proof.reason, proofJson: JSON.stringify(v.proof), receivedAt: now });
  return { status: added ? 201 : 200, body: { ok: true, id, reason: v.proof.reason }, headers: { ...NO_STORE } };
}

/** `GET /api/transparency/equivocation?account=<accountId>`: the proofs kept for one account (public evidence). */
export async function handleListEquivocation(deps: Pick<TransparencyDeps, "proofs">, accountId: string | null): Promise<HandlerResponseWithHeaders> {
  if (!accountId || !/^[0-9a-f]{32}$/.test(accountId)) return { status: 400, body: { error: "bad-encoding", code: "bad-encoding" }, headers: { ...NO_STORE } };
  const rows = await deps.proofs.listForAccount(accountId, EQUIVOCATION_LIST_LIMIT);
  return ok({ accountId, proofs: rows.map((r) => ({ id: r.id, reason: r.reason, receivedAt: r.receivedAt, proof: JSON.parse(r.proofJson) as unknown })) }, { ...NO_STORE });
}

export interface BoxReceiptDeps extends HeadReceiptDeps, TransparencyDeps {}

/**
 * The newest receipt a box verified, as its heartbeat carries it (`headReceipt`, §26.7.2; P05R left it unread): it must
 * verify under a certified receipt key and name the box's own account, then it is cross-checked against the receipt
 * `.com` would issue now. A conflict (`.com` showed this box another head, or its receipt key signed something its
 * chain does not hold) is kept in the transparency inbox like a proof a holder posts, and logged. A receipt naming a
 * version `.com` holds with another stateHash is logged too: that alone is not a two-statement proof.
 * Never refuses the heartbeat. Returns what it found (for tests and logs).
 */
export async function consumeBoxHeadReceipt(
  deps: BoxReceiptDeps,
  accountId: string,
  raw: unknown,
): Promise<"ok" | "ignored" | "equivocation" | "history-mismatch"> {
  if (raw === undefined || raw === null) return "ignored";
  const now = nowOf(deps);
  const keys = receiptKeysFrom(deps.certs, deps.caPin, now);
  const v = verifyHeadReceipt(raw, keys);
  if (!v.ok || v.receipt.accountId !== accountId) return "ignored";
  const mine = await issueHeadReceipt(deps, accountId);
  if (mine) {
    const c = crossCheck(raw, mine, keys);
    if (!c.ok && c.code === "equivocation") {
      const id = equivocationProofId(c.proof);
      await deps.proofs.put({ id, accountId, reason: c.proof.reason, proofJson: JSON.stringify(c.proof), receivedAt: now }).catch(() => false);
      console.error(`head-receipt: a box of account ${accountId.slice(0, 8)} holds a receipt that conflicts with .com's head (${c.proof.reason}, proof ${id.slice(0, 12)})`);
      return "equivocation";
    }
  }
  const held = await deps.store.stateAt(accountId, v.receipt.version);
  if (held && held.stateHash !== v.receipt.stateHash) {
    console.error(`head-receipt: a box of account ${accountId.slice(0, 8)} holds a receipt for version ${v.receipt.version} that .com's chain does not hold`);
    return "history-mismatch";
  }
  return "ok";
}
