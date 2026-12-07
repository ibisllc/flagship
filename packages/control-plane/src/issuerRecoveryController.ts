import type { IssuerRecoveryHead } from "./issuerRecoveryJournal.js";
import type { IssuerRecoveryRecord, SqliteOrgAdmissionLedger } from "./orgAdmissionSqlite.js";

export interface IssuerRecoverySource {
  /** Private authenticated journal binding, outside serving-tier control. */
  currentHead(nonce: string): Promise<IssuerRecoveryHead | null>;
  readPage(target: { sequence: number; digest: string }, after: number, limit: number): Promise<IssuerRecoveryRecord[] | null>;
}
export type IssuerRecoveryOutcome = { ok: true; head: IssuerRecoveryHead } |
  { ok: false; reason: "invalid-configuration" | "journal-unavailable" | "deployment-mismatch" | "target-mismatch" | "page-invalid" | "replay-refused" | "incomplete" | "head-changed" };

/** Rebuilds a fenced ledger. Success never enables signing or lifts the external deployment fence. */
export async function recoverIssuerLedger(deps: {
  ledger: Pick<SqliteOrgAdmissionLedger, "beginRestore" | "restoreProgress" | "replayAcknowledged" | "restoredTarget">;
  source: IssuerRecoverySource;
  deployment: { epoch: number; keyId: string };
  /** Cryptographic RNG; never a nonce from a caller's request. */
  nonce(): string;
  maximumPages?: number;
}): Promise<IssuerRecoveryOutcome> {
  const maximumPages = deps.maximumPages ?? 256;
  if (!Number.isSafeInteger(maximumPages) || maximumPages < 1 || maximumPages > 4096 ||
      !Number.isSafeInteger(deps.deployment.epoch) || deps.deployment.epoch < 1 || !/^[0-9a-f]{64}$/.test(deps.deployment.keyId))
    return { ok: false, reason: "invalid-configuration" };
  try {
    const nonce = deps.nonce();
    if (!/^[0-9a-f]{64}$/.test(nonce)) return { ok: false, reason: "invalid-configuration" };
    const first = await deps.source.currentHead(nonce);
    if (!validHead(first, nonce)) return { ok: false, reason: "journal-unavailable" };
    if (first.epoch !== deps.deployment.epoch || first.deploymentKeyId !== deps.deployment.keyId)
      return { ok: false, reason: "deployment-mismatch" };
    const target = { sequence: first.sequence, digest: first.digest };
    if (!await deps.ledger.beginRestore(target)) return { ok: false, reason: "target-mismatch" };
    const progress = deps.ledger.restoreProgress();
    if (!progress || progress.target.sequence !== target.sequence || progress.target.digest !== target.digest || progress.applied.sequence > target.sequence)
      return { ok: false, reason: "target-mismatch" };
    let cursor = progress.applied;
    let pages = 0;
    while (cursor.sequence < target.sequence && pages++ < maximumPages) {
      const page = await deps.source.readPage(target, cursor.sequence, 16);
      if (!Array.isArray(page) || page.length < 1 || page.length > 16) return { ok: false, reason: "page-invalid" };
      for (const record of page) {
        if (!record || record.sequence !== cursor.sequence + 1 || record.previousDigest !== cursor.digest || record.sequence > target.sequence)
          return { ok: false, reason: "page-invalid" };
        if (!await deps.ledger.replayAcknowledged(record)) return { ok: false, reason: "replay-refused" };
        cursor = { sequence: record.sequence, digest: record.digest };
      }
    }
    const restored = deps.ledger.restoredTarget();
    if (!restored || restored.sequence !== target.sequence || restored.digest !== target.digest || cursor.digest !== target.digest)
      return { ok: false, reason: "incomplete" };
    const finalNonce = deps.nonce();
    if (!/^[0-9a-f]{64}$/.test(finalNonce) || finalNonce === nonce) return { ok: false, reason: "invalid-configuration" };
    const head = await deps.source.currentHead(finalNonce);
    if (!validHead(head, finalNonce)) return { ok: false, reason: "journal-unavailable" };
    if (head.epoch !== first.epoch || head.deploymentKeyId !== first.deploymentKeyId || head.sequence !== first.sequence || head.digest !== first.digest)
      return { ok: false, reason: "head-changed" };
    return { ok: true, head };
  } catch {
    return { ok: false, reason: "journal-unavailable" };
  }
}

function validHead(head: IssuerRecoveryHead | null, nonce: string): head is IssuerRecoveryHead {
  return !!head && head.nonce === nonce && Number.isSafeInteger(head.sequence) && head.sequence >= 0 &&
    typeof head.digest === "string" && /^[0-9a-f]{64}$/.test(head.digest) &&
    (head.sequence === 0 ? head.digest === "0".repeat(64) : head.digest !== "0".repeat(64)) &&
    Number.isSafeInteger(head.epoch) && head.epoch >= 1 && typeof head.deploymentKeyId === "string" && /^[0-9a-f]{64}$/.test(head.deploymentKeyId);
}
