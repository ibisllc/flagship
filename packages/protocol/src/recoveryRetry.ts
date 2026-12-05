/**
 * The owner's retry rule for `recovery-replace` (pq-suites.md §32.3.1, owner decision 2026-12-05), shared by the two
 * stateful holders (each box and `.com`). It runs after `recoveryStep` created a new pending record: a proposal first
 * seen within 30 days of the holder's last cancel waits 7 days instead of `recoveryDelaySec`, and cannot be cancelled.
 * Cancels themselves need an admin credential whose custody is not `software` (`recoveryCancelCustodyOk`).
 */
import type { Custody } from "./credential.js";

export const RECOVERY_RETRY_WINDOW_MS = 30 * 86_400_000;
export const RECOVERY_RETRY_DELAY_MS = 7 * 86_400_000;

/** A cancel refused because the pending proposal is a retry the rule made final. */
export const RECOVERY_FINAL = "recovery-final" as const;

export interface RecoveryRetryTerms {
  effectAt: number;
  cancellable: boolean;
}

/**
 * The terms of a newly pending proposal first seen at `firstSeenAt`, given the record's own `effectAt` (from
 * `recoveryStep`) and the time of the holder's last honoured cancel (null when none).
 */
export function recoveryRetryTerms(firstSeenAt: number, effectAt: number, lastCancelledAt: number | null): RecoveryRetryTerms {
  if (lastCancelledAt !== null && firstSeenAt - lastCancelledAt <= RECOVERY_RETRY_WINDOW_MS) {
    return { effectAt: Math.max(effectAt, firstSeenAt + RECOVERY_RETRY_DELAY_MS), cancellable: false };
  }
  return { effectAt, cancellable: true };
}

/** A `recovery.cancel` signer must hold its keys in hardware (`hardware` or `hardware-wrapped`), never software. */
export function recoveryCancelCustodyOk(custody: Custody): boolean {
  return custody === "hardware" || custody === "hardware-wrapped";
}
