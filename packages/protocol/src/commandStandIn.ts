/**
 * STAND-IN (pq-suites.md §26.6.3): a local `freshness` (P02's `authState.ts`), written from §28.7, for the command-v1
 * vectors and gate tests. Delete it when P02 lands and use theirs; the command-v1 vectors decide any disagreement.
 * Not exported from the package index, so it can never collide with the real module.
 */

/** A checkpoint whose signature the holder has already verified under the state it names (§28.7 rule 1, first part). */
export interface StandInCheckpoint {
  version: number;
  stateHash: string;
  issuedAt: number;
}

const DAY_MS = 86_400_000;
const SKEW = 300_000;

/** §28.7 `freshness(head, checkpoints, now, command?)` over checkpoints already verified by the holder. */
export function freshness(
  head: { version: number; stateHash: string; adminIds: ReadonlySet<string> },
  checkpoints: readonly StandInCheckpoint[],
  now: number,
  command?: { signer: string; issuedAt: number },
): "fresh" | "needs-fetch" | "auth-state-stale" {
  let fresh = false;
  let newer = false;
  for (const c of checkpoints) {
    if (c.version < head.version) continue;
    if (c.issuedAt > now + SKEW || now - c.issuedAt > DAY_MS) continue;
    if (c.version === head.version) {
      if (c.stateHash === head.stateHash) fresh = true;
      continue;
    }
    newer = true;
  }
  if (newer) return "needs-fetch";
  if (fresh) return "fresh";
  if (command && head.adminIds.has(command.signer) && command.issuedAt <= now + SKEW && now - command.issuedAt <= DAY_MS) {
    return "fresh";
  }
  return "auth-state-stale";
}
