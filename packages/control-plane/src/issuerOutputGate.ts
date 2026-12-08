import type { IssuerRecoveryHead } from "./issuerRecoveryJournal.js";

interface Head {sequence: number; digest: string}
export interface IssuerOutputFence {
  /** Private authenticated independent journal binding. */
  currentHead(nonce: string): Promise<IssuerRecoveryHead | null>;
  deployment: {epoch: number; keyId: string};
  nonce(): string;
  maximumDurationMs?: number;
}
export type IssuerOutputResult<T> = {ok: true; value: T; head: IssuerRecoveryHead} |
  {ok: false; reason: "invalid-configuration" | "local-state-held" | "journal-unavailable" | "deployment-mismatch" | "head-changed" | "preparation-failed" | "deadline"};
const valid = (head: Head | null): head is Head => !!head && Number.isSafeInteger(head.sequence) && head.sequence >= 0 &&
  typeof head.digest === "string" && /^[0-9a-f]{64}$/.test(head.digest) && (head.sequence === 0 ? head.digest === "0".repeat(64) : head.digest !== "0".repeat(64));
const same = (a: Head | null, b: Head) => valid(a) && a.sequence === b.sequence && a.digest === b.digest;

/** Prepare must compute only; it must not publish or acknowledge output before this guard returns success.
 * Private issuer output guard, not a client-verifiable witness. No success lifts a deployment/recovery fence. */
export async function prepareCurrentIssuerOutput<T>(deps: IssuerOutputFence & {
  /** Synchronous snapshot, null when fenced, incompletely restored or any local record awaits acknowledgment. */
  localHead(): Head | null;
  /** Trusted clock and CSPRNG, not values from an HTTP request. */
  now(): number;
}, prepare: (head: Head) => Promise<T>): Promise<IssuerOutputResult<T>> {
  const limit = deps.maximumDurationMs ?? 5000;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 30_000 || !Number.isSafeInteger(deps.deployment.epoch) || deps.deployment.epoch < 1 ||
      typeof deps.deployment.keyId !== "string" || !/^[0-9a-f]{64}$/.test(deps.deployment.keyId)) return {ok: false, reason: "invalid-configuration"};
  const epoch = deps.deployment.epoch, keyId = deps.deployment.keyId;
  const start = deps.now();
  if (!Number.isSafeInteger(start) || start < 0) return {ok: false, reason: "invalid-configuration"};
  const timely = () => {const now = deps.now(); return Number.isSafeInteger(now) && now >= start && now - start <= limit;};
  try {
    const local = deps.localHead();
    if (!valid(local)) return {ok: false, reason: "local-state-held"};
    const expected = {...local};
    const nonce = deps.nonce();
    if (!/^[0-9a-f]{64}$/.test(nonce)) return {ok: false, reason: "invalid-configuration"};
    const first = await deps.currentHead(nonce);
    if (!timely()) return {ok: false, reason: "deadline"};
    if (!valid(first) || first.nonce !== nonce) return {ok: false, reason: "journal-unavailable"};
    if (first.epoch !== epoch || first.deploymentKeyId !== keyId) return {ok: false, reason: "deployment-mismatch"};
    if (!same(first, expected) || !same(deps.localHead(), expected)) return {ok: false, reason: "head-changed"};
    let value: T;
    try {value = await prepare({...expected});} catch {return {ok: false, reason: "preparation-failed"};}
    if (!timely()) return {ok: false, reason: "deadline"};
    const finalNonce = deps.nonce();
    if (!/^[0-9a-f]{64}$/.test(finalNonce) || finalNonce === nonce) return {ok: false, reason: "invalid-configuration"};
    const final = await deps.currentHead(finalNonce);
    if (!timely()) return {ok: false, reason: "deadline"};
    if (!valid(final) || final.nonce !== finalNonce) return {ok: false, reason: "journal-unavailable"};
    if (final.epoch !== epoch || final.deploymentKeyId !== keyId || deps.deployment.epoch !== epoch || deps.deployment.keyId !== keyId) return {ok: false, reason: "deployment-mismatch"};
    if (!same(final, expected) || !same(deps.localHead(), expected)) return {ok: false, reason: "head-changed"};
    return {ok: true, value, head: {...final}};
  } catch {return {ok: false, reason: "journal-unavailable"};}
}
