import type { IssuerSqlite } from "./orgAdmissionSqlite.js";
import type { SqliteVaultAuthorityLedger } from "./vaultAuthorityLedger.js";
import { SqliteVaultObjectIntents } from "./vaultObjectIntents.js";
import type { VaultBoundObjectStore } from "./vaultObjectStore.js";
export interface VaultTerminationDepsV3 {
  sql: IssuerSqlite;
  ledger: SqliteVaultAuthorityLedger;
  intents: SqliteVaultObjectIntents;
  transactionSync<T>(fn: () => T): T;
  provider: Pick<VaultBoundObjectStore, "delete" | "headBoundObject">;
  recoveryBarrier(stage: "admission" | "publication", context: {vaultId: string; operationId: string; providerKey: string; operation: "upload-abort" | "delete"}): Promise<boolean>;
}
/** Replays only the admitted exact-generation removal. Abort queues repeated cleanup; delete verifies remote absence. */
export async function terminateVaultObjectV3(deps: VaultTerminationDepsV3, vaultId: string, operationId: string): Promise<{status: "held" | "retry" | "aborted" | "deleted"}> {
  const action = deps.transactionSync(() => deps.intents.termination(deps.ledger, vaultId, operationId));
  if (!action) return {status: "held"};
  const barrier = async (stage: "admission" | "publication") => {
    try {return await deps.recoveryBarrier(stage, {vaultId, operationId, providerKey: action.providerKey, operation: action.payload.op});} catch {return false;}
  };
  if (!(await barrier("admission"))) return {status: "held"};
  if (action.payload.op === "delete") {
    try {await deps.provider.delete(action.providerKey);} catch { /* Reconcile the exact key before deciding. */ }
    try {if (await deps.provider.headBoundObject(action.providerKey)) return {status: "retry"};} catch {return {status: "retry"};}
  }
  if (!deps.transactionSync(() => deps.intents.stageTerminationInTransaction(deps.sql, deps.ledger, vaultId, operationId))) return {status: "held"};
  if (!(await barrier("publication"))) return {status: "held"};
  if (!deps.transactionSync(() => deps.intents.releaseTerminationInTransaction(deps.sql, deps.ledger, vaultId, operationId))) return {status: "held"};
  return {status: action.payload.op === "delete" ? "deleted" : "aborted"};
}
