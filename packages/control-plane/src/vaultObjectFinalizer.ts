import type { IssuerSqlite } from "./orgAdmissionSqlite.js";
import type { SqliteVaultAuthorityLedger } from "./vaultAuthorityLedger.js";
import { SqliteVaultObjectIntents } from "./vaultObjectIntents.js";
import { completeVaultBoundMultipart, type VaultBoundObjectStore } from "./vaultObjectStore.js";

export interface VaultFinalizerDepsV3 {
  sql: IssuerSqlite;
  ledger: SqliteVaultAuthorityLedger;
  intents: SqliteVaultObjectIntents;
  transactionSync<T>(fn: () => T): T;
  provider: VaultBoundObjectStore;
  /** Acknowledges the frozen admission or staged manifest under the current independent recovery/deployment fence. */
  recoveryBarrier(stage: "admission" | "publication", context: {vaultId: string; operationId: string; providerKey: string; authorityHead: string; grantId: string; contentCommitment: string}): Promise<boolean>;
}
/** Completes only a previously admitted frozen operation. Later grant revocation is not a new authorization. */
export async function finalizeVaultObjectV3(deps: VaultFinalizerDepsV3, vaultId: string, operationId: string): Promise<{status: "held" | "retry" | "stored"}> {
  const final = deps.transactionSync(() => deps.intents.finalization(deps.ledger, vaultId, operationId));
  if (!final) return {status: "held"};
  const context = {vaultId, operationId, providerKey: final.providerKey, authorityHead: final.proof.request.headDigest,
    grantId: final.proof.request.grantId, contentCommitment: final.payload.contentCommitment};
  const barrier = async (stage: "admission" | "publication") => {
    try {return await deps.recoveryBarrier(stage, {...context});} catch {return false;}
  };
  if (!(await barrier("admission"))) return {status: "held"};
  try {
    await completeVaultBoundMultipart(deps.provider, final.providerKey, final.uploadId, {bytes: final.payload.ciphertextBytes,
      bindingDigest: final.bindingDigest, contentCommitment: final.payload.contentCommitment, parts: final.payload.parts});
  } catch {return {status: "retry"};}
  if (!deps.transactionSync(() => deps.intents.stageFinalizationInTransaction(deps.sql, deps.ledger, vaultId, operationId))) return {status: "held"};
  if (!(await barrier("publication"))) return {status: "held"};
  return {status: deps.transactionSync(() => deps.intents.releaseFinalizationInTransaction(deps.sql, deps.ledger, vaultId, operationId)) ? "stored" : "held"};
}
