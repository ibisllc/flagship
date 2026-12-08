import type { IssuerSqlite } from "./orgAdmissionSqlite.js";
import { SqliteVaultObjectIntents, type VaultCleanupGenerationV3 } from "./vaultObjectIntents.js";
import type { VaultBoundObjectStore } from "./vaultObjectStore.js";

export interface VaultCleanupDepsV3 {
  sql: IssuerSqlite;
  intents: SqliteVaultObjectIntents;
  transactionSync<T>(fn: () => T): T;
  provider: Pick<VaultBoundObjectStore, "listExactMultipartUploads" | "abort" | "delete">;
  /** Journal acknowledgment, current deployment fence and this exact retired generation. */
  recoveryBarrier(context: VaultCleanupGenerationV3 & {effect: "inventory" | "abort" | "delete"; uploadId?: string}): Promise<boolean>;
}
/** One bounded retry pass. Empty listings and successful aborts never erase retirement or future retry work. */
export async function cleanupVaultUploadV3(deps: VaultCleanupDepsV3, providerKey: string): Promise<{status: "held" | "retry"; aborted: number; deleted: boolean}> {
  let aborted = 0, deleted = false;
  const outcome = (status: "held" | "retry") => ({status, aborted, deleted});
  const current = () => deps.transactionSync(() => deps.intents.cleanupGeneration(providerKey));
  const barrier = async (effect: "inventory" | "abort" | "delete", uploadId?: string) => {
    const generation = current();
    if (!generation) return false;
    try {return await deps.recoveryBarrier({...generation, effect, ...(uploadId === undefined ? {} : {uploadId})});}
    catch {return false;}
  };
  if (!(await barrier("inventory"))) return outcome("held");
  let ids: string[];
  try {ids = await deps.provider.listExactMultipartUploads(providerKey);} catch {return outcome("retry");}
  if (!deps.transactionSync(() => deps.intents.observeCleanupUploadsInTransaction(deps.sql, providerKey, ids))) return outcome("held");
  const batch = deps.transactionSync(() => deps.intents.claimCleanupBatchInTransaction(deps.sql, providerKey));
  if (!batch) return outcome("held");
  for (const uploadId of batch) {
    if (!(await barrier("abort", uploadId)) || !current()) return outcome("held");
    try {await deps.provider.abort(providerKey, uploadId); aborted++;} catch { /* Retained for another bounded pass. */ }
  }
  if (!(await barrier("delete")) || !current()) return outcome("held");
  try {await deps.provider.delete(providerKey); deleted = true;} catch { /* Retained for another bounded pass. */ }
  return outcome("retry");
}
