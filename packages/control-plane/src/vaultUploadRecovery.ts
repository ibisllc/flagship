import type { IssuerSqlite } from "./orgAdmissionSqlite.js";
import { SqliteVaultObjectIntents, type VaultCreateDispatchV3 } from "./vaultObjectIntents.js";
import type { VaultBoundObjectStore } from "./vaultObjectStore.js";

export type VaultUploadRecoveryResultV3 =
  {status: "selected"; uploadId: string} |
  {status: "held" | "cancelled" | "recover-only" | "missing" | "ambiguous"};
export interface VaultUploadRecoveryDepsV3 {
  sql: IssuerSqlite;
  intents: SqliteVaultObjectIntents;
  transactionSync<T>(fn: () => T): T;
  provider: Pick<VaultBoundObjectStore, "createBoundMultipart" | "listExactMultipartUploads">;
  /** Independent journal acknowledgment AND current deployment/recovery fence; not a serving cache. */
  recoveryBarrier(stage: "create-claim" | "upload-selection", context: VaultCreateDispatchV3 & {vaultId: string; operationId: string}): Promise<boolean>;
}
/** Private coordinator. A selected ID is not a write capability; every URL still needs current authorization. */
export async function recoverVaultUploadV3(deps: VaultUploadRecoveryDepsV3, vaultId: string, operationId: string): Promise<VaultUploadRecoveryResultV3> {
  if (![vaultId, operationId].every(v => typeof v === "string" && /^[0-9a-f]{32}$/.test(v))) return {status: "held"};
  const claim = deps.transactionSync(() => deps.intents.claimCreateInTransaction(deps.sql, vaultId, operationId));
  if (!claim) return {status: "cancelled"};
  const barrier = async (stage: "create-claim" | "upload-selection", uploadId = claim.uploadId) => {
    try {return await deps.recoveryBarrier(stage, structuredClone({...claim, vaultId, operationId, uploadId}));}
    catch {return false;}
  };
  if (!(await barrier("create-claim"))) return {status: "held"};
  let uploadId = claim.uploadId;
  if (!uploadId) {
    if (claim.kind === "dispatch-once") {
      try {uploadId = await deps.provider.createBoundMultipart(claim.providerKey, claim.bindingDigest);}
      catch {return {status: "recover-only"};}
    } else {
      let ids: string[];
      try {ids = await deps.provider.listExactMultipartUploads(claim.providerKey);}
      catch {return {status: "held"};}
      if (!Array.isArray(ids)) return {status: "held"};
      if (!ids.length) return {status: "missing"};
      if (ids.length !== 1) return {status: "ambiguous"};
      uploadId = ids[0]!;
    }
  }
  const adopt = () => deps.transactionSync(() => deps.intents.adoptUploadInTransaction(deps.sql, vaultId, operationId, claim.providerKey, uploadId!));
  if (!adopt()) return {status: "cancelled"};
  if (!(await barrier("upload-selection", uploadId))) return {status: "held"};
  // Revocation may have committed while the selection's independent acknowledgment was in flight.
  if (!adopt()) return {status: "cancelled"};
  return {status: "selected", uploadId};
}
