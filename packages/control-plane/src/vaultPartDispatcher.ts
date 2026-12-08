import type { IssuerSqlite } from "./orgAdmissionSqlite.js";
import type { SqliteVaultAuthorityLedger } from "./vaultAuthorityLedger.js";
import { SqliteVaultObjectIntents, type VaultPartCapabilityV3 } from "./vaultObjectIntents.js";
import type { VaultBoundObjectStore } from "./vaultObjectStore.js";
export interface VaultPartDispatcherDepsV3 {
  sql: IssuerSqlite;
  ledger: SqliteVaultAuthorityLedger;
  intents: SqliteVaultObjectIntents;
  transactionSync<T>(fn: () => T): T;
  now(): number;
  provider: Pick<VaultBoundObjectStore, "presignBoundPart">;
  recoveryBarrier(stage: "admission" | "capability", context: {vaultId: string; operationId: string; providerKey: string; expiresAt?: number}): Promise<boolean>;
}
export async function dispatchVaultPartV3(deps: VaultPartDispatcherDepsV3, vaultId: string, operationId: string): Promise<{status: "held" | "expired"} | {status: "ready"; capability: VaultPartCapabilityV3}> {
  const dispatch = deps.transactionSync(() => deps.intents.partDispatch(deps.ledger, vaultId, operationId));
  if (!dispatch) {
    deps.transactionSync(() => deps.intents.cancelPartInTransaction(deps.sql, deps.ledger, vaultId, operationId, "authorization-stale"));
    return {status: "held"};
  }
  const barrier = async (stage: "admission" | "capability", expiresAt?: number) => {
    try {return await deps.recoveryBarrier(stage, {vaultId, operationId, providerKey: dispatch.providerKey, ...(expiresAt === undefined ? {} : {expiresAt})});}
    catch {return false;}
  };
  if (!(await barrier("admission"))) return {status: "held"};
  let stored = deps.transactionSync(() => deps.intents.partCapability(deps.ledger, vaultId, operationId));
  if (!stored) {
    if (!deps.transactionSync(() => deps.intents.partDispatch(deps.ledger, vaultId, operationId))) return {status: "held"};
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0) return {status: "held"};
    const issuedAt = Math.floor(now / 1000) * 1000, expiresAt = issuedAt + 60_000;
    const signed = await deps.provider.presignBoundPart(dispatch.providerKey, dispatch.uploadId, dispatch.payload.partNumber, 60, dispatch.payload.bytes, dispatch.payload.sha256, issuedAt);
    const capability = {...signed, issuedAt, expiresAt};
    if (!deps.transactionSync(() => deps.intents.stagePartCapabilityInTransaction(deps.sql, deps.ledger, vaultId, operationId, capability))) return {status: "held"};
    stored = {capability, released: false};
  }
  if (deps.now() >= stored.capability.expiresAt) {
    deps.transactionSync(() => deps.intents.cancelPartInTransaction(deps.sql, deps.ledger, vaultId, operationId, "capability-expired"));
    return {status: "expired"};
  }
  if (!(await barrier("capability", stored.capability.expiresAt))) return {status: "held"};
  if (!deps.transactionSync(() => deps.intents.releasePartCapabilityInTransaction(deps.sql, deps.ledger, vaultId, operationId, deps.now()))) return {status: "held"};
  return {status: "ready", capability: stored.capability};
}
