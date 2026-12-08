import { sha256 } from "@noble/hashes/sha256";
import {
  applyVaultAuthorityChangeV3, canonicalVaultWriteV3, initializeVaultAuthorityV3, verifyVaultWriteV3,
  vaultWritePayloadDigestV3, VAULT_REQUEST_SKEW_MS, vaultWriterPermissionsDigestV3, vaultWriterPermissionAllowsV3,
  type VaultWriterPermissionsV3,
  type VaultAuthorityChangeV3, type VaultAuthorityStateV3, type VaultGenesisV3, type VaultWriteV3,
} from "@flagship/protocol";
import type { IssuerSqlite } from "./orgAdmissionSqlite.js";

export interface VaultAuthorityCheckpointV3 {
  vaultId: string;
  genesisDigest: string;
  sequence: number;
  headDigest: string;
}
export interface VaultAuthorityRecordV3 {
  change: VaultAuthorityChangeV3;
  ownerSignature: string;
  successorProof?: string;
  permissions?: VaultWriterPermissionsV3;
}
export interface VaultAdmittedWriteV3 {request: VaultWriteV3; signature: string; payload: string}
export type VaultWriteResultV3 = {ok: true; result: string; replayed: boolean} | {ok: false; reason: string};
const enc = (s: string) => new TextEncoder().encode(s);
const digest = (b: Uint8Array) => Array.from(sha256(b), x => x.toString(16).padStart(2, "0")).join("");

/** Private trusted storage; never accept a serving-tier cache or request as the trusted-head source. */
export class SqliteVaultAuthorityLedger {
  constructor(private readonly deps: {
    sql: IssuerSqlite;
    transactionSync<T>(action: () => T): T;
    now(): number;
    /** A current head independently authenticated with a fresh challenge before this transaction. Null holds writes. */
    trustedHead(vaultId: string): VaultAuthorityCheckpointV3 | null;
    /** Additional provider lifecycle/quota policy. The ledger enforces owner-committed slot/operation scope first. */
    authorize(state: VaultAuthorityStateV3, request: VaultWriteV3, payload: string): boolean;
    authorityChanged(sql: IssuerSqlite, before: VaultAuthorityStateV3, after: VaultAuthorityStateV3): void;
    /** Synchronous SQL effects only, using this transaction. Remote effects require a durable outbox instead. */
    apply(sql: IssuerSqlite, request: VaultWriteV3, payload: string): string;
  }) {
    deps.sql.exec("CREATE TABLE IF NOT EXISTS vault_authority_v3 (vault_id TEXT PRIMARY KEY, state_json TEXT NOT NULL, genesis_json TEXT NOT NULL, genesis_signature TEXT NOT NULL, history_only_restore INTEGER NOT NULL)");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS vault_authority_history_v3 (vault_id TEXT NOT NULL, sequence INTEGER NOT NULL, record_json TEXT NOT NULL, PRIMARY KEY(vault_id, sequence))");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS vault_writer_permissions_v3 (vault_id TEXT NOT NULL, grant_id TEXT NOT NULL, document_json TEXT NOT NULL, PRIMARY KEY(vault_id, grant_id))");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS vault_write_proofs_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, request_json TEXT NOT NULL, signature TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS vault_write_operations_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, request_digest TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
  }
  state(vaultId: string): VaultAuthorityStateV3 | null {
    const row = this.deps.sql.exec<{state_json: string}>("SELECT state_json FROM vault_authority_v3 WHERE vault_id = ?", vaultId).toArray()[0];
    return row ? JSON.parse(row.state_json) as VaultAuthorityStateV3 : null;
  }
  private current(state: VaultAuthorityStateV3): boolean {
    const head = this.deps.trustedHead(state.vaultId);
    return !!head && head.vaultId === state.vaultId && head.genesisDigest === state.genesisDigest && head.sequence === state.sequence && head.headDigest === state.headDigest;
  }
  initialize(genesis: VaultGenesisV3, signature: string, pinnedGenesisDigest: string): boolean {
    return this.restoreHistory(genesis, signature, pinnedGenesisDigest, []);
  }
  /** Rebuild only into an empty Vault, from the complete signed chain, and match an independently fresh head. */
  restoreHistory(genesis: VaultGenesisV3, signature: string, pinnedGenesisDigest: string, records: readonly VaultAuthorityRecordV3[]): boolean {
    if (!Array.isArray(records) || records.length > 4096) return false;
    try {
      return this.deps.transactionSync(() => {
        if (this.state(genesis.vaultId)) return false;
        let state = initializeVaultAuthorityV3(genesis, signature, pinnedGenesisDigest);
        if (!state) return false;
        for (const record of records) {
          if (!this.validPermissions(record)) return false;
          const next = applyVaultAuthorityChangeV3(state, record.change, record.ownerSignature, record.successorProof);
          if (!next) return false;
          state = next;
        }
        if (!this.current(state)) return false;
        this.deps.sql.exec("INSERT INTO vault_authority_v3 (vault_id, state_json, genesis_json, genesis_signature, history_only_restore) VALUES (?, ?, ?, ?, ?)", state.vaultId, JSON.stringify(state), JSON.stringify(genesis), signature, records.length ? 1 : 0);
        for (const record of records) this.record(state.vaultId, record);
        return true;
      });
    } catch { return false; }
  }
  private validPermissions(record: VaultAuthorityRecordV3): boolean {
    const change = record.change;
    const enrollment = change.operation === "enroll-writer" ? change.enrollment :
      change.operation === "replace-compromised-writer" ? change.replacement : null;
    return enrollment ? !!record.permissions && vaultWriterPermissionsDigestV3(record.permissions) === enrollment.permissionsDigest : record.permissions === undefined;
  }
  private record(vaultId: string, record: VaultAuthorityRecordV3): void {
    const c = record.change;
    const enrollment = c.operation === "enroll-writer" ? c.enrollment : c.operation === "replace-compromised-writer" ? c.replacement : null;
    if (enrollment) this.deps.sql.exec("INSERT INTO vault_writer_permissions_v3 (vault_id, grant_id, document_json) VALUES (?, ?, ?)", vaultId, enrollment.grantId, JSON.stringify(record.permissions));
    this.deps.sql.exec("INSERT INTO vault_authority_history_v3 (vault_id, sequence, record_json) VALUES (?, ?, ?)", vaultId, record.change.sequence, JSON.stringify(record));
  }
  change(vaultId: string, record: VaultAuthorityRecordV3): boolean {
    try {
      return this.deps.transactionSync(() => {
        const state = this.state(vaultId);
        if (!state || !this.current(state) || !this.validPermissions(record)) return false;
        const next = applyVaultAuthorityChangeV3(state, record.change, record.ownerSignature, record.successorProof);
        if (!next) return false;
        this.record(vaultId, record);
        this.deps.authorityChanged(this.deps.sql, structuredClone(state), structuredClone(next));
        this.deps.sql.exec("UPDATE vault_authority_v3 SET state_json = ? WHERE vault_id = ?", JSON.stringify(next), vaultId);
        return true;
      });
    } catch { return false; }
  }
  history(vaultId: string): VaultAuthorityRecordV3[] {
    return this.deps.sql.exec<{record_json: string}>("SELECT record_json FROM vault_authority_history_v3 WHERE vault_id = ? ORDER BY sequence", vaultId).toArray().map(row => JSON.parse(row.record_json) as VaultAuthorityRecordV3);
  }
  /** Historical authorization of an already admitted operation; never admits a new request under an old head. */
  admittedWrite(vaultId: string, operationId: string): VaultAdmittedWriteV3 | null {
    try {
      const current = this.state(vaultId);
      if (!current || !this.current(current)) return null;
      const root = this.deps.sql.exec<{genesis_json: string; genesis_signature: string; history_only_restore: number}>("SELECT genesis_json, genesis_signature, history_only_restore FROM vault_authority_v3 WHERE vault_id = ?", vaultId).toArray()[0];
      const proof = this.deps.sql.exec<{request_json: string; signature: string; payload: string}>("SELECT request_json, signature, payload FROM vault_write_proofs_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
      const receipt = this.deps.sql.exec<{request_digest: string}>("SELECT request_digest FROM vault_write_operations_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
      if (!root || root.history_only_restore !== 0 || !proof || !receipt) return null;
      const request = JSON.parse(proof.request_json) as VaultWriteV3;
      if (request.vaultId !== vaultId || request.operationId !== operationId || receipt.request_digest !== digest(canonicalVaultWriteV3(request)) || vaultWritePayloadDigestV3(enc(proof.payload)) !== request.payloadDigest) return null;
      let state = initializeVaultAuthorityV3(JSON.parse(root.genesis_json) as VaultGenesisV3, root.genesis_signature, current.genesisDigest);
      if (!state) return null;
      let admissionHead = state.headDigest === request.headDigest ? state : null;
      const records = this.deps.sql.exec<{record_json: string}>("SELECT record_json FROM vault_authority_history_v3 WHERE vault_id = ? ORDER BY sequence LIMIT 4097", vaultId).toArray().map(row => JSON.parse(row.record_json) as VaultAuthorityRecordV3);
      if (records.length > 4096) return null;
      for (const record of records) {
        if (!this.validPermissions(record)) return null;
        const next = applyVaultAuthorityChangeV3(state, record.change, record.ownerSignature, record.successorProof);
        if (!next) return null;
        state = next;
        if (state.headDigest === request.headDigest) admissionHead = state;
      }
      if (state.sequence !== current.sequence || state.headDigest !== current.headDigest || !admissionHead || !verifyVaultWriteV3(admissionHead, request, proof.signature)) return null;
      const policy = this.deps.sql.exec<{document_json: string}>("SELECT document_json FROM vault_writer_permissions_v3 WHERE vault_id = ? AND grant_id = ?", vaultId, request.grantId).toArray()[0];
      if (!policy || !vaultWriterPermissionAllowsV3(JSON.parse(policy.document_json) as VaultWriterPermissionsV3, request)) return null;
      return {request, signature: proof.signature, payload: proof.payload};
    } catch {return null;}
  }
  /** New staging capabilities require the exact current authority and a still-fresh signed request. */
  currentPartWrite(vaultId: string, operationId: string): VaultAdmittedWriteV3 | null {
    const proof = this.admittedWrite(vaultId, operationId), state = this.state(vaultId), now = this.deps.now();
    return proof && state && proof.request.op === "upload-part" && Number.isSafeInteger(now) && now >= 0 &&
      Math.abs(now - proof.request.issuedAt) <= VAULT_REQUEST_SKEW_MS && verifyVaultWriteV3(state, proof.request, proof.signature) ? proof : null;
  }
  acceptWrite(request: VaultWriteV3, signature: string, payload: string): VaultWriteResultV3 {
    if (typeof payload !== "string" || enc(payload).length > 1_048_576) return {ok: false, reason: "malformed"};
    try {
      return this.deps.transactionSync(() => {
        const state = this.state(request.vaultId);
        // Check authority before replay lookup: a G1 receipt never reauthorizes a retired G1 under G2.
        if (!state || !this.current(state)) return {ok: false, reason: "fresh-head-required"};
        if (!verifyVaultWriteV3(state, request, signature)) return {ok: false, reason: "writer-refused"};
        const restore = this.deps.sql.exec<{history_only_restore: number}>("SELECT history_only_restore FROM vault_authority_v3 WHERE vault_id = ?", state.vaultId).toArray()[0];
        // Authority history is not a backup of the operation ledger or its SQL effects.
        if (restore?.history_only_restore !== 0) return {ok: false, reason: "write-recovery-required"};
        const now = this.deps.now();
        if (!Number.isSafeInteger(now) || now < 0 || Math.abs(now - request.issuedAt) > VAULT_REQUEST_SKEW_MS) return {ok: false, reason: "expired"};
        const permissions = this.deps.sql.exec<{document_json: string}>("SELECT document_json FROM vault_writer_permissions_v3 WHERE vault_id = ? AND grant_id = ?", request.vaultId, request.grantId).toArray()[0];
        if (!permissions || !vaultWriterPermissionAllowsV3(JSON.parse(permissions.document_json) as VaultWriterPermissionsV3, request)) return {ok: false, reason: "permission-refused"};
        if (vaultWritePayloadDigestV3(enc(payload)) !== request.payloadDigest) return {ok: false, reason: "permission-refused"};
        const requestDigest = digest(canonicalVaultWriteV3(request));
        const prior = this.deps.sql.exec<{request_digest: string; result: string}>("SELECT request_digest, result FROM vault_write_operations_v3 WHERE vault_id = ? AND operation_id = ?", request.vaultId, request.operationId).toArray()[0];
        if (prior) return prior.request_digest === requestDigest ? {ok: true, result: prior.result, replayed: true} : {ok: false, reason: "operation-conflict"};
        if (!this.deps.authorize(structuredClone(state), structuredClone(request), payload)) return {ok: false, reason: "permission-refused"};
        this.deps.sql.exec("INSERT INTO vault_write_proofs_v3 (vault_id, operation_id, request_json, signature, payload) VALUES (?, ?, ?, ?, ?)", request.vaultId, request.operationId, JSON.stringify(request), signature, payload);
        const result = this.deps.apply(this.deps.sql, structuredClone(request), payload);
        if (typeof result !== "string" || enc(result).length > 65536) throw new Error("invalid Vault SQL effect result");
        this.deps.sql.exec("INSERT INTO vault_write_operations_v3 (vault_id, operation_id, request_digest, result) VALUES (?, ?, ?, ?)", request.vaultId, request.operationId, requestDigest, result);
        return {ok: true, result, replayed: false};
      });
    } catch { return {ok: false, reason: "storage-failed"}; }
  }
}
