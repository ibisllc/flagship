import type { SqliteVaultAuthorityLedger, VaultAdmittedWriteV3 } from "./vaultAuthorityLedger.js";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalVaultWriteV3, parseVaultObjectPayloadV3, vaultObjectKeyV3, type VaultWriteV3, type VaultObjectPayloadV3, type VaultAuthorityStateV3 } from "@flagship/protocol";
import type { IssuerSqlite } from "./orgAdmissionSqlite.js";

interface ObjectRow extends Record<string, unknown> {
  target: string;
  grant_id: string;
  upload_operation_id: string;
  provider_key: string;
  bytes: number;
  part_bytes: number;
  state: string;
  pending_operation_id: string | null;
}
export interface VaultTerminationV3 {
  proof: VaultAdmittedWriteV3;
  payload: Extract<VaultObjectPayloadV3, {op: "upload-abort" | "delete"}>;
  providerKey: string;
  manifestOperationId: string | null;
}
export interface VaultPartDispatchV3 {
  proof: VaultAdmittedWriteV3;
  payload: Extract<VaultObjectPayloadV3, {op: "upload-part"}>;
  providerKey: string;
  uploadId: string;
}
export interface VaultPartCapabilityV3 {url: string; headers: Record<string, string>; issuedAt: number; expiresAt: number}
export interface VaultFinalizationV3 {
  proof: VaultAdmittedWriteV3;
  payload: Extract<VaultObjectPayloadV3, {op: "upload-complete"}>;
  providerKey: string;
  bindingDigest: string;
  uploadId: string;
}
export interface VaultObjectIntentV3 {
  sequence: number;
  request: VaultWriteV3;
  payload: VaultObjectPayloadV3;
  providerKey: string;
}
export interface VaultCleanupGenerationV3 {
  vaultId: string;
  uploadOperationId: string;
  providerKey: string;
  bytes: number;
}
export interface VaultCreateDispatchV3 {
  kind: "dispatch-once" | "recover-only";
  providerKey: string;
  bindingDigest: string;
  uploadId: string | null;
}
export interface VaultResourceLimitsV3 {
  /** Includes stored objects, live reservations and retired generations still awaiting proven cleanup. */
  maxReservedBytes: number;
  maxUploadGenerations: number;
  maxUnexpiredPartUrls: number;
  maxUnexpiredPartBytes: number;
}
/** Private durable intents only. No provider dispatcher or public activation is installed. */
export class SqliteVaultObjectIntents {
  constructor(private readonly sql: IssuerSqlite, private readonly limits: (vaultId: string) => VaultResourceLimitsV3 | null) {
    sql.exec("CREATE TABLE IF NOT EXISTS vault_part_capability_budget_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, expires_at INTEGER NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE INDEX IF NOT EXISTS vault_part_budget_expiry_v3 ON vault_part_capability_budget_v3 (vault_id, expires_at)");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_deletions_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, provider_key TEXT NOT NULL, manifest_operation_id TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_termination_results_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, result_json TEXT NOT NULL, released INTEGER NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_part_capabilities_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, capability_json TEXT NOT NULL, released INTEGER NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_manifests_v3 (vault_id TEXT NOT NULL, target TEXT NOT NULL, operation_id TEXT NOT NULL, manifest_json TEXT NOT NULL, released INTEGER NOT NULL, PRIMARY KEY(vault_id, target))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_objects_v3 (vault_id TEXT NOT NULL, target TEXT NOT NULL, upload_operation_id TEXT NOT NULL, provider_key TEXT NOT NULL UNIQUE, bytes INTEGER NOT NULL, part_bytes INTEGER NOT NULL, grant_id TEXT NOT NULL, state TEXT NOT NULL, pending_operation_id TEXT, PRIMARY KEY(vault_id, target))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_cleanup_uploads_v3 (provider_key TEXT NOT NULL, upload_id TEXT NOT NULL, attempts INTEGER NOT NULL, PRIMARY KEY(provider_key, upload_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_retired_upload_sizes_v3 (vault_id TEXT NOT NULL, upload_operation_id TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(vault_id, upload_operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_retired_uploads_v3 (vault_id TEXT NOT NULL, upload_operation_id TEXT NOT NULL, provider_key TEXT NOT NULL UNIQUE, reason TEXT NOT NULL, PRIMARY KEY(vault_id, upload_operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_provider_creates_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, provider_key TEXT NOT NULL UNIQUE, binding_digest TEXT NOT NULL, upload_id TEXT, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_results_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, result_json TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_upload_parts_v3 (vault_id TEXT NOT NULL, upload_operation_id TEXT NOT NULL, part_number INTEGER NOT NULL, bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY(vault_id, upload_operation_id, part_number))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_cancellations_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_cleanup_v3 (provider_key TEXT PRIMARY KEY, vault_id TEXT NOT NULL, target TEXT NOT NULL, upload_operation_id TEXT NOT NULL, grant_id TEXT NOT NULL, reason TEXT NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_finalizations_v3 (vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, upload_operation_id TEXT NOT NULL, authority_head TEXT NOT NULL, grant_id TEXT NOT NULL, content_commitment TEXT NOT NULL, ciphertext_bytes INTEGER NOT NULL, payload_json TEXT NOT NULL, provider_key TEXT NOT NULL, PRIMARY KEY(vault_id, operation_id))");
    sql.exec("CREATE TABLE IF NOT EXISTS vault_object_intents_v3 (sequence INTEGER PRIMARY KEY AUTOINCREMENT, vault_id TEXT NOT NULL, operation_id TEXT NOT NULL, request_json TEXT NOT NULL, payload_json TEXT NOT NULL, provider_key TEXT NOT NULL, UNIQUE(vault_id, operation_id))");
  }
  private resourceLimits(vaultId: string): VaultResourceLimitsV3 | null {
    const value = this.limits(vaultId);
    if (!value || ![value.maxReservedBytes, value.maxUploadGenerations, value.maxUnexpiredPartUrls, value.maxUnexpiredPartBytes].every(n => Number.isSafeInteger(n) && n >= 0)) return null;
    return value;
  }
  /** Count each generation once, even while its retired reservation is still present. Never infer physical cleanup from revocation. */
  resourceUsage(vaultId: string): {reservedBytes: number; uploadGenerations: number} {
    const row = this.sql.exec<{bytes: number; generations: number}>("SELECT COALESCE(SUM(bytes), 0) AS bytes, COALESCE(SUM(pending), 0) AS generations FROM (SELECT bytes, CASE WHEN state IN ('stored', 'deleting') THEN 0 ELSE 1 END AS pending FROM vault_objects_v3 WHERE vault_id = ? UNION ALL SELECT s.bytes, 1 AS pending FROM vault_retired_upload_sizes_v3 AS s WHERE s.vault_id = ? AND NOT EXISTS (SELECT 1 FROM vault_objects_v3 AS o WHERE o.vault_id = s.vault_id AND o.upload_operation_id = s.upload_operation_id))", vaultId, vaultId).toArray()[0]!;
    if (!Number.isSafeInteger(row.bytes) || row.bytes < 0 || !Number.isSafeInteger(row.generations) || row.generations < 0) throw new Error("vault-object-intent: unsafe resource usage");
    return {reservedBytes: row.bytes, uploadGenerations: row.generations};
  }
  /** Pass directly as the authority ledger's SQL apply callback: intent, reservation and receipt share its transaction. */
  enqueueInTransaction(sql: IssuerSqlite, request: VaultWriteV3, text: string): string {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const payload = parseVaultObjectPayloadV3(request.op, text);
    const current = sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND target = ?", request.vaultId, request.target).toArray()[0];
    let providerKey: string;
    if (payload.op === "upload-start") {
      if (current) throw new Error("vault-object-intent: object exists");
      if (this.retired(request.vaultId, request.operationId)) throw new Error("vault-object-intent: retired generation");
      const limits = this.resourceLimits(request.vaultId), usage = this.resourceUsage(request.vaultId);
      if (!limits || payload.bytes > limits.maxReservedBytes - usage.reservedBytes || usage.uploadGenerations >= limits.maxUploadGenerations) throw new Error("vault-object-intent: resource limit");
      providerKey = vaultObjectKeyV3(request.vaultId, request.genesisDigest, request.target, request.operationId);
      sql.exec("INSERT INTO vault_objects_v3 (vault_id, target, upload_operation_id, provider_key, bytes, part_bytes, grant_id, state, pending_operation_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        request.vaultId, request.target, request.operationId, providerKey, payload.bytes, payload.partBytes, request.grantId, "starting", request.operationId);
    } else {
      if (!current || current.upload_operation_id !== payload.uploadOperationId || (payload.op !== "upload-abort" && current.pending_operation_id !== null)) throw new Error("vault-object-intent: stale or busy object");
      providerKey = current.provider_key;
      const parts = Math.ceil(current.bytes / current.part_bytes);
      if (payload.op === "delete") {
        if (current.state !== "stored") throw new Error("vault-object-intent: object not stored");
      } else if (payload.op === "upload-abort") {
        if (!["starting", "uploading"].includes(current.state)) throw new Error("vault-object-intent: no abortable upload");
      } else {
        if (current.state !== "uploading") throw new Error("vault-object-intent: no upload");
        if (payload.op === "upload-part" && (payload.partNumber > parts || payload.bytes !== Math.min(current.part_bytes, current.bytes - (payload.partNumber - 1) * current.part_bytes))) throw new Error("vault-object-intent: part outside object");
        if (payload.op === "upload-complete" && (payload.parts.length !== parts || payload.ciphertextBytes !== current.bytes || payload.parts.some((p, i) => p.bytes !== Math.min(current.part_bytes, current.bytes - i * current.part_bytes)))) throw new Error("vault-object-intent: incomplete parts");
      }
      if (payload.op === "upload-abort") sql.exec("UPDATE vault_objects_v3 SET state = ? WHERE vault_id = ? AND target = ?", "aborting", request.vaultId, request.target);
      if (payload.op === "delete") {
        const manifest = sql.exec<{operation_id: string; manifest_json: string}>("SELECT operation_id, manifest_json FROM vault_object_manifests_v3 WHERE vault_id = ? AND target = ? AND released = 1", request.vaultId, request.target).toArray()[0];
        if (!manifest || (JSON.parse(manifest.manifest_json) as {providerKey?: string}).providerKey !== providerKey) throw new Error("vault-object-intent: missing stored manifest");
        sql.exec("INSERT INTO vault_object_deletions_v3 (vault_id, operation_id, provider_key, manifest_operation_id) VALUES (?, ?, ?, ?)", request.vaultId, request.operationId, providerKey, manifest.operation_id);
        sql.exec("UPDATE vault_objects_v3 SET state = ? WHERE vault_id = ? AND target = ?", "deleting", request.vaultId, request.target);
      }
      if (payload.op === "upload-part") sql.exec("INSERT INTO vault_upload_parts_v3 (vault_id, upload_operation_id, part_number, bytes, sha256) VALUES (?, ?, ?, ?, ?) ON CONFLICT(vault_id, upload_operation_id, part_number) DO UPDATE SET bytes = excluded.bytes, sha256 = excluded.sha256", request.vaultId, payload.uploadOperationId, payload.partNumber, payload.bytes, payload.sha256);
      if (payload.op === "upload-complete") {
        const committed = sql.exec<{part_number: number; bytes: number; sha256: string}>("SELECT part_number, bytes, sha256 FROM vault_upload_parts_v3 WHERE vault_id = ? AND upload_operation_id = ? ORDER BY part_number", request.vaultId, payload.uploadOperationId).toArray();
        if (committed.length !== payload.parts.length || payload.parts.some((p, i) => committed[i]?.part_number !== i + 1 || committed[i]?.bytes !== p.bytes || committed[i]?.sha256 !== p.sha256)) throw new Error("vault-object-intent: part commitment mismatch");
        sql.exec("INSERT INTO vault_object_finalizations_v3 (vault_id, operation_id, upload_operation_id, authority_head, grant_id, content_commitment, ciphertext_bytes, payload_json, provider_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          request.vaultId, request.operationId, payload.uploadOperationId, request.headDigest, request.grantId, payload.contentCommitment, payload.ciphertextBytes, text, providerKey);
        sql.exec("UPDATE vault_objects_v3 SET state = ? WHERE vault_id = ? AND target = ?", "finalizing", request.vaultId, request.target);
      }
      sql.exec("UPDATE vault_objects_v3 SET pending_operation_id = ? WHERE vault_id = ? AND target = ?", request.operationId, request.vaultId, request.target);
    }
    sql.exec("INSERT INTO vault_object_intents_v3 (vault_id, operation_id, request_json, payload_json, provider_key) VALUES (?, ?, ?, ?, ?)",
      request.vaultId, request.operationId, JSON.stringify(request), text, providerKey);
    return JSON.stringify({status: "pending", operationId: request.operationId});
  }
  /** Commit and pass the independent recovery barrier before a host sends the one allowed create POST. */
  claimCreateInTransaction(sql: IssuerSqlite, vaultId: string, operationId: string): VaultCreateDispatchV3 | null {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    if (this.retired(vaultId, operationId)) return null;
    const row = sql.exec<{request_json: string; payload_json: string; provider_key: string}>("SELECT request_json, payload_json, provider_key FROM vault_object_intents_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (!row) return null;
    const request = JSON.parse(row.request_json) as VaultWriteV3;
    if (parseVaultObjectPayloadV3(request.op, row.payload_json).op !== "upload-start") return null;
    const object = sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND target = ?", vaultId, request.target).toArray()[0];
    if (!object || object.upload_operation_id !== operationId || object.provider_key !== row.provider_key ||
        !["starting", "uploading"].includes(object.state)) return null;
    const prior = sql.exec<{binding_digest: string; upload_id: string | null}>("SELECT binding_digest, upload_id FROM vault_provider_creates_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior) return {kind: "recover-only", providerKey: row.provider_key, bindingDigest: prior.binding_digest, uploadId: prior.upload_id};
    if (object.state !== "starting" || object.pending_operation_id !== operationId) return null;
    const bindingDigest = Array.from(sha256(canonicalVaultWriteV3(request)), b => b.toString(16).padStart(2, "0")).join("");
    sql.exec("INSERT INTO vault_provider_creates_v3 (vault_id, operation_id, provider_key, binding_digest, upload_id) VALUES (?, ?, ?, ?, NULL)", vaultId, operationId, row.provider_key, bindingDigest);
    return {kind: "dispatch-once", providerKey: row.provider_key, bindingDigest, uploadId: null};
  }
  /** A recovered ID must come from a trusted exact-key provider listing, never from a client wrapper. */
  adoptUploadInTransaction(sql: IssuerSqlite, vaultId: string, operationId: string, providerKey: string, uploadId: string): boolean {
    if (sql !== this.sql || typeof uploadId !== "string" || uploadId.length < 1 || uploadId.length > 2048 || /[\x00-\x1f\x7f]/.test(uploadId)) throw new Error("vault-object-intent: invalid upload selection");
    const intent = sql.exec<{request_json: string}>("SELECT request_json FROM vault_object_intents_v3 WHERE vault_id = ? AND operation_id = ? AND provider_key = ?", vaultId, operationId, providerKey).toArray()[0];
    const claim = sql.exec<{upload_id: string | null}>("SELECT upload_id FROM vault_provider_creates_v3 WHERE vault_id = ? AND operation_id = ? AND provider_key = ?", vaultId, operationId, providerKey).toArray()[0];
    if (!intent || !claim || (claim.upload_id !== null && claim.upload_id !== uploadId)) return false;
    const request = JSON.parse(intent.request_json) as VaultWriteV3;
    const object = sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND target = ?", vaultId, request.target).toArray()[0];
    // Keep the discovered ID for cleanup even when revocation won during the provider call.
    sql.exec("UPDATE vault_provider_creates_v3 SET upload_id = ? WHERE vault_id = ? AND operation_id = ?", uploadId, vaultId, operationId);
    if (this.retired(vaultId, operationId) || !object || object.provider_key !== providerKey || object.upload_operation_id !== operationId || object.state === "retired") return false;
    if (object.state === "uploading") return claim.upload_id === uploadId;
    if (object.state !== "starting" || object.pending_operation_id !== operationId) return false;
    sql.exec("UPDATE vault_objects_v3 SET state = ?, pending_operation_id = NULL WHERE vault_id = ? AND target = ?", "uploading", vaultId, request.target);
    sql.exec("INSERT INTO vault_object_results_v3 (vault_id, operation_id, result_json) VALUES (?, ?, ?)", vaultId, operationId,
      JSON.stringify({uploadId, partBytes: object.part_bytes, parts: Math.ceil(object.bytes / object.part_bytes)}));
    return true;
  }
  private retired(vaultId: string, operationId: string): boolean {
    return this.sql.exec("SELECT 1 FROM vault_retired_uploads_v3 WHERE vault_id = ? AND upload_operation_id = ?", vaultId, operationId).toArray().length > 0;
  }
  private retireGeneration(sql: IssuerSqlite, vaultId: string, row: ObjectRow, reason: string): void {
    sql.exec("INSERT OR IGNORE INTO vault_retired_upload_sizes_v3 (vault_id, upload_operation_id, bytes) VALUES (?, ?, ?)", vaultId, row.upload_operation_id, row.bytes);
    sql.exec("INSERT OR IGNORE INTO vault_retired_uploads_v3 (vault_id, upload_operation_id, provider_key, reason) VALUES (?, ?, ?, ?)", vaultId, row.upload_operation_id, row.provider_key, reason);
    sql.exec("INSERT OR IGNORE INTO vault_object_cleanup_v3 (provider_key, vault_id, target, upload_operation_id, grant_id, reason) VALUES (?, ?, ?, ?, ?, ?)", row.provider_key, vaultId, row.target, row.upload_operation_id, row.grant_id, reason);
    sql.exec("INSERT OR IGNORE INTO vault_object_cancellations_v3 (vault_id, operation_id, reason) SELECT vault_id, operation_id, ? FROM vault_object_intents_v3 WHERE vault_id = ? AND provider_key = ? AND json_extract(payload_json, '$.op') IN ('upload-start', 'upload-part')", reason, vaultId, row.provider_key);
    sql.exec("UPDATE vault_objects_v3 SET state = ?, pending_operation_id = NULL WHERE vault_id = ? AND target = ?", "retired", vaultId, row.target);
  }
  /** Service-only abandonment of unadmitted staging, after trusted recovery says a fresh generation is needed. */
  abandonUploadInTransaction(sql: IssuerSqlite, vaultId: string, operationId: string, reason: "create-unrecoverable" | "upload-expired" | "writer-abort"): boolean {
    if (sql !== this.sql || !["create-unrecoverable", "upload-expired", "writer-abort"].includes(reason)) throw new Error("vault-object-intent: invalid abandonment");
    const row = sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND upload_operation_id = ?", vaultId, operationId).toArray()[0];
    if (!row) return this.retired(vaultId, operationId);
    if (!["starting", "uploading", "aborting", "retired"].includes(row.state) || sql.exec("SELECT 1 FROM vault_object_finalizations_v3 WHERE provider_key = ?", row.provider_key).toArray().length) return false;
    this.retireGeneration(sql, vaultId, row, reason);
    // Cleanup addresses the immutable old key; its tombstone survives reuse of the logical target.
    sql.exec("DELETE FROM vault_objects_v3 WHERE vault_id = ? AND target = ? AND provider_key = ?", vaultId, row.target, row.provider_key);
    return true;
  }
  /** Wire into the authority ledger's required transition callback; final admissions survive later revocation. */
  authorityChangedInTransaction(sql: IssuerSqlite, before: VaultAuthorityStateV3, after: VaultAuthorityStateV3): void {
    if (sql !== this.sql || before.vaultId !== after.vaultId) throw new Error("vault-object-intent: wrong authority store");
    for (const grant of before.grants) {
      if (grant.retired || after.grants.some(g => g.grantId === grant.grantId && !g.retired)) continue;
      const rows = sql.exec<ObjectRow & {target: string}>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND grant_id = ? AND state IN ('starting', 'uploading')", before.vaultId, grant.grantId).toArray();
      for (const row of rows) this.retireGeneration(sql, before.vaultId, row, "grant-revoked");
    }
  }
  termination(ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): VaultTerminationV3 | null {
    try {
      const proof = ledger.admittedWrite(vaultId, operationId);
      if (!proof || !["upload-abort", "delete"].includes(proof.request.op)) return null;
      const payload = parseVaultObjectPayloadV3(proof.request.op, proof.payload);
      if (payload.op !== "upload-abort" && payload.op !== "delete") return null;
      const key = vaultObjectKeyV3(vaultId, proof.request.genesisDigest, proof.request.target, payload.uploadOperationId);
      const intent = this.sql.exec<{provider_key: string; payload_json: string}>("SELECT provider_key, payload_json FROM vault_object_intents_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
      if (!intent || intent.provider_key !== key || intent.payload_json !== proof.payload) return null;
      const deletion = this.sql.exec<{provider_key: string; manifest_operation_id: string}>("SELECT provider_key, manifest_operation_id FROM vault_object_deletions_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
      if (payload.op === "delete" && deletion?.provider_key !== key) return null;
      return {proof, payload, providerKey: key, manifestOperationId: deletion?.manifest_operation_id ?? null};
    } catch {return null;}
  }
  stageTerminationInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const action = this.termination(ledger, vaultId, operationId);
    if (!action) return false;
    if (action.payload.op === "upload-abort" && !this.abandonUploadInTransaction(sql, vaultId, action.payload.uploadOperationId, "writer-abort")) return false;
    const text = JSON.stringify({status: action.payload.op === "delete" ? "deleted" : "aborted", uploadOperationId: action.payload.uploadOperationId});
    const prior = sql.exec<{result_json: string}>("SELECT result_json FROM vault_termination_results_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior) return prior.result_json === text;
    sql.exec("INSERT INTO vault_termination_results_v3 (vault_id, operation_id, result_json, released) VALUES (?, ?, ?, 0)", vaultId, operationId, text);
    return true;
  }
  releaseTerminationInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const action = this.termination(ledger, vaultId, operationId);
    const staged = sql.exec<{result_json: string}>("SELECT result_json FROM vault_termination_results_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (!action || !staged) return false;
    if (action.payload.op === "delete") {
      sql.exec("INSERT OR IGNORE INTO vault_retired_uploads_v3 (vault_id, upload_operation_id, provider_key, reason) VALUES (?, ?, ?, ?)", vaultId, action.payload.uploadOperationId, action.providerKey, "writer-delete");
      sql.exec("DELETE FROM vault_objects_v3 WHERE vault_id = ? AND target = ? AND provider_key = ? AND pending_operation_id = ?", vaultId, action.proof.request.target, action.providerKey, operationId);
      sql.exec("DELETE FROM vault_object_manifests_v3 WHERE vault_id = ? AND target = ? AND operation_id = ?", vaultId, action.proof.request.target, action.manifestOperationId);
    }
    const prior = sql.exec<{result_json: string}>("SELECT result_json FROM vault_object_results_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior && prior.result_json !== staged.result_json) throw new Error("vault-object-intent: termination result conflict");
    if (!prior) sql.exec("INSERT INTO vault_object_results_v3 (vault_id, operation_id, result_json) VALUES (?, ?, ?)", vaultId, operationId, staged.result_json);
    sql.exec("UPDATE vault_termination_results_v3 SET released = 1 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId);
    return true;
  }
  partDispatch(ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): VaultPartDispatchV3 | null {
    try {
      const proof = ledger.currentPartWrite(vaultId, operationId);
      if (!proof) return null;
      const payload = parseVaultObjectPayloadV3(proof.request.op, proof.payload);
      if (payload.op !== "upload-part" || this.retired(vaultId, payload.uploadOperationId) || this.sql.exec("SELECT 1 FROM vault_object_cancellations_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray().length) return null;
      const object = this.sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND target = ?", vaultId, proof.request.target).toArray()[0];
      const providerKey = vaultObjectKeyV3(vaultId, proof.request.genesisDigest, proof.request.target, payload.uploadOperationId);
      const create = this.sql.exec<{upload_id: string | null}>("SELECT upload_id FROM vault_provider_creates_v3 WHERE vault_id = ? AND operation_id = ? AND provider_key = ?", vaultId, payload.uploadOperationId, providerKey).toArray()[0];
      const part = this.sql.exec<{bytes: number; sha256: string}>("SELECT bytes, sha256 FROM vault_upload_parts_v3 WHERE vault_id = ? AND upload_operation_id = ? AND part_number = ?", vaultId, payload.uploadOperationId, payload.partNumber).toArray()[0];
      if (!object || object.state !== "uploading" || object.provider_key !== providerKey || object.upload_operation_id !== payload.uploadOperationId ||
          (object.pending_operation_id !== null && object.pending_operation_id !== operationId) || !create?.upload_id || part?.bytes !== payload.bytes || part.sha256 !== payload.sha256) return null;
      return {proof, payload, providerKey, uploadId: create.upload_id};
    } catch {return null;}
  }
  partCapability(ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): {capability: VaultPartCapabilityV3; released: boolean} | null {
    if (!this.partDispatch(ledger, vaultId, operationId)) return null;
    const row = this.sql.exec<{capability_json: string; released: number}>("SELECT capability_json, released FROM vault_part_capabilities_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    return row ? {capability: JSON.parse(row.capability_json) as VaultPartCapabilityV3, released: row.released === 1} : null;
  }
  stagePartCapabilityInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string, capability: VaultPartCapabilityV3): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const dispatch = this.partDispatch(ledger, vaultId, operationId);
    if (!dispatch || !Number.isSafeInteger(capability.issuedAt) || capability.issuedAt < 0 || !Number.isSafeInteger(capability.expiresAt) ||
        capability.expiresAt <= capability.issuedAt || capability.expiresAt - capability.issuedAt > 300_000) return false;
    const url = new URL(capability.url);
    const checksum = btoa(String.fromCharCode(...Uint8Array.from(dispatch.payload.sha256.match(/../g)!.map(v => parseInt(v, 16)))));
    if (url.protocol !== "https:" || url.hash || url.username || url.password || !url.pathname.endsWith("/" + dispatch.providerKey) ||
        new Set([...url.searchParams.keys()]).size !== [...url.searchParams.keys()].length ||
        url.searchParams.get("X-Amz-Algorithm") !== "AWS4-HMAC-SHA256" || url.searchParams.get("X-Amz-SignedHeaders") !== "content-length;host;x-amz-checksum-sha256" ||
        !/^[0-9a-f]{64}$/.test(url.searchParams.get("X-Amz-Signature") ?? "") ||
        url.searchParams.get("uploadId") !== dispatch.uploadId || url.searchParams.get("partNumber") !== String(dispatch.payload.partNumber) ||
        Number(url.searchParams.get("X-Amz-Expires")) * 1000 !== capability.expiresAt - capability.issuedAt ||
        url.searchParams.get("X-Amz-Date") !== new Date(capability.issuedAt).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "") ||
        capability.headers["content-length"] !== String(dispatch.payload.bytes) || capability.headers["x-amz-checksum-sha256"] !== checksum) return false;
    const text = JSON.stringify(capability);
    const prior = sql.exec<{capability_json: string}>("SELECT capability_json FROM vault_part_capabilities_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior) return prior.capability_json === text;
    const limits = this.resourceLimits(vaultId);
    const usage = sql.exec<{n: number; bytes: number}>("SELECT COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS bytes FROM vault_part_capability_budget_v3 WHERE vault_id = ? AND expires_at > ?", vaultId, capability.issuedAt).toArray()[0]!;
    // Revoked and unreleased URLs retain their budget until expiry: cancellation cannot recall provider capabilities.
    if (!limits || !Number.isSafeInteger(usage.bytes) || usage.bytes < 0 || usage.n >= limits.maxUnexpiredPartUrls || dispatch.payload.bytes > limits.maxUnexpiredPartBytes - usage.bytes) return false;
    sql.exec("INSERT INTO vault_part_capability_budget_v3 (vault_id, operation_id, expires_at, bytes) VALUES (?, ?, ?, ?)", vaultId, operationId, capability.expiresAt, dispatch.payload.bytes);
    sql.exec("INSERT INTO vault_part_capabilities_v3 (vault_id, operation_id, capability_json, released) VALUES (?, ?, ?, 0)", vaultId, operationId, text);
    return true;
  }
  releasePartCapabilityInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string, now: number): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const stored = this.partCapability(ledger, vaultId, operationId);
    const dispatch = this.partDispatch(ledger, vaultId, operationId);
    if (!stored || !dispatch || !Number.isSafeInteger(now) || now < stored.capability.issuedAt || now >= stored.capability.expiresAt) return false;
    const result = JSON.stringify(stored.capability);
    const prior = sql.exec<{result_json: string}>("SELECT result_json FROM vault_object_results_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior && prior.result_json !== result) return false;
    if (!prior) sql.exec("INSERT INTO vault_object_results_v3 (vault_id, operation_id, result_json) VALUES (?, ?, ?)", vaultId, operationId, result);
    sql.exec("UPDATE vault_part_capabilities_v3 SET released = 1 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId);
    sql.exec("UPDATE vault_objects_v3 SET pending_operation_id = NULL WHERE vault_id = ? AND target = ? AND pending_operation_id = ?", vaultId, dispatch.proof.request.target, operationId);
    return true;
  }
  cancelPartInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string, reason: "authorization-stale" | "capability-expired"): void {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    if (!["authorization-stale", "capability-expired"].includes(reason)) throw new Error("vault-object-intent: invalid cancellation");
    const proof = ledger.admittedWrite(vaultId, operationId);
    if (!proof || proof.request.op !== "upload-part") return;
    sql.exec("INSERT OR IGNORE INTO vault_object_cancellations_v3 (vault_id, operation_id, reason) VALUES (?, ?, ?)", vaultId, operationId, reason);
    sql.exec("UPDATE vault_objects_v3 SET pending_operation_id = NULL WHERE vault_id = ? AND target = ? AND state = 'uploading' AND pending_operation_id = ?", vaultId, proof.request.target, operationId);
  }
  finalization(ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): VaultFinalizationV3 | null {
    try {
      const proof = ledger.admittedWrite(vaultId, operationId);
      if (!proof || proof.request.op !== "upload-complete") return null;
      const payload = parseVaultObjectPayloadV3(proof.request.op, proof.payload);
      if (payload.op !== "upload-complete" || this.retired(vaultId, payload.uploadOperationId)) return null;
      const frozen = this.sql.exec<{provider_key: string; payload_json: string; authority_head: string; grant_id: string; ciphertext_bytes: number; content_commitment: string; upload_operation_id: string}>("SELECT * FROM vault_object_finalizations_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
      const start = ledger.admittedWrite(vaultId, payload.uploadOperationId);
      if (!frozen || !start || start.request.op !== "upload-start" || start.request.target !== proof.request.target || start.request.genesisDigest !== proof.request.genesisDigest ||
          frozen.payload_json !== proof.payload || frozen.authority_head !== proof.request.headDigest || frozen.grant_id !== proof.request.grantId ||
          frozen.upload_operation_id !== payload.uploadOperationId || frozen.ciphertext_bytes !== payload.ciphertextBytes || frozen.content_commitment !== payload.contentCommitment) return null;
      const startPayload = parseVaultObjectPayloadV3(start.request.op, start.payload);
      if (startPayload.op !== "upload-start" || startPayload.bytes !== payload.ciphertextBytes) return null;
      const providerKey = vaultObjectKeyV3(vaultId, proof.request.genesisDigest, proof.request.target, payload.uploadOperationId);
      const object = this.sql.exec<ObjectRow>("SELECT * FROM vault_objects_v3 WHERE vault_id = ? AND target = ?", vaultId, proof.request.target).toArray()[0];
      const create = this.sql.exec<{binding_digest: string; upload_id: string | null}>("SELECT binding_digest, upload_id FROM vault_provider_creates_v3 WHERE vault_id = ? AND operation_id = ? AND provider_key = ?", vaultId, payload.uploadOperationId, providerKey).toArray()[0];
      const bindingDigest = Array.from(sha256(canonicalVaultWriteV3(start.request)), b => b.toString(16).padStart(2, "0")).join("");
      if (!object || object.provider_key !== providerKey || frozen.provider_key !== providerKey || object.upload_operation_id !== payload.uploadOperationId ||
          object.bytes !== payload.ciphertextBytes || object.part_bytes !== startPayload.partBytes || !["finalizing", "stored"].includes(object.state) ||
          (object.state === "finalizing" && object.pending_operation_id !== operationId) || !create?.upload_id || create.binding_digest !== bindingDigest) return null;
      return {proof, payload, providerKey, bindingDigest, uploadId: create.upload_id};
    } catch {return null;}
  }
  private manifestJson(final: VaultFinalizationV3): string {
    return JSON.stringify({version: 3, providerKey: final.providerKey, writerCommit: final.proof});
  }
  stageFinalizationInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const final = this.finalization(ledger, vaultId, operationId);
    if (!final) return false;
    const prior = sql.exec<{operation_id: string; manifest_json: string}>("SELECT operation_id, manifest_json FROM vault_object_manifests_v3 WHERE vault_id = ? AND target = ?", vaultId, final.proof.request.target).toArray()[0];
    const text = this.manifestJson(final);
    if (prior) return prior.operation_id === operationId && prior.manifest_json === text;
    sql.exec("INSERT INTO vault_object_manifests_v3 (vault_id, target, operation_id, manifest_json, released) VALUES (?, ?, ?, ?, 0)", vaultId, final.proof.request.target, operationId, text);
    return true;
  }
  releaseFinalizationInTransaction(sql: IssuerSqlite, ledger: SqliteVaultAuthorityLedger, vaultId: string, operationId: string): boolean {
    if (sql !== this.sql) throw new Error("vault-object-intent: wrong transaction store");
    const final = this.finalization(ledger, vaultId, operationId);
    if (!final) return false;
    const manifest = sql.exec<{manifest_json: string}>("SELECT manifest_json FROM vault_object_manifests_v3 WHERE vault_id = ? AND target = ? AND operation_id = ?", vaultId, final.proof.request.target, operationId).toArray()[0];
    if (manifest?.manifest_json !== this.manifestJson(final)) return false;
    const result = JSON.stringify({status: "stored", target: final.proof.request.target, uploadOperationId: final.payload.uploadOperationId, contentCommitment: final.payload.contentCommitment, bytes: final.payload.ciphertextBytes});
    const prior = sql.exec<{result_json: string}>("SELECT result_json FROM vault_object_results_v3 WHERE vault_id = ? AND operation_id = ?", vaultId, operationId).toArray()[0];
    if (prior && prior.result_json !== result) return false;
    sql.exec("UPDATE vault_objects_v3 SET state = ?, pending_operation_id = NULL WHERE vault_id = ? AND target = ? AND provider_key = ?", "stored", vaultId, final.proof.request.target, final.providerKey);
    if (!prior) sql.exec("INSERT INTO vault_object_results_v3 (vault_id, operation_id, result_json) VALUES (?, ?, ?)", vaultId, operationId, result);
    sql.exec("UPDATE vault_object_manifests_v3 SET released = 1 WHERE vault_id = ? AND target = ? AND operation_id = ?", vaultId, final.proof.request.target, operationId);
    return true;
  }
  publishedManifest(ledger: SqliteVaultAuthorityLedger, vaultId: string, target: string): string | null {
    const row = this.sql.exec<{operation_id: string; manifest_json: string}>("SELECT operation_id, manifest_json FROM vault_object_manifests_v3 WHERE vault_id = ? AND target = ? AND released = 1", vaultId, target).toArray()[0];
    if (!row) return null;
    const final = this.finalization(ledger, vaultId, row.operation_id);
    return final && this.manifestJson(final) === row.manifest_json ? row.manifest_json : null;
  }
  /** Cleanup debt is retained separately from logical reservations, including after abandonment. */
  cleanupGeneration(providerKey: string): VaultCleanupGenerationV3 | null {
    const row = this.sql.exec<{vault_id: string; upload_operation_id: string; bytes: number}>(
      "SELECT c.vault_id, c.upload_operation_id, s.bytes FROM vault_object_cleanup_v3 AS c JOIN vault_retired_uploads_v3 AS r ON r.provider_key = c.provider_key AND r.vault_id = c.vault_id AND r.upload_operation_id = c.upload_operation_id JOIN vault_retired_upload_sizes_v3 AS s ON s.vault_id = c.vault_id AND s.upload_operation_id = c.upload_operation_id WHERE c.provider_key = ? AND NOT EXISTS (SELECT 1 FROM vault_object_finalizations_v3 AS f WHERE f.provider_key = c.provider_key) AND NOT EXISTS (SELECT 1 FROM vault_objects_v3 AS o WHERE o.provider_key = c.provider_key AND o.state <> 'retired')", providerKey,
    ).toArray()[0];
    return row ? {vaultId: row.vault_id, uploadOperationId: row.upload_operation_id, providerKey, bytes: row.bytes} : null;
  }
  observeCleanupUploadsInTransaction(sql: IssuerSqlite, providerKey: string, ids: readonly string[]): boolean {
    if (sql !== this.sql || !Array.isArray(ids) || ids.length > 4096 || Array.from(ids).some(id => typeof id !== "string" || !id.length || id.length > 2048 || /[\x00-\x1f\x7f]/.test(id))) throw new Error("vault-object-intent: invalid cleanup IDs");
    if (!this.cleanupGeneration(providerKey)) return false;
    const known = sql.exec<{upload_id: string | null}>("SELECT upload_id FROM vault_provider_creates_v3 WHERE provider_key = ?", providerKey).toArray()[0]?.upload_id;
    for (const id of new Set([...ids, ...(known ? [known] : [])])) sql.exec("INSERT OR IGNORE INTO vault_cleanup_uploads_v3 (provider_key, upload_id, attempts) VALUES (?, ?, 0)", providerKey, id);
    if (sql.exec<{n: number}>("SELECT COUNT(*) AS n FROM vault_cleanup_uploads_v3 WHERE provider_key = ?", providerKey).toArray()[0]!.n > 4096) throw new Error("vault-object-intent: cleanup inventory limit");
    return true;
  }
  claimCleanupBatchInTransaction(sql: IssuerSqlite, providerKey: string, limit = 8): string[] | null {
    if (sql !== this.sql || !Number.isSafeInteger(limit) || limit < 1 || limit > 8) throw new Error("vault-object-intent: invalid cleanup batch");
    if (!this.cleanupGeneration(providerKey)) return null;
    const ids = sql.exec<{upload_id: string}>("SELECT upload_id FROM vault_cleanup_uploads_v3 WHERE provider_key = ? ORDER BY attempts, upload_id LIMIT ?", providerKey, limit).toArray().map(row => row.upload_id);
    for (const id of ids) sql.exec("UPDATE vault_cleanup_uploads_v3 SET attempts = attempts + 1 WHERE provider_key = ? AND upload_id = ?", providerKey, id);
    return ids;
  }
  pending(limit = 32): VaultObjectIntentV3[] {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 128) throw new Error("vault-object-intent: invalid limit");
    return this.sql.exec<{sequence: number; request_json: string; payload_json: string; provider_key: string}>(
      "SELECT sequence, request_json, payload_json, provider_key FROM vault_object_intents_v3 AS i WHERE NOT EXISTS (SELECT 1 FROM vault_object_cancellations_v3 AS c WHERE c.vault_id = i.vault_id AND c.operation_id = i.operation_id) AND NOT EXISTS (SELECT 1 FROM vault_object_results_v3 AS r WHERE r.vault_id = i.vault_id AND r.operation_id = i.operation_id) ORDER BY sequence LIMIT ?", limit,
    ).toArray().map(row => {
      const request = JSON.parse(row.request_json) as VaultWriteV3;
      return {sequence: row.sequence, request, payload: parseVaultObjectPayloadV3(request.op, row.payload_json), providerKey: row.provider_key};
    });
  }
}
