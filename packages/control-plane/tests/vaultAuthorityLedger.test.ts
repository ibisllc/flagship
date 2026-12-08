import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it } from "vitest";
import {
  hybridSigKeygen, signVaultGenesisV3, vaultGenesisDigestV3, signVaultWriterPossessionV3,
  signVaultAuthorityChangeV3, signVaultOwnerSuccessorV3, signVaultWriteV3, vaultWritePayloadDigestV3,
  vaultWriterPermissionsDigestV3, serializeVaultObjectPayloadV3, vaultCiphertextCommitmentV3, VAULT_PAD_BYTES, type VaultWriterPermissionsV3, type VaultAuthorityStateV3, type VaultAuthorityChangeV3, type VaultWriteV3,
} from "@flagship/protocol";
import { SqliteVaultAuthorityLedger, type VaultAuthorityCheckpointV3, type VaultAuthorityRecordV3 } from "../src/vaultAuthorityLedger.js";
import { terminateVaultObjectV3 } from "../src/vaultObjectTerminator.js";
import { dispatchVaultPartV3 } from "../src/vaultPartDispatcher.js";
import { finalizeVaultObjectV3 } from "../src/vaultObjectFinalizer.js";
import { s3ObjectStore } from "../src/vaultObjectStore.js";
import { cleanupVaultUploadV3 } from "../src/vaultUploadCleanup.js";
import { recoverVaultUploadV3 } from "../src/vaultUploadRecovery.js";
import { SqliteVaultObjectIntents } from "../src/vaultObjectIntents.js";
import type { IssuerSqlite } from "../src/orgAdmissionSqlite.js";
const {DatabaseSync} = createRequire(import.meta.url)("node:sqlite");
const cleanup: Array<() => void> = [];
afterEach(() => cleanup.splice(0).forEach(fn => fn()));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const key = (n: number) => hybridSigKeygen(new Uint8Array(32).fill(n), new Uint8Array(32).fill(n + 1));
const owner = key(101), writer = key(103), successor = key(105);
const permissions: VaultWriterPermissionsV3 = {version: 3, slot: "aa".repeat(16), operations: ["delete", "upload-start", "upload-part", "upload-complete"]};
const permissionsDigest = vaultWriterPermissionsDigestV3(permissions);
const target = permissions.slot + "/" + "bb".repeat(16);
const genesis = {vaultId: "11".repeat(16), ownerPub: hex(owner.publicKey), ownerGeneration: 0, policyDigest: "22".repeat(32), recoveryPub: hex(key(107).publicKey)};
const genesisSignature = signVaultGenesisV3(genesis, owner.secretKey), pin = vaultGenesisDigestV3(genesis);
const base = (state: VaultAuthorityStateV3) => ({vaultId: state.vaultId, genesisDigest: state.genesisDigest, sequence: state.sequence + 1, previousDigest: state.headDigest});
const resourceLimits = {maxReservedBytes: 100 * VAULT_PAD_BYTES, maxUploadGenerations: 100, maxUnexpiredPartUrls: 100, maxUnexpiredPartBytes: 100 * VAULT_PAD_BYTES};
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "vault-authority-ledger-")), path = join(dir, "state.sqlite");
  let db = new DatabaseSync(path);
  cleanup.push(() => {db.close(); rmSync(dir, {recursive: true, force: true});});
  let trusted: VaultAuthorityCheckpointV3 | null = {vaultId: genesis.vaultId, genesisDigest: pin, sequence: 0, headDigest: pin};
  let permit = true, failEffect = false;
  const sql: IssuerSqlite = {exec<T extends Record<string, unknown>>(query: string, ...values: (string | number | null)[]) {
    const stmt = db.prepare(query);
    if (/^SELECT/.test(query)) return {toArray: () => stmt.all(...values) as T[]};
    stmt.run(...values); return {toArray: () => [] as T[]};
  }};
  sql.exec("CREATE TABLE effects (operation_id TEXT NOT NULL)");
  const deps = {sql, now: () => 1,
    transactionSync<T>(fn: () => T): T {db.exec("BEGIN IMMEDIATE"); try {const result = fn(); db.exec("COMMIT"); return result;} catch(error) {db.exec("ROLLBACK"); throw error;}},
    trustedHead: () => trusted,
    authorize: () => permit,
    authorityChanged: (_sql: IssuerSqlite, _before: VaultAuthorityStateV3, _after: VaultAuthorityStateV3) => {},
    apply: (sql: IssuerSqlite, request: VaultWriteV3, _payload: string) => {sql.exec("INSERT INTO effects (operation_id) VALUES (?)", request.operationId); if (failEffect) throw new Error("disk failed"); return "accepted";},
  };
  let ledger = new SqliteVaultAuthorityLedger(deps);
  const trust = () => {trusted = ledger.state(genesis.vaultId);};
  return {deps, sql, get ledger() {return ledger;}, trust,
    setTrusted: (head: VaultAuthorityCheckpointV3 | null) => {trusted = head;},
    setPermit: (value: boolean) => {permit = value;}, setFailEffect: (value: boolean) => {failEffect = value;},
    reopen: () => {db.close(); db = new DatabaseSync(path); ledger = new SqliteVaultAuthorityLedger(deps);},
    count: () => sql.exec<{n: number}>("SELECT COUNT(*) AS n FROM effects").toArray()[0]!.n,
  };
}
function initialize(x: ReturnType<typeof fixture>) {expect(x.ledger.initialize(genesis, genesisSignature, pin)).toBe(true);}
function record(change: VaultAuthorityChangeV3, secret = owner.secretKey): VaultAuthorityRecordV3 {return {change, ownerSignature: signVaultAuthorityChangeV3(change, secret), ...(change.operation === "enroll-writer" || change.operation === "replace-compromised-writer" ? {permissions} : {})};}
function add(x: ReturnType<typeof fixture>, grantId = "33".repeat(16), pub = hex(writer.publicKey), secret = writer.secretKey, policy = permissions) {
  const state = x.ledger.state(genesis.vaultId)!;
  const enrollment = {vaultId: state.vaultId, genesisDigest: pin, stateDigest: state.headDigest, grantId, writerPub: pub,
    permissionsDigest: vaultWriterPermissionsDigestV3(policy), pairingSession: "55".repeat(32), challenge: "66".repeat(32)};
  const change: VaultAuthorityChangeV3 = {...base(state), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, secret), replaces: ""};
  expect(x.ledger.change(genesis.vaultId, {...record(change), permissions: policy})).toBe(true); x.trust();
}
function write(x: ReturnType<typeof fixture>, operationId = "77".repeat(16), grantId = "33".repeat(16)): VaultWriteV3 {
  const state = x.ledger.state(genesis.vaultId)!;
  return {vaultId: state.vaultId, genesisDigest: pin, headDigest: state.headDigest, grantId, writerPub: hex(writer.publicKey), permissionsDigest,
    operationId, op: "delete", target, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode("payload")), issuedAt: 1};
}
function retire(x: ReturnType<typeof fixture>, key = false) {
  const state = x.ledger.state(genesis.vaultId)!;
  const change: VaultAuthorityChangeV3 = key ? {...base(state), operation: "retire-writer-key", writerPub: hex(writer.publicKey)} : {...base(state), operation: "retire-writer", grantId: "33".repeat(16)};
  expect(x.ledger.change(genesis.vaultId, record(change))).toBe(true); x.trust();
}

describe("private Vault authority SQLite gate (unactivated)", () => {
  it("deduplicates same-head effects across restart and refuses altered requests under an operation ID", () => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    expect(x.ledger.acceptWrite(request, signature, "payload")).toEqual({ok: true, result: "accepted", replayed: false});
    x.reopen(); x.setPermit(false);
    expect(x.ledger.acceptWrite(request, signature, "payload")).toEqual({ok: true, result: "accepted", replayed: true});
    expect(x.count()).toBe(1);
    const changed = {...request, target: permissions.slot + "/" + "cc".repeat(16)};
    expect(x.ledger.acceptWrite(changed, signVaultWriteV3(changed, writer.secretKey), "payload")).toEqual({ok: false, reason: "operation-conflict"});
    expect(x.count()).toBe(1);
  });
  it("retains exact writer authorization for an admitted operation through later revocation", () => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    expect(x.ledger.admittedWrite(request.vaultId, request.operationId)).toBeNull();
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(true);
    retire(x); add(x, "88".repeat(16)); x.reopen();
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(false);
    expect(x.ledger.admittedWrite(request.vaultId, request.operationId)).toEqual({request, signature, payload: "payload"});
    x.setTrusted(null);
    expect(x.ledger.admittedWrite(request.vaultId, request.operationId)).toBeNull();
    x.trust();
    expect(x.ledger.admittedWrite(request.vaultId, request.operationId)?.signature).toBe(signature);
  });
  it.each(["proof", "payload", "receipt", "history"])("rejects corrupted %s when recovering admitted writer authorization", fault => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(true);
    if (fault === "proof") x.sql.exec("UPDATE vault_write_proofs_v3 SET signature = ?", "00".repeat(signature.length / 2));
    if (fault === "payload") x.sql.exec("UPDATE vault_write_proofs_v3 SET payload = ?", "substitution");
    if (fault === "receipt") x.sql.exec("UPDATE vault_write_operations_v3 SET request_digest = ?", "00".repeat(32));
    if (fault === "history") x.sql.exec("DELETE FROM vault_authority_history_v3");
    x.reopen(); expect(x.ledger.admittedWrite(request.vaultId, request.operationId)).toBeNull();
  });
  it("keeps G1 writes refused forever while fresh same-key G2 writes succeed", () => {
    const x = fixture(); initialize(x); add(x);
    const captured = write(x), signature = signVaultWriteV3(captured, writer.secretKey);
    expect(x.ledger.acceptWrite(captured, signature, "payload").ok).toBe(true);
    retire(x); add(x, "88".repeat(16)); x.reopen();
    expect(x.ledger.acceptWrite(captured, signature, "payload").ok).toBe(false);
    const g2 = write(x, "99".repeat(16), "88".repeat(16));
    expect(x.ledger.acceptWrite(g2, signature, "payload").ok).toBe(false);
    expect(x.ledger.acceptWrite(g2, signVaultWriteV3(g2, writer.secretKey), "payload").ok).toBe(true);
    expect(x.count()).toBe(2);
  });
  it("rechecks authority inside the effect transaction when revocation commits first", () => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    const transaction = x.deps.transactionSync;
    let revokeFirst = true;
    x.deps.transactionSync = fn => {
      if (revokeFirst) {revokeFirst = false; retire(x);}
      return transaction(fn);
    };
    expect(x.ledger.acceptWrite(request, signature, "payload")).toEqual({ok: false, reason: "writer-refused"});
    expect(x.count()).toBe(0);
  });
  it("holds writes for withheld freshness, stale checkpoints, altered payloads and denied scope", () => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    x.setTrusted(null);
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(false);
    x.setTrusted({vaultId: genesis.vaultId, genesisDigest: pin, sequence: 0, headDigest: pin});
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(false);
    x.trust();
    expect(x.ledger.acceptWrite(request, signature, "tampered").ok).toBe(false);
    x.setPermit(false);
    expect(x.ledger.acceptWrite(request, signature, "payload").ok).toBe(false);
    expect(x.count()).toBe(0);
  });
  it.each(["effect", "receipt"])("rolls back SQL effects and replay markers after %s failure", fault => {
    const x = fixture(); initialize(x); add(x);
    const request = write(x), signature = signVaultWriteV3(request, writer.secretKey);
    const execute = x.sql.exec;
    if (fault === "effect") x.setFailEffect(true);
    else x.sql.exec = (query, ...values) => {
      if (query.startsWith("INSERT INTO vault_write_operations_v3")) throw new Error("receipt disk failed");
      return execute(query, ...values);
    };
    expect(x.ledger.acceptWrite(request, signature, "payload")).toEqual({ok: false, reason: "storage-failed"});
    x.sql.exec = execute;
    x.reopen(); expect(x.count()).toBe(0);
    expect(x.sql.exec("SELECT * FROM vault_write_proofs_v3").toArray()).toEqual([]); x.setFailEffect(false);
    expect(x.ledger.acceptWrite(request, signature, "payload")).toMatchObject({ok: true, replayed: false});
    expect(x.count()).toBe(1);
  });
  it("restores signed key retirements through rotation, refuses stale backups and keeps write recovery fenced", () => {
    const x = fixture(); initialize(x); add(x); const stale = x.ledger.history(genesis.vaultId);
    retire(x, true);
    const newWriter = key(109);
    add(x, "88".repeat(16), hex(newWriter.publicKey), newWriter.secretKey);
    const state = x.ledger.state(genesis.vaultId)!;
    const change: VaultAuthorityChangeV3 = {...base(state), operation: "rotate-owner", ownerPub: hex(successor.publicKey), ownerGeneration: 1};
    expect(x.ledger.change(genesis.vaultId, {...record(change), successorProof: signVaultOwnerSuccessorV3(change, successor.secretKey)})).toBe(true);
    x.trust(); const final = x.ledger.state(genesis.vaultId)!; const history = x.ledger.history(genesis.vaultId);
    const recovered = fixture(); recovered.setTrusted(final);
    expect(recovered.ledger.restoreHistory(genesis, genesisSignature, pin, stale)).toBe(false);
    expect(recovered.ledger.state(genesis.vaultId)).toBeNull();
    recovered.setTrusted(null);
    expect(recovered.ledger.restoreHistory(genesis, genesisSignature, pin, history)).toBe(false);
    recovered.setTrusted(final);
    expect(recovered.ledger.restoreHistory(genesis, genesisSignature, pin, history)).toBe(true);
    recovered.reopen();
    expect(recovered.ledger.state(genesis.vaultId)?.retiredWriterKeys).toEqual([hex(writer.publicKey)]);
    const enrollment = {vaultId: final.vaultId, genesisDigest: pin, stateDigest: final.headDigest, grantId: "ff".repeat(16), writerPub: hex(writer.publicKey), permissionsDigest, pairingSession: "55".repeat(32), challenge: "66".repeat(32)};
    const reentry: VaultAuthorityChangeV3 = {...base(final), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, writer.secretKey), replaces: ""};
    expect(recovered.ledger.change(genesis.vaultId, record(reentry, successor.secretKey))).toBe(false);
    expect(recovered.ledger.acceptWrite(write(recovered), signVaultWriteV3(write(recovered), writer.secretKey), "payload").ok).toBe(false);
    const validNewWriter = {...write(recovered, "aa".repeat(16), "88".repeat(16)), writerPub: hex(newWriter.publicKey)};
    expect(recovered.ledger.acceptWrite(validNewWriter, signVaultWriteV3(validNewWriter, newWriter.secretKey), "payload")).toEqual({ok: false, reason: "write-recovery-required"});
  });
  it("persists an immutable provider intent and reservation with the write receipt across restart", () => {
    const x = fixture(); initialize(x); add(x);
    let intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: 2 * VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    const request = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    const signature = signVaultWriteV3(request, writer.secretKey);
    expect(x.ledger.acceptWrite(request, signature, payload)).toMatchObject({ok: true, replayed: false});
    x.reopen(); intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    expect(x.ledger.acceptWrite(request, signature, payload)).toMatchObject({ok: true, replayed: true});
    const [intent] = intents.pending();
    expect(intents.pending()).toHaveLength(1);
    expect(intent?.request).toEqual(request);
    expect(intent?.providerKey).toBe(`v3/${genesis.vaultId}/${pin}/${target}/${request.operationId}`);
    const reservation = x.sql.exec("SELECT * FROM vault_objects_v3").toArray()[0]!;
    expect(reservation.bytes).toBe(2 * VAULT_PAD_BYTES);
    expect(reservation.pending_operation_id).toBe(request.operationId);
    const next = {...request, operationId: "aa".repeat(16)};
    expect(x.ledger.acceptWrite(next, signVaultWriteV3(next, writer.secretKey), payload).ok).toBe(false);
    expect(intents.pending()).toHaveLength(1);
  });
  it("claims each generation create once and recovers its upload selection through restart", () => {
    const x = fixture(); initialize(x); add(x);
    let intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const claim = () => x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId));
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_provider_creates_v3")) throw new Error("claim disk failed"); return execute(query, ...values);};
    expect(() => claim()).toThrow("claim disk failed");
    x.sql.exec = execute;
    expect(x.sql.exec("SELECT * FROM vault_provider_creates_v3").toArray()).toEqual([]);
    const once = claim()!;
    expect(once.kind).toBe("dispatch-once");
    expect(once.bindingDigest).toMatch(/^[0-9a-f]{64}$/);
    x.reopen(); intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    expect(claim()).toEqual({...once, kind: "recover-only"});
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey + "other", "upload-1"))).toBe(false);
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "upload-1"))).toBe(true);
    x.reopen();
    expect(claim()).toEqual({...once, kind: "recover-only", uploadId: "upload-1"});
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "upload-2"))).toBe(false);
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "upload-1"))).toBe(true);
    expect(intents.pending()).toEqual([]);
    expect(x.sql.exec("SELECT * FROM vault_object_results_v3").toArray()).toHaveLength(1);
  });
  it("never exposes an upload result when revocation wins the provider-response race", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const once = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))!;
    retire(x); x.reopen();
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "late-upload"))).toBe(false);
    expect(x.sql.exec("SELECT upload_id FROM vault_provider_creates_v3").toArray()[0]!.upload_id).toBe("late-upload");
    expect(x.sql.exec("SELECT * FROM vault_object_results_v3").toArray()).toEqual([]);
    expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("retired");
    expect(x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))).toBeNull();
  });
  it("abandons only the old staging generation and never lets a late ID revive it over a replacement", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const once = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))!;
    expect(x.deps.transactionSync(() => intents.abandonUploadInTransaction(x.sql, start.vaultId, start.operationId, "create-unrecoverable"))).toBe(true);
    x.reopen();
    const replacement = {...start, operationId: "ac".repeat(16)};
    expect(x.ledger.acceptWrite(replacement, signVaultWriteV3(replacement, writer.secretKey), payload).ok).toBe(true);
    const next = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, replacement.operationId))!;
    expect(next.providerKey).not.toBe(once.providerKey);
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "late-old-upload"))).toBe(false);
    expect(x.sql.exec("SELECT upload_id FROM vault_provider_creates_v3 WHERE operation_id = ?", start.operationId).toArray()[0]!.upload_id).toBe("late-old-upload");
    expect(x.sql.exec("SELECT upload_operation_id FROM vault_objects_v3").toArray()[0]!.upload_operation_id).toBe(replacement.operationId);
    expect(x.sql.exec("SELECT provider_key FROM vault_object_cleanup_v3").toArray()[0]!.provider_key).toBe(once.providerKey);
    expect(x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))).toBeNull();
    expect(x.deps.transactionSync(() => intents.abandonUploadInTransaction(x.sql, start.vaultId, start.operationId, "create-unrecoverable"))).toBe(true);
    expect(x.sql.exec("SELECT upload_operation_id FROM vault_objects_v3").toArray()[0]!.upload_operation_id).toBe(replacement.operationId);
    expect(() => x.deps.transactionSync(() => intents.enqueueInTransaction(x.sql, {...start, target: permissions.slot + "/" + "ad".repeat(16)}, payload))).toThrow("retired generation");
  });
  it("rolls back generation abandonment if freeing its reservation fails", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {if (query.startsWith("DELETE FROM vault_objects_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    expect(() => x.deps.transactionSync(() => intents.abandonUploadInTransaction(x.sql, start.vaultId, start.operationId, "create-unrecoverable"))).toThrow();
    x.sql.exec = execute; x.reopen();
    expect(x.sql.exec("SELECT * FROM vault_retired_uploads_v3").toArray()).toEqual([]);
    expect(x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toEqual([]);
    expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("starting");
  });
  it("rolls back an upload selection if its result cannot be persisted", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const once = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))!;
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_object_results_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    expect(() => x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "upload-1"))).toThrow();
    x.sql.exec = execute; x.reopen();
    expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("starting");
    expect(x.sql.exec("SELECT upload_id FROM vault_provider_creates_v3").toArray()[0]!.upload_id).toBeNull();
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, once.providerKey, "upload-1"))).toBe(true);
  });
  it.each(["revoke-first", "commit-first"])("orders final content admission against revocation: %s", order => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    let payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    // Simulate the unimplemented dispatcher recording a successful provider start/part.
    x.sql.exec("UPDATE vault_objects_v3 SET state = ?, pending_operation_id = NULL", "uploading");
    const parts = [{etag: "exact-etag", bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)}];
    x.sql.exec("INSERT INTO vault_upload_parts_v3 VALUES (?, ?, ?, ?, ?)", genesis.vaultId, start.operationId, 1, VAULT_PAD_BYTES, parts[0]!.sha256);
    payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-complete", uploadOperationId: start.operationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, parts), parts});
    const commit = {...write(x, "dd".repeat(16)), op: "upload-complete" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    const signature = signVaultWriteV3(commit, writer.secretKey);
    const frozenPayload = payload;
    const changedParts = [{...parts[0]!, sha256: "cd".repeat(32)}];
    payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-complete", uploadOperationId: start.operationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, changedParts), parts: changedParts});
    const substituted = {...commit, operationId: "cc".repeat(16), payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(substituted, signVaultWriteV3(substituted, writer.secretKey), payload).ok).toBe(false);
    expect(x.sql.exec("SELECT * FROM vault_object_finalizations_v3").toArray()).toEqual([]);
    payload = frozenPayload;
    if (order === "commit-first") {
      const execute = x.sql.exec;
      x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_write_operations_v3")) throw new Error("receipt disk failed"); return execute(query, ...values);};
      expect(x.ledger.acceptWrite(commit, signature, payload).ok).toBe(false);
      x.sql.exec = execute;
      expect(x.sql.exec("SELECT * FROM vault_object_finalizations_v3").toArray()).toEqual([]);
      expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("uploading");
      expect(x.ledger.acceptWrite(commit, signature, payload).ok).toBe(true);
    }
    retire(x); add(x, "88".repeat(16)); x.reopen();
    if (order === "revoke-first") {
      expect(x.ledger.acceptWrite(commit, signature, payload).ok).toBe(false);
      const g2 = {...commit, grantId: "88".repeat(16), headDigest: x.ledger.state(genesis.vaultId)!.headDigest, operationId: "ee".repeat(16)};
      expect(x.ledger.acceptWrite(g2, signVaultWriteV3(g2, writer.secretKey), payload).ok).toBe(false);
      expect(x.sql.exec("SELECT * FROM vault_object_finalizations_v3").toArray()).toEqual([]);
      expect(x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
      expect(intents.pending()).toEqual([]);
      expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("retired");
    } else {
      expect(x.deps.transactionSync(() => intents.abandonUploadInTransaction(x.sql, start.vaultId, start.operationId, "upload-expired"))).toBe(false);
      const frozen = x.sql.exec("SELECT * FROM vault_object_finalizations_v3").toArray()[0]!;
      expect(frozen.authority_head).toBe(commit.headDigest);
      expect(frozen.grant_id).toBe(commit.grantId);
      expect(frozen.payload_json).toBe(payload);
      expect(x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toEqual([]);
      expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("finalizing");
    }
  });
  it("rolls back revocation if its durable upload cleanup cannot be recorded", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const state = x.ledger.state(genesis.vaultId)!;
    const revoke = record({...base(state), operation: "retire-writer", grantId: start.grantId});
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT OR IGNORE INTO vault_object_cleanup_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    expect(x.ledger.change(genesis.vaultId, revoke)).toBe(false);
    x.sql.exec = execute; x.reopen();
    expect(x.ledger.state(genesis.vaultId)?.headDigest).toBe(state.headDigest);
    expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("starting");
    expect(x.ledger.change(genesis.vaultId, revoke)).toBe(true);
    expect(x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
  });
  it("serializes per-object work and rejects stale upload generations and invalid lifecycle operations", () => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const start = {...write(x), op: "upload-start" as const};
    const startPayload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: 2 * VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.transactionSync(() => intents.enqueueInTransaction(x.sql, start, startPayload));
    const run = (op: VaultWriteV3["op"], payload: Parameters<typeof serializeVaultObjectPayloadV3>[0]) => x.deps.transactionSync(() => intents.enqueueInTransaction(x.sql, {...start, op, operationId: "ee".repeat(16)}, serializeVaultObjectPayloadV3(payload)));
    const part = {version: 3 as const, op: "upload-part" as const, uploadOperationId: start.operationId, partNumber: 1, bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)};
    expect(() => run("upload-part", part)).toThrow("busy");
    x.sql.exec("UPDATE vault_objects_v3 SET state = ?, pending_operation_id = NULL", "uploading");
    expect(() => run("upload-part", {...part, uploadOperationId: "ff".repeat(16)})).toThrow("stale");
    expect(() => run("upload-part", {...part, partNumber: 3})).toThrow("outside");
    const one = [{etag: "one", bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)}];
    expect(() => run("upload-complete", {version: 3, op: "upload-complete", uploadOperationId: start.operationId, ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, one), parts: one})).toThrow("incomplete");
    expect(() => run("delete", {version: 3, op: "delete", uploadOperationId: start.operationId})).toThrow("not stored");
    run("upload-part", part);
    expect(() => run("upload-part", part)).toThrow("busy");
    expect(intents.pending()).toHaveLength(2);
    expect(() => intents.pending(129)).toThrow();
    expect(() => intents.pending(0)).toThrow();
    x.reopen();
    expect(new SqliteVaultObjectIntents(x.sql, () => resourceLimits).pending(1)[0]?.request.operationId).toBe(start.operationId);
  });
  it.each(["intent", "receipt"])("rolls back a provider reservation after %s persistence failure", failure => {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const request = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {
      if (query.startsWith(failure === "intent" ? "INSERT INTO vault_object_intents_v3" : "INSERT INTO vault_write_operations_v3")) throw new Error("disk failed");
      return execute(query, ...values);
    };
    expect(x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(false);
    x.sql.exec = execute; x.reopen();
    expect(intents.pending()).toEqual([]);
    expect(x.sql.exec("SELECT * FROM vault_objects_v3").toArray()).toEqual([]);
    expect(x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(true);
    expect(intents.pending()).toHaveLength(1);
  });
  it("rejects absent or substituted permission documents without committing a grant", () => {
    const source = fixture(); initialize(source); add(source);
    const [entry] = source.ledger.history(genesis.vaultId);
    const x = fixture(); initialize(x);
    expect(x.ledger.change(genesis.vaultId, {...entry!, permissions: undefined})).toBe(false);
    expect(x.ledger.change(genesis.vaultId, {...entry!, permissions: {...permissions, slot: "dd".repeat(16)}})).toBe(false);
    expect(x.ledger.history(genesis.vaultId)).toEqual([]);
    expect(x.ledger.change(genesis.vaultId, entry!)).toBe(true);
    x.trust(); x.reopen();
    const request = write(x);
    for (const altered of [{...request, target: "dd".repeat(16) + "/" + "bb".repeat(16)}, {...request, op: "upload-abort" as const}]) {
      expect(x.ledger.acceptWrite(altered, signVaultWriteV3(altered, writer.secretKey), "payload")).toEqual({ok: false, reason: "permission-refused"});
    }
    expect(x.count()).toBe(0);
  });
  it("refuses altered permission documents during signed-history recovery", () => {
    const source = fixture(); initialize(source); add(source);
    const head = source.ledger.state(genesis.vaultId)!;
    const history = source.ledger.history(genesis.vaultId);
    const x = fixture(); x.setTrusted(head);
    expect(x.ledger.restoreHistory(genesis, genesisSignature, pin, [{...history[0]!, permissions: {...permissions, operations: ["upload-start"]}}])).toBe(false);
    expect(x.ledger.state(genesis.vaultId)).toBeNull();
    expect(x.ledger.restoreHistory(genesis, genesisSignature, pin, history)).toBe(true);
    expect(x.ledger.history(genesis.vaultId)[0]?.permissions).toEqual(permissions);
  });
  it("rolls back permission persistence with a failed authority history write", () => {
    const source = fixture(); initialize(source); add(source);
    const entry = source.ledger.history(genesis.vaultId)[0]!;
    const x = fixture(); initialize(x);
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {
      if (query.startsWith("INSERT INTO vault_authority_history_v3")) throw new Error("disk failed");
      return execute(query, ...values);
    };
    expect(x.ledger.change(genesis.vaultId, entry)).toBe(false);
    x.sql.exec = execute; x.reopen();
    expect(x.sql.exec("SELECT * FROM vault_writer_permissions_v3").toArray()).toEqual([]);
    expect(x.ledger.change(genesis.vaultId, entry)).toBe(true);
  });
  it("never acknowledges a retirement whose durable state update failed", () => {
    const x = fixture(); initialize(x); add(x);
    const state = x.ledger.state(genesis.vaultId)!;
    const retirement = record({...base(state), operation: "retire-writer-key", writerPub: hex(writer.publicKey)});
    const execute = x.sql.exec;
    x.sql.exec = (query, ...values) => {
      if (query.startsWith("UPDATE vault_authority_v3")) throw new Error("state disk failed");
      return execute(query, ...values);
    };
    expect(x.ledger.change(genesis.vaultId, retirement)).toBe(false);
    x.sql.exec = execute; x.reopen();
    expect(x.ledger.state(genesis.vaultId)?.retiredWriterKeys).toEqual([]);
    expect(x.ledger.history(genesis.vaultId)).toHaveLength(1);
    expect(x.ledger.change(genesis.vaultId, retirement)).toBe(true); x.trust(); x.reopen();
    expect(x.ledger.state(genesis.vaultId)?.retiredWriterKeys).toEqual([hex(writer.publicKey)]);
  });

});


describe("private provider upload recovery barriers", () => {
  function setup() {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const calls: string[] = [];
    const deps = {sql: x.sql, intents, transactionSync: x.deps.transactionSync,
      provider: {createBoundMultipart: async (_key: string, _binding: string) => {calls.push("create"); return "upload-1";},
        listExactMultipartUploads: async (_key: string) => {calls.push("list"); return ["upload-1"]; }},
      recoveryBarrier: async (stage: "create-claim" | "upload-selection") => {calls.push(stage); return true;},
    };
    return {x, deps, calls, start, run: () => recoverVaultUploadV3(deps, start.vaultId, start.operationId)};
  }
  it("acknowledges durable claim before create and durable selection before returning it", async () => {
    const t = setup();
    expect(await t.run()).toEqual({status: "selected", uploadId: "upload-1"});
    expect(t.calls).toEqual(["create-claim", "create", "upload-selection"]);
    t.x.reopen(); t.calls.length = 0;
    expect(await t.run()).toEqual({status: "selected", uploadId: "upload-1"});
    expect(t.calls).toEqual(["create-claim", "upload-selection"]);
  });
  it("recovers a lost create response by listing, never by repeating the create", async () => {
    const t = setup();
    t.deps.provider.createBoundMultipart = async () => {t.calls.push("create-lost"); throw new Error("response lost");};
    expect(await t.run()).toEqual({status: "recover-only"});
    t.x.reopen();
    expect(await t.run()).toEqual({status: "selected", uploadId: "upload-1"});
    expect(t.calls).toEqual(["create-claim", "create-lost", "create-claim", "list", "upload-selection"]);
  });
  it.each(["before", "after"])("holds provider effects or selection publication when the %s barrier fails", async when => {
    const t = setup();
    t.deps.recoveryBarrier = async stage => {t.calls.push(stage); return stage !== (when === "before" ? "create-claim" : "upload-selection");};
    expect(await t.run()).toEqual({status: "held"});
    expect(t.calls).toEqual(when === "before" ? ["create-claim"] : ["create-claim", "create", "upload-selection"]);
    t.x.reopen();
    t.deps.recoveryBarrier = async () => true;
    expect(await t.run()).toEqual({status: "selected", uploadId: "upload-1"});
    expect(t.calls.filter(c => c === "create")).toHaveLength(when === "before" ? 0 : 1);
  });
  it.each([{ids: [] as string[]}, {ids: ["upload-1", "upload-2"]}])("does not create or adopt from absent/ambiguous recovery evidence", async ({ids}) => {
    const t = setup();
    t.x.deps.transactionSync(() => t.deps.intents.claimCreateInTransaction(t.x.sql, t.start.vaultId, t.start.operationId));
    t.deps.provider.listExactMultipartUploads = async () => {t.calls.push("list"); return ids;};
    expect(await t.run()).toEqual({status: ids.length ? "ambiguous" : "missing"});
    expect(t.calls).toEqual(["create-claim", "list"]);
    expect(t.x.sql.exec("SELECT * FROM vault_object_results_v3").toArray()).toEqual([]);
  });
  it.each(["provider", "selection-barrier"])("does not publish a selection if revocation wins during %s", async when => {
    const t = setup();
    if (when === "provider") t.deps.provider.createBoundMultipart = async () => {retire(t.x); return "late-upload";};
    else t.deps.recoveryBarrier = async stage => {if (stage === "upload-selection") retire(t.x); return true;};
    expect(await t.run()).toEqual({status: "cancelled"});
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("retired");
    expect(t.x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
  });
  it("holds when the independent barrier throws and does not create", async () => {
    const t = setup(); t.deps.recoveryBarrier = async () => {throw new Error("journal unavailable");};
    expect(await t.run()).toEqual({status: "held"}); expect(t.calls).toEqual([]);
  });
});


describe("bounded retired upload cleanup", () => {
  function setup() {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const claim = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, start.vaultId, start.operationId))!;
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, start.vaultId, start.operationId, claim.providerKey, "known-upload"))).toBe(true);
    expect(x.deps.transactionSync(() => intents.abandonUploadInTransaction(x.sql, start.vaultId, start.operationId, "upload-expired"))).toBe(true);
    const replacement = {...start, operationId: "bc".repeat(16)};
    expect(x.ledger.acceptWrite(replacement, signVaultWriteV3(replacement, writer.secretKey), payload).ok).toBe(true);
    const calls: string[] = [];
    const deps = {sql: x.sql, intents, transactionSync: x.deps.transactionSync,
      provider: {listExactMultipartUploads: async (key: string) => {expect(key).toBe(claim.providerKey); calls.push("list"); return ["found-upload"];},
        abort: async (key: string, id: string) => {expect(key).toBe(claim.providerKey); calls.push("abort:" + id);},
        delete: async (key: string) => {expect(key).toBe(claim.providerKey); calls.push("delete");}},
      recoveryBarrier: async (_context: {effect: string}) => true,
    };
    return {x, intents, calls, claim, replacement, deps, run: () => cleanupVaultUploadV3(deps, claim.providerKey)};
  }
  it("cleans only the retired key and repeats known aborts after an empty listing across restart", async () => {
    const t = setup();
    expect(await t.run()).toEqual({status: "retry", aborted: 2, deleted: true});
    expect(t.calls).toEqual(["list", "abort:found-upload", "abort:known-upload", "delete"]);
    t.x.reopen(); t.calls.length = 0;
    t.deps.provider.listExactMultipartUploads = async () => [];
    expect(await t.run()).toEqual({status: "retry", aborted: 2, deleted: true});
    expect(t.calls).toEqual(["abort:found-upload", "abort:known-upload", "delete"]);
    expect(t.x.sql.exec("SELECT upload_operation_id FROM vault_objects_v3").toArray()[0]!.upload_operation_id).toBe(t.replacement.operationId);
    expect(t.intents.cleanupGeneration(t.claim.providerKey)?.bytes).toBe(VAULT_PAD_BYTES);
  });
  it("caps aborts and rotates fairly through a durable inventory", async () => {
    const t = setup();
    t.deps.provider.listExactMultipartUploads = async () => Array.from({length: 20}, (_, i) => "upload-" + String(i).padStart(2, "0"));
    expect((await t.run()).aborted).toBe(8);
    const first = t.calls.filter(c => c.startsWith("abort:")); t.calls.length = 0; t.x.reopen();
    expect((await t.run()).aborted).toBe(8);
    expect(t.calls.filter(c => c.startsWith("abort:")).every(c => !first.includes(c))).toBe(true);
  });
  it("holds destructive effects when the acknowledgment/fence fails", async () => {
    const t = setup(); t.deps.recoveryBarrier = async context => context.effect === "inventory";
    expect(await t.run()).toEqual({status: "held", aborted: 0, deleted: false});
    expect(t.calls).toEqual(["list"]);
    expect(t.x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
  });
  it("stops a bounded pass immediately when the deployment fence closes between aborts", async () => {
    const t = setup(); let effects = 0;
    t.deps.recoveryBarrier = async context => context.effect === "inventory" || ++effects === 1;
    expect(await t.run()).toEqual({status: "held", aborted: 1, deleted: false});
    expect(t.calls).toEqual(["list", "abort:found-upload"]);
    expect(t.x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
  });
  it("never cleans a generation with final admission, even if cleanup state was mistakenly present", async () => {
    const t = setup();
    t.x.sql.exec("INSERT INTO vault_object_finalizations_v3 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", t.claim.providerKey, "op", "upload", "head", "grant", "commit", 1, "payload", t.claim.providerKey);
    expect(await t.run()).toEqual({status: "held", aborted: 0, deleted: false});
    expect(t.calls).toEqual([]);
  });
  it("retains retry work after abort/delete failures", async () => {
    const t = setup(); t.deps.provider.abort = async () => {throw new Error("provider unavailable");};
    t.deps.provider.delete = async () => {throw new Error("provider unavailable");};
    expect(await t.run()).toEqual({status: "retry", aborted: 0, deleted: false});
    t.x.reopen();
    expect(t.x.sql.exec("SELECT * FROM vault_cleanup_uploads_v3").toArray()).toHaveLength(2);
    expect(t.x.sql.exec("SELECT * FROM vault_retired_uploads_v3").toArray()).toHaveLength(1);
  });
});


describe("frozen content finalizer and gated manifests", () => {
  function setup(policy = permissions) {
    const x = fixture(); initialize(x); add(x, "33".repeat(16), hex(writer.publicKey), writer.secretKey, policy);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    let payload = "";
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const accept = (op: VaultWriteV3["op"], opId: string, body: Parameters<typeof serializeVaultObjectPayloadV3>[0]) => {
      payload = serializeVaultObjectPayloadV3(body);
      const request = {...write(x, opId), permissionsDigest: vaultWriterPermissionsDigestV3(policy), op, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
      const signature = signVaultWriteV3(request, writer.secretKey);
      expect(x.ledger.acceptWrite(request, signature, payload).ok).toBe(true);
      return {request, signature, payload};
    };
    const start = accept("upload-start", "71".repeat(16), {version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    const claim = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, genesis.vaultId, start.request.operationId))!;
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, genesis.vaultId, start.request.operationId, claim.providerKey, "upload-1"))).toBe(true);
    const parts = [{etag: "exact-etag", bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)}];
    const part = accept("upload-part", "72".repeat(16), {version: 3, op: "upload-part", uploadOperationId: start.request.operationId, partNumber: 1, bytes: VAULT_PAD_BYTES, sha256: parts[0]!.sha256});
    // Simulate the future part dispatcher issuing its checksum-bound URL and the provider receiving bytes.
    x.sql.exec("UPDATE vault_objects_v3 SET pending_operation_id = NULL");
    x.sql.exec("INSERT INTO vault_object_results_v3 VALUES (?, ?, ?)", genesis.vaultId, part.request.operationId, "part-issued");
    const commit = accept("upload-complete", "73".repeat(16), {version: 3, op: "upload-complete", uploadOperationId: start.request.operationId,
      ciphertextBytes: VAULT_PAD_BYTES, contentCommitment: vaultCiphertextCommitmentV3(VAULT_PAD_BYTES, parts), parts});
    const calls: string[] = [];
    let head: {bytes: number; bindingDigest: string; checksumSha256: string} | null = null;
    const provider = s3ObjectStore({endpoint: "https://s3.example.test", bucket: "test", region: "test", accessKeyId: "test", secretAccessKey: "test"});
    provider.headBoundObject = async key => {expect(key).toBe(claim.providerKey); calls.push("head"); return head;};
    provider.completeBoundMultipart = async (key, uploadId, manifest) => {expect(key).toBe(claim.providerKey); expect(uploadId).toBe("upload-1"); expect(manifest).toEqual(parts); calls.push("complete");
      head = {bytes: VAULT_PAD_BYTES, bindingDigest: claim.bindingDigest, checksumSha256: "mi2y4j8VBM0FZgZVOsBJxecY6PnOkjOHbfGnoYIa+IU=-1"};};
    const deps = {sql: x.sql, ledger: x.ledger, intents, transactionSync: x.deps.transactionSync, provider,
      recoveryBarrier: async (stage: "admission" | "publication") => {calls.push("barrier:" + stage); return true;}};
    return {x, intents, deps, calls, commit, claim, run: () => finalizeVaultObjectV3(deps, genesis.vaultId, commit.request.operationId)};
  }
  it("finishes an exact earlier admission after revocation and publishes the original writer proof", async () => {
    const t = setup(); retire(t.x); t.x.reopen();
    expect(t.x.ledger.acceptWrite(t.commit.request, t.commit.signature, t.commit.payload).ok).toBe(false);
    expect(await t.run()).toEqual({status: "stored"});
    expect(t.calls).toEqual(["barrier:admission", "head", "complete", "head", "barrier:publication"]);
    const manifest = JSON.parse(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)!);
    expect(manifest.writerCommit).toEqual(t.commit);
    expect(manifest.providerKey).toBe(t.claim.providerKey);
    expect(t.intents.pending()).toEqual([]);
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("stored");
  });
  it.each(["admission", "publication"])("holds object visibility when the %s barrier fails, then resumes without duplicate completion", async stage => {
    const t = setup(); t.deps.recoveryBarrier = async actual => actual !== stage;
    expect(await t.run()).toEqual({status: "held"});
    expect(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)).toBeNull();
    expect(t.calls.filter(c => c === "complete")).toHaveLength(stage === "admission" ? 0 : 1);
    t.x.reopen(); t.deps.recoveryBarrier = async () => true;
    expect(await t.run()).toEqual({status: "stored"});
    expect(t.calls.filter(c => c === "complete")).toHaveLength(1);
    expect(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)).not.toBeNull();
  });
  it("rolls back release if the final operation result cannot be recorded", async () => {
    const t = setup(), execute = t.x.sql.exec;
    t.x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_object_results_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    await expect(t.run()).rejects.toThrow("disk failed");
    t.x.sql.exec = execute; t.x.reopen();
    expect(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)).toBeNull();
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("finalizing");
    expect(await t.run()).toEqual({status: "stored"});
    expect(t.calls.filter(c => c === "complete")).toHaveLength(1);
  });
  it("replays an admitted deletion after revocation without touching a replacement generation", async () => {
    const t = setup(); expect(await t.run()).toEqual({status: "stored"});
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "delete", uploadOperationId: "71".repeat(16)});
    t.x.deps.apply = (sql, request) => t.intents.enqueueInTransaction(sql, request, payload);
    const request = {...write(t.x, "74".repeat(16)), op: "delete" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(t.x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(true);
    expect(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)).toBeNull();
    retire(t.x); add(t.x, "88".repeat(16)); t.x.reopen();
    t.deps.provider.delete = async key => {expect(key).toBe(t.claim.providerKey);};
    t.deps.provider.headBoundObject = async key => {expect(key).toBe(t.claim.providerKey); return null;};
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "deleted"});
    const nextPayload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    t.x.deps.apply = (sql, command) => t.intents.enqueueInTransaction(sql, command, nextPayload);
    const next = {...write(t.x, "75".repeat(16), "88".repeat(16)), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(nextPayload))};
    expect(t.x.ledger.acceptWrite(next, signVaultWriteV3(next, writer.secretKey), nextPayload).ok).toBe(true);
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "deleted"});
    expect(t.x.sql.exec("SELECT upload_operation_id FROM vault_objects_v3").toArray()[0]!.upload_operation_id).toBe(next.operationId);
    expect(t.x.sql.exec("SELECT reason FROM vault_retired_uploads_v3 WHERE upload_operation_id = ?", "71".repeat(16)).toArray()[0]!.reason).toBe("writer-delete");
  });
  it("keeps deletion pending until remote absence and publication acknowledgment are both proven", async () => {
    const t = setup(); expect(await t.run()).toEqual({status: "stored"});
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "delete", uploadOperationId: "71".repeat(16)});
    t.x.deps.apply = (sql, request) => t.intents.enqueueInTransaction(sql, request, payload);
    const request = {...write(t.x, "74".repeat(16)), op: "delete" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(t.x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(true);
    t.deps.provider.delete = async () => {throw new Error("ambiguous response");};
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "retry"});
    expect(t.x.sql.exec("SELECT * FROM vault_termination_results_v3").toArray()).toEqual([]);
    t.deps.provider.headBoundObject = async () => null;
    t.deps.recoveryBarrier = async stage => stage !== "publication";
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "held"});
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("deleting");
    t.x.reopen(); t.deps.recoveryBarrier = async () => true;
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "deleted"});
    expect(t.x.sql.exec("SELECT * FROM vault_objects_v3").toArray()).toEqual([]);
  });
  it("does not let a later abort cancel already admitted final content", async () => {
    const policy: VaultWriterPermissionsV3 = {...permissions, operations: [...permissions.operations, "upload-abort"]};
    const t = setup(policy);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-abort", uploadOperationId: "71".repeat(16)});
    t.x.deps.apply = (sql, request) => t.intents.enqueueInTransaction(sql, request, payload);
    const request = {...write(t.x, "76".repeat(16)), permissionsDigest: vaultWriterPermissionsDigestV3(policy), op: "upload-abort" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(t.x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(false);
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("finalizing");
    expect(await t.run()).toEqual({status: "stored"});
  });
  it("rolls back deletion publication if its final result cannot be persisted", async () => {
    const t = setup(); expect(await t.run()).toEqual({status: "stored"});
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "delete", uploadOperationId: "71".repeat(16)});
    t.x.deps.apply = (sql, request) => t.intents.enqueueInTransaction(sql, request, payload);
    const request = {...write(t.x, "77".repeat(16)), op: "delete" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(t.x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload).ok).toBe(true);
    t.deps.provider.delete = async () => {};
    t.deps.provider.headBoundObject = async () => null;
    const execute = t.x.sql.exec;
    t.x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_object_results_v3")) throw new Error("result disk failed"); return execute(query, ...values);};
    await expect(terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).rejects.toThrow("result disk failed");
    t.x.sql.exec = execute; t.x.reopen();
    expect(t.x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("deleting");
    expect(t.x.sql.exec("SELECT * FROM vault_object_manifests_v3").toArray()).toHaveLength(1);
    expect(t.x.sql.exec("SELECT * FROM vault_retired_uploads_v3").toArray()).toEqual([]);
    expect(await terminateVaultObjectV3(t.deps, genesis.vaultId, request.operationId)).toEqual({status: "deleted"});
    expect(t.x.sql.exec("SELECT * FROM vault_object_manifests_v3").toArray()).toEqual([]);
  });
  it("cannot finalize missing writer proof or a substituted frozen payload", async () => {
    for (const fault of ["proof", "payload"]) {
      const t = setup();
      if (fault === "proof") t.x.sql.exec("DELETE FROM vault_write_proofs_v3 WHERE operation_id = ?", t.commit.request.operationId);
      else t.x.sql.exec("UPDATE vault_object_finalizations_v3 SET payload_json = ?", "substitution");
      expect(await t.run()).toEqual({status: "held"}); expect(t.calls).toEqual([]);
    }
  });
  it("never stages a manifest after provider checksum verification fails", async () => {
    const t = setup(); t.deps.provider.completeBoundMultipart = async () => {throw new Error("checksum mismatch");};
    expect(await t.run()).toEqual({status: "retry"});
    expect(t.x.sql.exec("SELECT * FROM vault_object_manifests_v3").toArray()).toEqual([]);
    expect(t.intents.publishedManifest(t.x.ledger, genesis.vaultId, target)).toBeNull();
  });
});


describe("current-authorized fixed-expiry part capabilities", () => {
  function setup(limits = {...resourceLimits}) {
    const x = fixture(); initialize(x); add(x); let now = 1;
    x.deps.now = () => now;
    const intents = new SqliteVaultObjectIntents(x.sql, () => limits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    let payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x, "81".repeat(16)), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    const claim = x.deps.transactionSync(() => intents.claimCreateInTransaction(x.sql, genesis.vaultId, start.operationId))!;
    expect(x.deps.transactionSync(() => intents.adoptUploadInTransaction(x.sql, genesis.vaultId, start.operationId, claim.providerKey, "upload-1"))).toBe(true);
    payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-part", uploadOperationId: start.operationId, partNumber: 1, bytes: VAULT_PAD_BYTES, sha256: "ab".repeat(32)});
    const part = {...write(x, "82".repeat(16)), op: "upload-part" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(part, signVaultWriteV3(part, writer.secretKey), payload).ok).toBe(true);
    let signed = 0;
    const provider = s3ObjectStore({endpoint: "https://s3.example.test", bucket: "test", region: "test", accessKeyId: "test", secretAccessKey: "test"});
    const presign = provider.presignBoundPart.bind(provider);
    provider.presignBoundPart = (...args) => {signed++; return presign(...args);};
    const deps = {sql: x.sql, ledger: x.ledger, intents, transactionSync: x.deps.transactionSync, now: () => now, provider,
      recoveryBarrier: async (_stage: "admission" | "capability") => true};
    return {x, intents, deps, part, payload, get signed() {return signed;}, setNow: (value: number) => {now = value;}, run: () => dispatchVaultPartV3(deps, genesis.vaultId, part.operationId)};
  }
  it.each(["maxUnexpiredPartUrls", "maxUnexpiredPartBytes"] as const)("holds capabilities beyond %s without losing the pending operation", async field => {
    const limits = {...resourceLimits, [field]: field === "maxUnexpiredPartUrls" ? 1 : VAULT_PAD_BYTES};
    const t = setup(limits);
    // A previously issued, now-revoked URL remains usable at the provider until expiry.
    t.x.sql.exec("INSERT INTO vault_part_capability_budget_v3 VALUES (?, ?, ?, ?)", genesis.vaultId, "ee".repeat(16), 60_000, VAULT_PAD_BYTES);
    expect(await t.run()).toEqual({status: "held"});
    expect(t.x.sql.exec("SELECT * FROM vault_part_capabilities_v3").toArray()).toEqual([]);
    expect(t.intents.pending().some(i => i.request.operationId === t.part.operationId)).toBe(true);
    t.x.reopen(); t.setNow(60_001);
    expect((await t.run()).status).toBe("ready");
    expect(t.x.sql.exec("SELECT * FROM vault_part_capability_budget_v3").toArray()).toHaveLength(2);
  });
  it("reuses its staged budget exactly once despite a later policy decrease", async () => {
    const limits = {...resourceLimits, maxUnexpiredPartUrls: 1}; const t = setup(limits);
    t.deps.recoveryBarrier = async stage => stage !== "capability";
    expect(await t.run()).toEqual({status: "held"});
    limits.maxUnexpiredPartUrls = 0; t.x.reopen();
    t.deps.recoveryBarrier = async () => true;
    expect((await t.run()).status).toBe("ready");
    expect(t.x.sql.exec("SELECT * FROM vault_part_capability_budget_v3").toArray()).toHaveLength(1);
  });
  it("rolls back capability budget if storing the signed capability fails", async () => {
    const t = setup(), execute = t.x.sql.exec;
    t.x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_part_capabilities_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    await expect(t.run()).rejects.toThrow("disk failed");
    t.x.sql.exec = execute; t.x.reopen();
    expect(t.x.sql.exec("SELECT * FROM vault_part_capability_budget_v3").toArray()).toEqual([]);
    expect((await t.run()).status).toBe("ready");
  });
  it("reuses an identical fixed-expiry capability across restart and acknowledgment retry", async () => {
    const t = setup(); t.deps.recoveryBarrier = async stage => stage !== "capability";
    expect(await t.run()).toEqual({status: "held"});
    const original = t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)!;
    expect(original.released).toBe(false); expect(original.capability.expiresAt).toBe(60_000);
    t.x.reopen(); t.setNow(20_000); t.deps.recoveryBarrier = async () => true;
    expect(await t.run()).toEqual({status: "ready", capability: original.capability});
    expect(t.signed).toBe(1);
    expect(t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)?.released).toBe(true);
  });
  it("expires an unacknowledged capability without minting a longer-lived retry", async () => {
    const t = setup(); t.deps.recoveryBarrier = async stage => stage !== "capability";
    expect(await t.run()).toEqual({status: "held"});
    t.x.reopen(); t.setNow(60_001); t.deps.recoveryBarrier = async () => true;
    expect(await t.run()).toEqual({status: "expired"}); expect(t.signed).toBe(1);
    expect(t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)).toBeNull();
    expect(t.x.sql.exec("SELECT pending_operation_id FROM vault_objects_v3").toArray()[0]!.pending_operation_id).toBeNull();
    expect(await t.run()).toEqual({status: "held"}); expect(t.signed).toBe(1);
  });
  it("refuses G1 capability release when revocation races the acknowledgment, including after G2", async () => {
    const t = setup(); t.deps.recoveryBarrier = async stage => {if (stage === "capability") retire(t.x); return true;};
    expect(await t.run()).toEqual({status: "held"});
    expect(t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)).toBeNull();
    add(t.x, "88".repeat(16)); t.x.reopen(); t.deps.recoveryBarrier = async () => true;
    expect(await t.run()).toEqual({status: "held"}); expect(t.signed).toBe(1);
    expect(t.x.sql.exec("SELECT released FROM vault_part_capabilities_v3").toArray()[0]!.released).toBe(0);
  });
  it("requires current head/freshness before generating any capability", async () => {
    const t = setup(); t.x.setTrusted(null);
    expect(await t.run()).toEqual({status: "held"}); expect(t.signed).toBe(0);
    t.x.trust(); t.deps.recoveryBarrier = async () => false;
    expect(await t.run()).toEqual({status: "held"}); expect(t.signed).toBe(0);
  });
  it.each(["upload", "checksum", "expiry"])("refuses a mismatched provider capability: %s", async field => {
    const t = setup(), presign = t.deps.provider.presignBoundPart.bind(t.deps.provider);
    t.deps.provider.presignBoundPart = async (...args) => {
      const signed = await presign(...args), url = new URL(signed.url);
      if (field === "upload") url.searchParams.set("uploadId", "another-upload");
      if (field === "expiry") url.searchParams.set("X-Amz-Expires", "300");
      if (field === "checksum") signed.headers["x-amz-checksum-sha256"] = "wrong";
      return {...signed, url: url.toString()};
    };
    expect(await t.run()).toEqual({status: "held"});
    expect(t.x.sql.exec("SELECT * FROM vault_part_capabilities_v3").toArray()).toEqual([]);
  });
  it("withholds a capability that expires while its publication acknowledgment is in flight", async () => {
    const t = setup(); t.deps.recoveryBarrier = async stage => {if (stage === "capability") t.setNow(60_001); return true;};
    expect(await t.run()).toEqual({status: "held"});
    expect(t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)?.released).toBe(false);
    expect(await t.run()).toEqual({status: "expired"}); expect(t.signed).toBe(1);
  });
  it("never publishes a capability whose release-result transaction failed", async () => {
    const t = setup(), execute = t.x.sql.exec;
    t.x.sql.exec = (query, ...values) => {if (query.startsWith("INSERT INTO vault_object_results_v3")) throw new Error("disk failed"); return execute(query, ...values);};
    await expect(t.run()).rejects.toThrow("disk failed"); t.x.sql.exec = execute; t.x.reopen();
    expect(t.intents.partCapability(t.x.ledger, genesis.vaultId, t.part.operationId)?.released).toBe(false);
    expect((await t.run()).status).toBe("ready"); expect(t.signed).toBe(1);
  });
});


describe("admitted staging abort", () => {
  it("cancels a pending create and publishes abort only after durable acknowledgment", async () => {
    const x = fixture(); initialize(x);
    const policy: VaultWriterPermissionsV3 = {...permissions, operations: [...permissions.operations, "upload-abort"]};
    add(x, "33".repeat(16), hex(writer.publicKey), writer.secretKey, policy);
    const intents = new SqliteVaultObjectIntents(x.sql, () => resourceLimits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    let payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    x.deps.apply = (sql, request) => intents.enqueueInTransaction(sql, request, payload);
    const start = {...write(x, "91".repeat(16)), permissionsDigest: vaultWriterPermissionsDigestV3(policy), op: "upload-start" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(start, signVaultWriteV3(start, writer.secretKey), payload).ok).toBe(true);
    payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-abort", uploadOperationId: start.operationId});
    const abort = {...start, operationId: "92".repeat(16), op: "upload-abort" as const, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
    expect(x.ledger.acceptWrite(abort, signVaultWriteV3(abort, writer.secretKey), payload).ok).toBe(true);
    expect(x.sql.exec("SELECT state FROM vault_objects_v3").toArray()[0]!.state).toBe("aborting");
    retire(x); x.reopen();
    const deps = {sql: x.sql, ledger: x.ledger, intents, transactionSync: x.deps.transactionSync,
      provider: {delete: async () => {throw new Error("abort must use repeated cleanup");}, headBoundObject: async () => null},
      recoveryBarrier: async (stage: "admission" | "publication") => stage !== "publication"};
    expect(await terminateVaultObjectV3(deps, genesis.vaultId, abort.operationId)).toEqual({status: "held"});
    expect(x.sql.exec("SELECT * FROM vault_object_cleanup_v3").toArray()).toHaveLength(1);
    expect(x.sql.exec("SELECT * FROM vault_objects_v3").toArray()).toEqual([]);
    expect(intents.pending().map(i => i.request.operationId)).toEqual([abort.operationId]);
    deps.recoveryBarrier = async () => true; x.reopen();
    expect(await terminateVaultObjectV3(deps, genesis.vaultId, abort.operationId)).toEqual({status: "aborted"});
    expect(intents.pending()).toEqual([]);
    expect(x.sql.exec("SELECT released FROM vault_termination_results_v3").toArray()[0]!.released).toBe(1);
  });
});


describe("transactional Vault resource reservations", () => {
  function setup(limits: typeof resourceLimits | null = {...resourceLimits}) {
    const x = fixture(); initialize(x); add(x);
    const intents = new SqliteVaultObjectIntents(x.sql, () => limits);
    x.deps.authorityChanged = (sql, before, after) => intents.authorityChangedInTransaction(sql, before, after);
    x.deps.apply = (sql, request, payload) => intents.enqueueInTransaction(sql, request, payload);
    const payload = serializeVaultObjectPayloadV3({version: 3, op: "upload-start", bytes: VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES});
    const start = (id: string, object = "bb".repeat(16), grant = "33".repeat(16)) => {
      const request = {...write(x, id, grant), op: "upload-start" as const, target: permissions.slot + "/" + object, payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode(payload))};
      return x.ledger.acceptWrite(request, signVaultWriteV3(request, writer.secretKey), payload);
    };
    return {x, intents, start};
  }
  it.each(["maxReservedBytes", "maxUploadGenerations"] as const)("serializes starts at %s and preserves exact replay under exhausted limits", field => {
    const limits = {...resourceLimits, [field]: field === "maxReservedBytes" ? VAULT_PAD_BYTES : 1}; const t = setup(limits);
    expect(t.start("71".repeat(16)).ok).toBe(true);
    expect(t.start("72".repeat(16), "cc".repeat(16)).ok).toBe(false);
    expect(t.intents.resourceUsage(genesis.vaultId)).toEqual({reservedBytes: VAULT_PAD_BYTES, uploadGenerations: 1});
    t.x.reopen(); limits.maxReservedBytes = 0; limits.maxUploadGenerations = 0;
    expect(t.start("71".repeat(16))).toMatchObject({ok: true, replayed: true});
    expect(t.intents.pending()).toHaveLength(1);
  });
  it("retains retired staging debt once across revocation, abandonment and restart", () => {
    const t = setup({...resourceLimits, maxReservedBytes: VAULT_PAD_BYTES});
    expect(t.start("71".repeat(16)).ok).toBe(true); retire(t.x);
    expect(t.intents.resourceUsage(genesis.vaultId)).toEqual({reservedBytes: VAULT_PAD_BYTES, uploadGenerations: 1});
    expect(t.x.deps.transactionSync(() => t.intents.abandonUploadInTransaction(t.x.sql, genesis.vaultId, "71".repeat(16), "upload-expired"))).toBe(true);
    t.x.reopen(); add(t.x, "88".repeat(16));
    expect(t.intents.resourceUsage(genesis.vaultId)).toEqual({reservedBytes: VAULT_PAD_BYTES, uploadGenerations: 1});
    expect(t.start("72".repeat(16), "bb".repeat(16), "88".repeat(16)).ok).toBe(false);
  });
  it("fails closed on missing or invalid resource policy and leaves no receipt or reservation", () => {
    for (const limits of [null, {...resourceLimits, maxReservedBytes: NaN}, {...resourceLimits, maxUploadGenerations: -1}, {...resourceLimits, maxUnexpiredPartBytes: Number.MAX_SAFE_INTEGER + 1}]) {
      const t = setup(limits); expect(t.start("71".repeat(16)).ok).toBe(false);
      expect(t.intents.pending()).toEqual([]);
      expect(t.x.sql.exec("SELECT * FROM vault_write_operations_v3").toArray()).toEqual([]);
      expect(t.intents.resourceUsage(genesis.vaultId)).toEqual({reservedBytes: 0, uploadGenerations: 0});
    }
  });
});
