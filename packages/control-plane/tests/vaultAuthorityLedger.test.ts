import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it } from "vitest";
import {
  hybridSigKeygen, signVaultGenesisV3, vaultGenesisDigestV3, signVaultWriterPossessionV3,
  signVaultAuthorityChangeV3, signVaultOwnerSuccessorV3, signVaultWriteV3, vaultWritePayloadDigestV3,
  type VaultAuthorityStateV3, type VaultAuthorityChangeV3, type VaultWriteV3,
} from "@flagship/protocol";
import { SqliteVaultAuthorityLedger, type VaultAuthorityCheckpointV3, type VaultAuthorityRecordV3 } from "../src/vaultAuthorityLedger.js";
import type { IssuerSqlite } from "../src/orgAdmissionSqlite.js";
const {DatabaseSync} = createRequire(import.meta.url)("node:sqlite");
const cleanup: Array<() => void> = [];
afterEach(() => cleanup.splice(0).forEach(fn => fn()));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const key = (n: number) => hybridSigKeygen(new Uint8Array(32).fill(n), new Uint8Array(32).fill(n + 1));
const owner = key(101), writer = key(103), successor = key(105);
const genesis = {vaultId: "11".repeat(16), ownerPub: hex(owner.publicKey), ownerGeneration: 0, policyDigest: "22".repeat(32), recoveryPub: hex(key(107).publicKey)};
const genesisSignature = signVaultGenesisV3(genesis, owner.secretKey), pin = vaultGenesisDigestV3(genesis);
const base = (state: VaultAuthorityStateV3) => ({vaultId: state.vaultId, genesisDigest: state.genesisDigest, sequence: state.sequence + 1, previousDigest: state.headDigest});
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
    apply: (sql: IssuerSqlite, request: VaultWriteV3) => {sql.exec("INSERT INTO effects (operation_id) VALUES (?)", request.operationId); if (failEffect) throw new Error("disk failed"); return "accepted";},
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
function record(change: VaultAuthorityChangeV3, secret = owner.secretKey): VaultAuthorityRecordV3 {return {change, ownerSignature: signVaultAuthorityChangeV3(change, secret)};}
function add(x: ReturnType<typeof fixture>, grantId = "33".repeat(16), pub = hex(writer.publicKey), secret = writer.secretKey) {
  const state = x.ledger.state(genesis.vaultId)!;
  const enrollment = {vaultId: state.vaultId, genesisDigest: pin, stateDigest: state.headDigest, grantId, writerPub: pub,
    permissionsDigest: "44".repeat(32), pairingSession: "55".repeat(32), challenge: "66".repeat(32)};
  const change: VaultAuthorityChangeV3 = {...base(state), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, secret), replaces: ""};
  expect(x.ledger.change(genesis.vaultId, record(change))).toBe(true); x.trust();
}
function write(x: ReturnType<typeof fixture>, operationId = "77".repeat(16), grantId = "33".repeat(16)): VaultWriteV3 {
  const state = x.ledger.state(genesis.vaultId)!;
  return {vaultId: state.vaultId, genesisDigest: pin, headDigest: state.headDigest, grantId, writerPub: hex(writer.publicKey), permissionsDigest: "44".repeat(32),
    operationId, op: "delete", target: "slot/object", payloadDigest: vaultWritePayloadDigestV3(new TextEncoder().encode("payload")), issuedAt: 1};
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
    x.reopen();
    expect(x.ledger.acceptWrite(request, signature, "payload")).toEqual({ok: true, result: "accepted", replayed: true});
    expect(x.count()).toBe(1);
    const changed = {...request, target: "another-object"};
    expect(x.ledger.acceptWrite(changed, signVaultWriteV3(changed, writer.secretKey), "payload")).toEqual({ok: false, reason: "operation-conflict"});
    expect(x.count()).toBe(1);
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
    x.reopen(); expect(x.count()).toBe(0); x.setFailEffect(false);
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
    const enrollment = {vaultId: final.vaultId, genesisDigest: pin, stateDigest: final.headDigest, grantId: "ff".repeat(16), writerPub: hex(writer.publicKey), permissionsDigest: "44".repeat(32), pairingSession: "55".repeat(32), challenge: "66".repeat(32)};
    const reentry: VaultAuthorityChangeV3 = {...base(final), operation: "enroll-writer", enrollment, writerProof: signVaultWriterPossessionV3(enrollment, writer.secretKey), replaces: ""};
    expect(recovered.ledger.change(genesis.vaultId, record(reentry, successor.secretKey))).toBe(false);
    expect(recovered.ledger.acceptWrite(write(recovered), signVaultWriteV3(write(recovered), writer.secretKey), "payload").ok).toBe(false);
    const validNewWriter = {...write(recovered, "aa".repeat(16), "88".repeat(16)), writerPub: hex(newWriter.publicKey)};
    expect(recovered.ledger.acceptWrite(validNewWriter, signVaultWriteV3(validNewWriter, newWriter.secretKey), "payload")).toEqual({ok: false, reason: "write-recovery-required"});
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
