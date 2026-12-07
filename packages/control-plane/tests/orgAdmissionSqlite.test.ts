import { SqliteIssuerRecoveryJournal } from "../src/issuerRecoveryJournal.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it } from "vitest";
import { SqliteOrgAdmissionLedger, issuerRecoveryDigest, type IssuerRecoveryRecord } from "../src/orgAdmissionSqlite.js";
import type { OrgAdmissionLedgerRow } from "../src/orgAdmissionLedger.js";
const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite");
const databases: any[] = [];
const directories: string[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); for (const dir of directories.splice(0)) rmSync(dir, { recursive: true, force: true }); });
function setup() {
  const dir = mkdtempSync(join(tmpdir(), "issuer-sqlite-")); directories.push(dir);
  const path = join(dir, "state.sqlite");
  let db = new DatabaseSync(path); databases.push(db);
  const acknowledged = new Map<number, IssuerRecoveryRecord>();
  let ready = true, now = 10, available = true;
  const deps = {
    sql: { exec: (sql: string, ...values: any[]) => { const stmt = db.prepare(sql); return { toArray: () => stmt.all(...values) }; } },
    transactionSync: <T>(action: () => T): T => { db.exec("BEGIN IMMEDIATE"); try { const result = action(); db.exec("COMMIT"); return result; } catch (e) { db.exec("ROLLBACK"); throw e; } },
    now: () => now, recoveryReady: () => ready,
    appendRecovery: async (record: IssuerRecoveryRecord) => {
      if (!available) return false;
      const old = acknowledged.get(record.sequence);
      if (old) return old.digest === record.digest;
      const previous = acknowledged.get(record.sequence - 1);
      if (record.sequence !== acknowledged.size + 1 || record.previousDigest !== (previous?.digest ?? "0".repeat(64))) return false;
      acknowledged.set(record.sequence, record); return true;
    },
  };
  // CF SQL executes statements eagerly, unlike node:sqlite's prepared API.
  deps.sql.exec = (sql: string, ...values: any[]) => { const stmt = db.prepare(sql); if (/^(SELECT|PRAGMA)/.test(sql)) return { toArray: () => stmt.all(...values) }; stmt.run(...values); return { toArray: () => [] }; };
  return { deps, acknowledged, reopen: () => { db.close(); databases.splice(databases.indexOf(db), 1); db = new DatabaseSync(path); databases.push(db); }, setReady: (v: boolean) => { ready = v; }, setNow: (v: number) => { now = v; }, setAvailable: (v: boolean) => { available = v; } };
}
const row = (orgId = "ab".repeat(16)): OrgAdmissionLedgerRow => ({ revision: 0, orgId, genesisHash: "11".repeat(32), authorityHead: "22".repeat(32), revocationHead: "33".repeat(32), rightsDigest: "44".repeat(32), rightsRevision: 1, admissionEpoch: 0, seatLimit: 10, activeUntil: 100, frozen: false, head: null, approval: null });
describe("issuer SQLite durable state and recovery outbox", () => {
  it("preserves pending records across adapter restart and acknowledges the global prefix", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps);
    const a = row(), b = row("cd".repeat(16));
    expect(await store.initialize(a)).toBe(true);
    expect(await store.initialize(b)).toBe(true);
    x.setAvailable(false);
    expect(await store.acknowledgeRecovery(b.orgId, 0)).toBe(false);
    x.reopen();
    const restarted = new SqliteOrgAdmissionLedger(x.deps);
    expect(await restarted.get(a.orgId)).toEqual(a);
    x.setAvailable(true);
    expect(await restarted.acknowledgeRecovery(b.orgId, 0)).toBe(true);
    expect(x.acknowledged.size).toBe(2);
    expect(await restarted.acknowledgeRecovery(b.orgId, 0)).toBe(true);
    expect(x.acknowledged.size).toBe(2);
  });
  it("rejects competing revisions, expiry at commit, and unfenced writes", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps), a = row();
    await store.initialize(a);
    const next = { ...a, revision: 1 };
    expect(await store.replace(a.orgId, 0, next)).toBe(true);
    expect(await store.replace(a.orgId, 0, next)).toBe(false);
    x.setNow(100);
    expect(await store.replace(a.orgId, 1, { ...next, revision: 2 })).toBe(false);
    x.setReady(false);
    expect(await store.initialize(row("ef".repeat(16)))).toBe(false);
    expect(await store.acknowledgeRecovery(a.orgId, 1)).toBe(false);
  });
  it("rolls back the outbox when the state write fails", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps), a = row();
    const execute = x.deps.sql.exec;
    x.deps.sql.exec = (sql, ...values) => {
      if (sql.startsWith("INSERT INTO issuer_orgs")) throw new Error("disk write failed");
      return execute(sql, ...values);
    };
    await expect(store.initialize(a)).rejects.toThrow("disk write failed");
    expect(await store.get(a.orgId)).toBeNull();
    expect(x.deps.sql.exec("SELECT sequence FROM issuer_journal").toArray()).toHaveLength(0);
  });

  it("enforces journal continuity, idempotency and exact record integrity", async () => {
    const x = setup(), witness = new SqliteIssuerRecoveryJournal(x.deps);
    const payload = "synthetic transaction";
    const first = { sequence: 1, previousDigest: "0".repeat(64), payload, digest: issuerRecoveryDigest("0".repeat(64), 1, payload) };
    expect(await witness.append(first)).toBe(true);
    expect(await witness.append(first)).toBe(true);
    expect(await witness.append({ ...first, payload: "altered" })).toBe(false);
    const fork = { ...first, payload: "conflicting", digest: issuerRecoveryDigest(first.previousDigest, 1, "conflicting") };
    expect(await witness.append(fork)).toBe(false);
    const gap = { sequence: 3, previousDigest: first.digest, payload, digest: issuerRecoveryDigest(first.digest, 3, payload) };
    expect(await witness.append(gap)).toBe(false);
    const next = { sequence: 2, previousDigest: first.digest, payload, digest: issuerRecoveryDigest(first.digest, 2, payload) };
    expect(await witness.append(next)).toBe(true);
  });

});
