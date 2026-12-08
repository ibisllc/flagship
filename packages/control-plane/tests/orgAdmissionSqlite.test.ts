import { readFileSync } from "node:fs";
import { recoverIssuerLedger, type IssuerRecoverySource } from "../src/issuerRecoveryController.js";
import { SqliteIssuerRecoveryJournal } from "../src/issuerRecoveryJournal.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it } from "vitest";
import { SqliteOrgAdmissionLedger, issuerRecoveryDigest, type IssuerRedemptionPolicy, type IssuerRecoveryRecord } from "../src/orgAdmissionSqlite.js";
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
  let ready = true, now = 10, available = true, nonce = 0;
  const deps = {
    sql: { exec: (sql: string, ...values: any[]) => { const stmt = db.prepare(sql); return { toArray: () => stmt.all(...values) }; } },
    transactionSync: <T>(action: () => T): T => { db.exec("BEGIN IMMEDIATE"); try { const result = action(); db.exec("COMMIT"); return result; } catch (e) { db.exec("ROLLBACK"); throw e; } },
    now: () => now, recoveryReady: () => ready,
    output: {
      deployment: {epoch: 2, keyId: "77".repeat(32)},
      nonce: () => (++nonce).toString(16).padStart(64, "0"),
      currentHead: async (nonce: string) => {
        if (!available) return null;
        const head = [...acknowledged.values()].at(-1);
        return {nonce, sequence: head?.sequence ?? 0, digest: head?.digest ?? "0".repeat(64), epoch: 2, deploymentKeyId: "77".repeat(32)};
      },
    },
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
  it("exposes an output head only for the acknowledged current prefix and active local fence", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps), a = row();
    expect(store.acknowledgedHead()).toEqual({sequence: 0, digest: "0".repeat(64)});
    expect(await store.initialize(a)).toBe(true);
    expect(store.acknowledgedHead()).toBeNull();
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(true);
    const head = store.acknowledgedHead(); expect(head).toEqual({sequence: 1, digest: x.acknowledged.get(1)!.digest});
    x.reopen(); expect(new SqliteOrgAdmissionLedger(x.deps).acknowledgedHead()).toEqual(head);
    x.setReady(false); expect(store.acknowledgedHead()).toBeNull();
    x.setReady(true); expect(store.acknowledgedHead()).toEqual(head);
    expect(await store.replace(a.orgId, 0, {...a, revision: 1})).toBe(true);
    expect(store.acknowledgedHead()).toBeNull();
  });
  it("holds acknowledgements under a replaced deployment, missing RPC or stale independent head", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps), a = row();
    await store.initialize(a);
    const current = x.deps.output.currentHead;
    x.deps.output.deployment.epoch = 1;
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(false);
    expect(store.acknowledgedHead()?.sequence).toBe(1);
    x.deps.output.deployment.epoch = 2;
    x.deps.output.currentHead = async () => null;
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(false);
    x.deps.output.currentHead = async nonce => ({nonce, sequence: 0, digest: "0".repeat(64), epoch: 2, deploymentKeyId: "77".repeat(32)});
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(false);
    x.deps.output.currentHead = current; x.reopen();
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(true);
  });
  it("acknowledges a later pending prefix when an earlier operation retries", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps), a = row(), b = row("cd".repeat(16));
    await store.initialize(a); await store.acknowledgeRecovery(a.orgId, 0);
    await store.initialize(b);
    expect(await store.acknowledgeRecovery(a.orgId, 0)).toBe(true);
    expect(x.acknowledged.size).toBe(2);
  });
  it("bounds recovery catch-up and lets an old retry finish a newer pending prefix", async () => {
    const x = setup(), store = new SqliteOrgAdmissionLedger(x.deps);
    for (let i = 1; i <= 257; i++) expect(await store.initialize(row(i.toString(16).padStart(32, "0")))).toBe(true);
    const first = "1".padStart(32, "0");
    expect(await store.acknowledgeRecovery(first, 0)).toBe(false);
    expect(x.acknowledged.size).toBe(256); expect(store.acknowledgedHead()).toBeNull();
    x.reopen(); expect(await store.acknowledgeRecovery(first, 0)).toBe(true);
    expect(x.acknowledged.size).toBe(257); expect(store.acknowledgedHead()?.sequence).toBe(257);
  });
  it("holds a committed spend under an obsolete epoch and returns the same outcome after a fresh check", async () => {
    const x = setup(), v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/vouchers/vectors.json", import.meta.url), "utf8"));
    let credited = 0;
    const policy: IssuerRedemptionPolicy = {mintKeys: [v.key], policyDigest: "66".repeat(32), maximumVouchers: 30,
      credit: held => {credited++; return {next: {...held, revision: held.revision + 1, rightsRevision: held.rightsRevision + 1, rightsDigest: "55".repeat(32), activeUntil: 1000}, result: "committed-once"};}};
    const store = new SqliteOrgAdmissionLedger({...x.deps, redemption: policy}), a = row(); await store.initialize(a);
    const request = {operationId: "11".repeat(16), orgId: a.orgId, genesisHash: a.genesisHash, policyDigest: policy.policyDigest, vouchers: [v.blind[0].voucher]};
    x.deps.output.deployment.epoch = 1;
    expect(await store.redeem(request)).toEqual({ok: false, reason: "recovery-pending"});
    expect(credited).toBe(1); expect(x.acknowledged.size).toBe(2);
    x.reopen(); expect(await store.redeem(request)).toEqual({ok: false, reason: "recovery-pending"});
    x.deps.output.deployment.epoch = 2;
    expect(await store.redeem(request)).toEqual({ok: true, result: "committed-once"});
    expect(credited).toBe(1);
    expect(await store.redeem({...request, operationId: "22".repeat(16)})).toEqual({ok: false, reason: "voucher-spent"});
  });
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

  it("consumes globally across organizations and returns the original result on retry after restart", async () => {
    const x = setup();
    const vectors = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/vouchers/vectors.json", import.meta.url), "utf8"));
    const policy: IssuerRedemptionPolicy = { mintKeys: [vectors.key], policyDigest: "66".repeat(32), maximumVouchers: 30,
      credit: (held, units) => ({ next: { ...held, revision: held.revision + 1, rightsRevision: held.rightsRevision + 1, rightsDigest: issuerRecoveryDigest(held.rightsDigest, held.revision + 1, String(units)), activeUntil: held.activeUntil + units * 1000, frozen: false }, result: JSON.stringify({ units, revision: held.revision + 1 }) }) };
    let store = new SqliteOrgAdmissionLedger({ ...x.deps, redemption: policy });
    const a = row(), b = row("cd".repeat(16));
    await store.initialize(a); await store.initialize(b);
    const request = { operationId: "11".repeat(16), orgId: a.orgId, genesisHash: a.genesisHash, policyDigest: policy.policyDigest, vouchers: [vectors.blind[0].voucher] };
    x.setAvailable(false);
    expect(await store.redeem(request)).toEqual({ ok: false, reason: "recovery-pending" });
    expect((await store.get(a.orgId))?.revision).toBe(1);
    expect(await store.redeem({ ...request, operationId: "22".repeat(16), orgId: b.orgId })).toEqual({ ok: false, reason: "voucher-spent" });
    expect(await store.redeem({ ...request, orgId: b.orgId })).toEqual({ ok: false, reason: "operation-mismatch" });
    x.reopen(); x.setAvailable(true);
    store = new SqliteOrgAdmissionLedger({ ...x.deps, redemption: { ...policy, mintKeys: [] } });
    expect(await store.redeem(request)).toEqual({ ok: true, result: JSON.stringify({ units: 1, revision: 1 }) });
    expect((await store.get(a.orgId))?.revision).toBe(1);
    expect((await store.get(b.orgId))?.revision).toBe(0);
    const disabled = new SqliteOrgAdmissionLedger(x.deps);
    expect(await disabled.redeem(request)).toEqual({ ok: true, result: JSON.stringify({ units: 1, revision: 1 }) });
    const recovered = [...x.acknowledged.values()].map(r => JSON.parse(r.payload));
    expect(recovered.at(-1)).toMatchObject({ kind: "org-redemption", operationId: request.operationId, spends: [{ nullifier: vectors.blind[0].nullifier }] });
  });

  it("rolls consumption back with a failed result write and refuses invalid or repeated vouchers", async () => {
    const x = setup();
    const v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/vouchers/vectors.json", import.meta.url), "utf8"));
    const policy: IssuerRedemptionPolicy = { mintKeys: [v.key], policyDigest: "66".repeat(32), maximumVouchers: 30,
      credit: (held, units) => ({ next: { ...held, revision: held.revision + 1, rightsRevision: held.rightsRevision + 1, rightsDigest: issuerRecoveryDigest(held.rightsDigest, held.revision + 1, String(units)), activeUntil: 1000 }, result: "synthetic outcome" }) };
    const store = new SqliteOrgAdmissionLedger({ ...x.deps, redemption: policy }), a = row();
    await store.initialize(a);
    const request = { operationId: "11".repeat(16), orgId: a.orgId, genesisHash: a.genesisHash, policyDigest: policy.policyDigest, vouchers: [v.blind[0].voucher] };
    expect(await store.redeem({ ...request, vouchers: [v.blind[0].voucher, v.blind[0].voucher] })).toEqual({ ok: false, reason: "duplicate-voucher" });
    expect((await store.redeem({ ...request, vouchers: [{ ...v.blind[0].voucher, s: "AAAA" }] })).ok).toBe(false);
    expect(await store.redeem({ ...request, vouchers: [{ ...v.blind[0].voucher, s: "A".repeat(8193) }] })).toEqual({ ok: false, reason: "malformed" });
    const execute = x.deps.sql.exec;
    x.deps.sql.exec = (sql, ...values) => { if (sql.startsWith("INSERT INTO issuer_redemptions")) throw new Error("disk write failed"); return execute(sql, ...values); };
    await expect(store.redeem(request)).rejects.toThrow("disk write failed");
    expect((await store.get(a.orgId))?.revision).toBe(0);
    expect(x.deps.sql.exec("SELECT nullifier FROM issuer_voucher_spends").toArray()).toHaveLength(0);
    x.deps.sql.exec = execute;
    expect((await store.redeem(request)).ok).toBe(true);
  });

  it("allows only one of simultaneous spends of a voucher in different orgs", async () => {
    const x = setup(), v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/vouchers/vectors.json", import.meta.url), "utf8"));
    const policy: IssuerRedemptionPolicy = { mintKeys: [v.key], policyDigest: "66".repeat(32), maximumVouchers: 30,
      credit: held => ({ next: { ...held, revision: held.revision + 1, rightsRevision: held.rightsRevision + 1, rightsDigest: "55".repeat(32), activeUntil: 1000 }, result: "synthetic outcome" }) };
    const store = new SqliteOrgAdmissionLedger({ ...x.deps, redemption: policy }), a = row(), b = row("cd".repeat(16));
    await store.initialize(a); await store.initialize(b);
    const base = { genesisHash: a.genesisHash, policyDigest: policy.policyDigest, vouchers: [v.blind[0].voucher] };
    const outcomes = await Promise.all([store.redeem({ ...base, operationId: "11".repeat(16), orgId: a.orgId }), store.redeem({ ...base, operationId: "22".repeat(16), orgId: b.orgId })]);
    expect(outcomes.filter(r => r.ok)).toHaveLength(1);
    expect(outcomes).toContainEqual({ ok: false, reason: "voucher-spent" });
    expect(x.deps.sql.exec("SELECT nullifier FROM issuer_voucher_spends").toArray()).toHaveLength(1);
  });

  it("rebuilds spent IDs and exact outcomes from the acknowledged prefix while keeping partial recovery fenced", async () => {
    const source = setup(), v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/vouchers/vectors.json", import.meta.url), "utf8"));
    const policy: IssuerRedemptionPolicy = { mintKeys: [v.key], policyDigest: "66".repeat(32), maximumVouchers: 30,
      credit: held => ({ next: { ...held, revision: held.revision + 1, rightsRevision: held.rightsRevision + 1, rightsDigest: "55".repeat(32), activeUntil: 1000 }, result: "original durable outcome" }) };
    const original = new SqliteOrgAdmissionLedger({ ...source.deps, redemption: policy }), a = row();
    await original.initialize(a);
    const request = { operationId: "11".repeat(16), orgId: a.orgId, genesisHash: a.genesisHash, policyDigest: policy.policyDigest, vouchers: [v.blind[0].voucher] };
    expect((await original.redeem(request)).ok).toBe(true);
    const records = [...source.acknowledged.values()];
    const last = records.at(-1)!;
    const clone = setup(); clone.setReady(false);
    let restored = new SqliteOrgAdmissionLedger({ ...clone.deps, redemption: policy });
    const target = { sequence: last.sequence, digest: last.digest };
    expect(await restored.beginRestore(target)).toBe(true);
    expect(await restored.replayAcknowledged(records[1]!)).toBe(false);
    expect(await restored.replayAcknowledged(records[0]!)).toBe(true);
    expect(restored.restoredTarget()).toBeNull();
    clone.setReady(true);
    expect(await restored.initialize(row("cd".repeat(16)))).toBe(false);
    expect((await restored.redeem(request)).ok).toBe(false);
    clone.setReady(false); clone.reopen();
    restored = new SqliteOrgAdmissionLedger({ ...clone.deps, redemption: policy });
    expect(await restored.beginRestore(target)).toBe(true);
    expect(await restored.replayAcknowledged(records[0]!)).toBe(true);
    expect(await restored.replayAcknowledged({ ...last, payload: last.payload + " " })).toBe(false);
    expect(await restored.replayAcknowledged(last)).toBe(true);
    expect(restored.restoredTarget()).toEqual(target);
    expect(await restored.replayAcknowledged(last)).toBe(true);
    // The same independently retained source still contains the recovered spends and outcomes.
    for (const record of records) clone.acknowledged.set(record.sequence, record);
    clone.setReady(true);
    expect(await restored.redeem(request)).toEqual({ ok: true, result: "original durable outcome" });
    expect(await restored.redeem({ ...request, operationId: "22".repeat(16) })).toEqual({ ok: false, reason: "voucher-spent" });
    expect((await restored.get(a.orgId))?.revision).toBe(1);
  });

  it("resumes controller replay after a lost page and never opens the deployment fence", async () => {
    const source = setup(), original = new SqliteOrgAdmissionLedger(source.deps);
    const a = row(), b = row("cd".repeat(16));
    await original.initialize(a); await original.initialize(b);
    await original.acknowledgeRecovery(b.orgId, 0);
    const records = [...source.acknowledged.values()], last = records.at(-1)!;
    const clone = setup(); clone.setReady(false);
    let ledger = new SqliteOrgAdmissionLedger(clone.deps);
    let nonce = 0, fail = true;
    const readAfter: number[] = [];
    const journal: IssuerRecoverySource = {
      currentHead: async nonce => ({ nonce, epoch: 2, deploymentKeyId: "aa".repeat(32), sequence: last.sequence, digest: last.digest }),
      readPage: async (_target, after) => {
        readAfter.push(after);
        if (after === 1 && fail) throw new Error("connection lost");
        return records.slice(after, after + 1);
      },
    };
    const options = () => ({ ledger, source: journal, deployment: {epoch: 2, keyId: "aa".repeat(32)}, nonce: () => (++nonce).toString(16).padStart(64, "0") });
    expect(await recoverIssuerLedger(options())).toEqual({ok: false, reason: "journal-unavailable"});
    expect(ledger.restoreProgress()?.applied.sequence).toBe(1);
    clone.reopen(); ledger = new SqliteOrgAdmissionLedger(clone.deps); fail = false;
    expect(await recoverIssuerLedger(options())).toMatchObject({ok: true, head: {sequence: 2, digest: last.digest, epoch: 2}});
    expect(readAfter).toEqual([0, 1, 1]);
    expect(await ledger.initialize(row("ef".repeat(16)))).toBe(false);
    expect(ledger.restoredTarget()).toEqual({sequence: 2, digest: last.digest});
  });

  it.each(["nonce", "epoch", "key", "advance"])("refuses %s changes during the final authenticated head check", async fault => {
    const clone = setup(); clone.setReady(false);
    const ledger = new SqliteOrgAdmissionLedger(clone.deps);
    let calls = 0, nonce = 0;
    const head = {sequence: 0, digest: "0".repeat(64), epoch: 2, deploymentKeyId: "aa".repeat(32)};
    const result = await recoverIssuerLedger({ ledger, deployment: {epoch: 2, keyId: head.deploymentKeyId}, nonce: () => (++nonce).toString(16).padStart(64, "0"), source: {
      currentHead: async nonce => {
        if (++calls === 1) return {...head, nonce};
        if (fault === "nonce") return {...head, nonce: "ff".repeat(32)};
        if (fault === "epoch") return {...head, nonce, epoch: 3};
        if (fault === "key") return {...head, nonce, deploymentKeyId: "bb".repeat(32)};
        return {...head, nonce, sequence: 1, digest: "cc".repeat(32)};
      },
      readPage: async () => {throw new Error("empty prefix needs no page");},
    } });
    expect(result).toEqual({ok: false, reason: fault === "nonce" ? "journal-unavailable" : "head-changed"});
    expect(await ledger.initialize(row())).toBe(false);
  });

  it("bounds replay work and rejects gapped pages and mismatched deployments", async () => {
    const source = setup(), original = new SqliteOrgAdmissionLedger(source.deps);
    await original.initialize(row()); await original.initialize(row("cd".repeat(16)));
    await original.acknowledgeRecovery("cd".repeat(16), 0);
    const records = [...source.acknowledged.values()], last = records.at(-1)!;
    const clone = setup(); clone.setReady(false);
    const ledger = new SqliteOrgAdmissionLedger(clone.deps);
    let nonce = 0;
    const deps = {ledger, deployment: {epoch: 2, keyId: "aa".repeat(32)}, nonce: () => (++nonce).toString(16).padStart(64, "0"), source: {
      currentHead: async (nonce: string) => ({nonce, sequence: 2, digest: last.digest, epoch: 2, deploymentKeyId: "aa".repeat(32)}),
      readPage: async (_target: unknown, after: number) => records.slice(after, after + 1),
    }};
    expect(await recoverIssuerLedger({...deps, deployment: {...deps.deployment, epoch: 1}})).toEqual({ok: false, reason: "deployment-mismatch"});
    expect(ledger.restoreProgress()).toBeNull();
    expect(await recoverIssuerLedger({...deps, source: {...deps.source, readPage: async () => [last]}})).toEqual({ok: false, reason: "page-invalid"});
    expect(await recoverIssuerLedger({...deps, maximumPages: 1})).toEqual({ok: false, reason: "incomplete"});
    expect(ledger.restoreProgress()?.applied.sequence).toBe(1);
    expect(await recoverIssuerLedger(deps)).toMatchObject({ok: true});
    expect(await recoverIssuerLedger({...deps, nonce: () => "11".repeat(32)})).toEqual({ok: false, reason: "invalid-configuration"});
  });

});
