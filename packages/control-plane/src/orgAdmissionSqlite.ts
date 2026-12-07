import { parseVoucher, verifyVoucher, voucherNullifier, type VoucherPublicKey } from "@flagship/protocol";
import { sha256 } from "@noble/hashes/sha256";
import type { OrgAdmissionLedgerRow, OrgAdmissionLedgerStorage } from "./orgAdmissionLedger.js";

export interface IssuerSqlite {
  exec<T extends Record<string, unknown> = Record<string, unknown>>(sql: string, ...values: (string | number | null)[]): { toArray(): T[] };
}
export interface IssuerRedemptionPolicy {
  mintKeys: readonly VoucherPublicKey[];
  policyDigest: string;
  maximumVouchers: number;
  /** Trusted, synchronous pricing/rights calculation. Must not make network calls or mutate the input. */
  credit(held: OrgAdmissionLedgerRow, units: number, now: number): { next: OrgAdmissionLedgerRow; result: string } | null;
}
export type IssuerRedemptionResult = { ok: true; result: string } | { ok: false; reason: string };

export interface IssuerRecoveryRecord {
  sequence: number;
  previousDigest: string;
  digest: string;
  payload: string;
}
export const issuerRecoveryDigest = (previous: string, sequence: number, payload: string): string =>
  Array.from(sha256(new TextEncoder().encode(`flagship/issuer-journal/v1|${sequence}|${previous}|${payload}`)), b => b.toString(16).padStart(2, "0")).join("");

/** One instance belongs to the singleton issuer DO. The recovery callback must authenticate the journal's exact-record acknowledgement. */
export class SqliteOrgAdmissionLedger implements OrgAdmissionLedgerStorage {
  private acknowledgements: Promise<unknown> = Promise.resolve();
  constructor(private readonly deps: {
    sql: IssuerSqlite;
    transactionSync<T>(action: () => T): T;
    now(): number;
    /** An independently established current deployment/recovery fence, not a flag from an HTTP request. */
    recoveryReady(): boolean;
    appendRecovery(record: IssuerRecoveryRecord): Promise<boolean>;
    redemption?: IssuerRedemptionPolicy;
  }) {
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_orgs (org_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_voucher_spends (nullifier TEXT PRIMARY KEY, mint_key TEXT NOT NULL, operation_id TEXT NOT NULL)");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_redemptions (operation_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL, org_id TEXT NOT NULL, revision INTEGER NOT NULL, result TEXT NOT NULL)");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_journal (sequence INTEGER PRIMARY KEY, previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0, UNIQUE(org_id, revision))");
  }

  async get(orgId: string): Promise<OrgAdmissionLedgerRow | null> {
    const row = this.deps.sql.exec<{ payload: string }>("SELECT payload FROM issuer_orgs WHERE org_id = ?", orgId).toArray()[0];
    return row ? JSON.parse(row.payload) as OrgAdmissionLedgerRow : null;
  }

  /** Protected provisioning only; rights were independently authenticated before reaching this boundary. */
  async initialize(row: OrgAdmissionLedgerRow): Promise<boolean> {
    if (!this.deps.recoveryReady() || row.revision !== 0 || row.head !== null || row.approval !== null) return false;
    return this.deps.transactionSync(() => {
      if (this.deps.sql.exec("SELECT org_id FROM issuer_orgs WHERE org_id = ?", row.orgId).toArray().length) return false;
      this.write(row);
      return true;
    });
  }

  async replace(orgId: string, expectedRevision: number, next: OrgAdmissionLedgerRow): Promise<boolean> {
    if (!this.deps.recoveryReady()) return false;
    return this.deps.transactionSync(() => {
      const raw = this.deps.sql.exec<{ revision: number; payload: string }>("SELECT revision, payload FROM issuer_orgs WHERE org_id = ?", orgId).toArray()[0];
      if (!raw || raw.revision !== expectedRevision || next.orgId !== orgId || next.revision !== expectedRevision + 1) return false;
      const old = JSON.parse(raw.payload) as OrgAdmissionLedgerRow;
      const now = this.deps.now();
      if (!Number.isSafeInteger(now) || !Number.isSafeInteger(old.activeUntil) || now >= old.activeUntil || old.frozen) return false;
      this.write(next);
      return true;
    });
  }

  private write(row: OrgAdmissionLedgerRow, recovery?: Record<string, unknown>): void {
    const prior = this.deps.sql.exec<{ sequence: number; digest: string }>("SELECT sequence, digest FROM issuer_journal ORDER BY sequence DESC LIMIT 1").toArray()[0];
    const sequence = (prior?.sequence ?? 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error("issuer journal sequence exhausted");
    const previousDigest = prior?.digest ?? "0".repeat(64);
    const payload = JSON.stringify(row);
    const journalPayload = JSON.stringify(recovery ?? { version: 1, kind: "org-state", state: row });
    const digest = issuerRecoveryDigest(previousDigest, sequence, journalPayload);
    this.deps.sql.exec("INSERT INTO issuer_journal (sequence, previous_digest, digest, org_id, revision, payload) VALUES (?, ?, ?, ?, ?, ?)", sequence, previousDigest, digest, row.orgId, row.revision, journalPayload);
    this.deps.sql.exec("INSERT INTO issuer_orgs (org_id, revision, payload) VALUES (?, ?, ?) ON CONFLICT(org_id) DO UPDATE SET revision = excluded.revision, payload = excluded.payload", row.orgId, row.revision, payload);
  }

  async redeem(input: { operationId: string; orgId: string; genesisHash: string; policyDigest: string; vouchers: readonly unknown[] }): Promise<IssuerRedemptionResult> {
    const policy = this.deps.redemption;
    if (!this.deps.recoveryReady()) return { ok: false, reason: "issuer-unavailable" };
    if (typeof input.operationId !== "string" || typeof input.orgId !== "string" || typeof input.genesisHash !== "string" || typeof input.policyDigest !== "string" || !/^[0-9a-f]{32}$/.test(input.operationId) || !/^[0-9a-f]{32}$/.test(input.orgId) || !/^[0-9a-f]{64}$/.test(input.genesisHash) || !/^[0-9a-f]{64}$/.test(input.policyDigest) || !Array.isArray(input.vouchers) || input.vouchers.length < 1 || input.vouchers.length > 256) return { ok: false, reason: "malformed" };
    // Bound encoded signatures before the shared parser allocates decoded bytes.
    if (input.vouchers.some(v => !v || typeof v !== "object" || typeof (v as { s?: unknown }).s !== "string" || ((v as { s: string }).s.length > 8192))) return { ok: false, reason: "malformed" };
    const vouchers = input.vouchers.map(parseVoucher);
    if (vouchers.some(v => !v)) return { ok: false, reason: "malformed" };
    const entries = vouchers.map(v => ({ voucher: v!, nullifier: voucherNullifier(v!) })).sort((a,b) => a.nullifier < b.nullifier ? -1 : a.nullifier > b.nullifier ? 1 : 0);
    if (new Set(entries.map(v => v.nullifier)).size !== entries.length) return { ok: false, reason: "duplicate-voucher" };
    const request = JSON.stringify([input.orgId, input.genesisHash, input.policyDigest, entries.map(v => [v.voucher.k, v.voucher.p, v.voucher.n, v.voucher.s])]);
    const requestDigest = Array.from(sha256(new TextEncoder().encode(request)), b => b.toString(16).padStart(2, "0")).join("");
    const release = async (row: { org_id: string; revision: number; result: string }): Promise<IssuerRedemptionResult> => {
      try { return await this.acknowledgeRecovery(row.org_id, row.revision) ? { ok: true, result: row.result } : { ok: false, reason: "recovery-pending" }; }
      catch { return { ok: false, reason: "recovery-pending" }; }
    };
    type Stored = { request_digest: string; org_id: string; revision: number; result: string };
    const prior = this.deps.sql.exec<Stored>("SELECT request_digest, org_id, revision, result FROM issuer_redemptions WHERE operation_id = ?", input.operationId).toArray()[0];
    if (prior) return prior.request_digest === requestDigest ? release(prior) : { ok: false, reason: "operation-mismatch" };
    if (!policy || !Number.isSafeInteger(policy.maximumVouchers) || policy.maximumVouchers < 1 || policy.maximumVouchers > 256 || input.vouchers.length > policy.maximumVouchers) return { ok: false, reason: "issuer-unavailable" };
    if (input.policyDigest !== policy.policyDigest) return { ok: false, reason: "policy-changed" };
    for (const entry of entries) {
      const key = policy.mintKeys.find(k => k.keyId === entry.voucher.k);
      if (!key || !verifyVoucher(key, entry.voucher)) return { ok: false, reason: "bad-voucher" };
    }
    const committed = this.deps.transactionSync((): { row?: Stored; reason?: string } => {
      if (!this.deps.recoveryReady()) return { reason: "issuer-unavailable" };
      const existing = this.deps.sql.exec<Stored>("SELECT request_digest, org_id, revision, result FROM issuer_redemptions WHERE operation_id = ?", input.operationId).toArray()[0];
      if (existing) return existing.request_digest === requestDigest ? { row: existing } : { reason: "operation-mismatch" };
      for (const entry of entries) if (this.deps.sql.exec("SELECT nullifier FROM issuer_voucher_spends WHERE nullifier = ?", entry.nullifier).toArray().length) return { reason: "voucher-spent" };
      const raw = this.deps.sql.exec<{ revision: number; payload: string }>("SELECT revision, payload FROM issuer_orgs WHERE org_id = ?", input.orgId).toArray()[0];
      if (!raw) return { reason: "unknown-org" };
      const held = JSON.parse(raw.payload) as OrgAdmissionLedgerRow;
      if (held.genesisHash !== input.genesisHash || held.revision !== raw.revision) return { reason: "org-mismatch" };
      const now = this.deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return { reason: "clock-unavailable" };
      const credit = policy.credit(structuredClone(held), entries.length, now);
      if (!credit) return { reason: "credit-refused" };
      const next = credit.next;
      if (next.orgId !== held.orgId || next.genesisHash !== held.genesisHash || !Number.isSafeInteger(next.revision) || next.revision !== held.revision + 1 || !Number.isSafeInteger(next.rightsRevision) || next.rightsRevision <= held.rightsRevision || !Number.isSafeInteger(next.admissionEpoch) || next.admissionEpoch < held.admissionEpoch || !Number.isSafeInteger(next.activeUntil) || next.activeUntil <= now || next.frozen !== false || (next.seatLimit !== "unlimited" && (!Number.isSafeInteger(next.seatLimit) || next.seatLimit < 0)) || !/^[0-9a-f]{64}$/.test(next.rightsDigest) || next.rightsDigest === held.rightsDigest || JSON.stringify(next.head) !== JSON.stringify(held.head) || JSON.stringify(next.approval) !== JSON.stringify(held.approval) || typeof credit.result !== "string" || credit.result.length > 65536) throw new Error("invalid issuer credit policy result");
      for (const entry of entries) this.deps.sql.exec("INSERT INTO issuer_voucher_spends (nullifier, mint_key, operation_id) VALUES (?, ?, ?)", entry.nullifier, entry.voucher.k, input.operationId);
      this.write(next, { version: 1, kind: "org-redemption", state: next, operationId: input.operationId, requestDigest, spends: entries.map(e => ({ nullifier: e.nullifier, mintKey: e.voucher.k })), result: credit.result });
      this.deps.sql.exec("INSERT INTO issuer_redemptions (operation_id, request_digest, org_id, revision, result) VALUES (?, ?, ?, ?, ?)", input.operationId, requestDigest, input.orgId, next.revision, credit.result);
      return { row: { request_digest: requestDigest, org_id: input.orgId, revision: next.revision, result: credit.result } };
    });
    return committed.row ? release(committed.row) : { ok: false, reason: committed.reason ?? "credit-refused" };
  }

  async acknowledgeRecovery(orgId: string, revision: number): Promise<boolean> {
    const task = this.acknowledgements.then(() => this.acknowledgeThrough(orgId, revision));
    this.acknowledgements = task.catch(() => {});
    return task;
  }

  private async acknowledgeThrough(orgId: string, revision: number): Promise<boolean> {
    if (!this.deps.recoveryReady()) return false;
    const target = this.deps.sql.exec<{ sequence: number }>("SELECT sequence FROM issuer_journal WHERE org_id = ? AND revision = ?", orgId, revision).toArray()[0];
    if (!target) return false;
    const pending = this.deps.sql.exec<{ sequence: number; previous_digest: string; digest: string; payload: string }>("SELECT sequence, previous_digest, digest, payload FROM issuer_journal WHERE sequence <= ? AND acknowledged = 0 ORDER BY sequence", target.sequence).toArray();
    for (const row of pending) {
      if (!this.deps.recoveryReady() || !await this.deps.appendRecovery({ sequence: row.sequence, previousDigest: row.previous_digest, digest: row.digest, payload: row.payload })) return false;
      if (!this.deps.recoveryReady()) return false;
      this.deps.sql.exec("UPDATE issuer_journal SET acknowledged = 1 WHERE sequence = ? AND digest = ?", row.sequence, row.digest);
    }
    return this.deps.recoveryReady();
  }
}
