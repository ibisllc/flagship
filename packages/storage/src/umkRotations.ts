/**
 * `.com`'s staged UMK rotations and later secret deliveries (pq-suites.md §33.1-§33.3 R2; migration 0195, Q01 P27).
 * Rows hold what the control plane already verified; the authorization-state commit activates a staged rotation
 * (`AuthCommit.umk`), so its seals and the new head land in one transaction.
 */
import type { D1Database } from "./d1.js";
import type { InMemoryRecoveryRecordV4Storage } from "./recoveryRecordsV4.js";

export type UmkRotationState = "staged" | "committed" | "done";

export interface UmkRotationRow {
  accountId: string;
  migrationId: string;
  fromEpoch: number;
  toEpoch: number;
  stateHash: string;
  compromise: boolean;
  state: UmkRotationState;
  initiator: string;
  /** `[{ personId, umkSeal }]` for the new epoch. */
  sealsJson: string;
  /** `[UmkDelivery]`, one per other UMK holder. */
  deliveriesJson: string;
  createdAt: number;
  updatedAt: number;
}

export interface GrantDeliveryRow {
  accountId: string;
  credId: string;
  version: number;
  bodyJson: string;
  createdAt: number;
}

export interface UmkRotationStorage {
  /** Stages a rotation, replacing any other staged one for the same account (one rotation is staged at a time). */
  stage(row: UmkRotationRow): Promise<void>;
  get(accountId: string, migrationId: string): Promise<UmkRotationRow | undefined>;
  /** The staged rotation whose hop has `stateHash`, if any. */
  stagedFor(accountId: string, stateHash: string): Promise<UmkRotationRow | undefined>;
  /** The newest committed (not done) rotations of the account. */
  committed(accountId: string): Promise<UmkRotationRow[]>;
  markDone(accountId: string, migrationId: string, at: number): Promise<boolean>;
  putGrant(row: GrantDeliveryRow): Promise<void>;
  grants(accountId: string, credId: string): Promise<GrantDeliveryRow[]>;
  /** Drops what was kept for credentials that left the state (§33.1, P28 `dropRevoked`). */
  dropCredentials(accountId: string, credIds: readonly string[]): Promise<void>;
  deleteAccount(accountId: string): Promise<void>;
}

export class InMemoryUmkRotationStorage implements UmkRotationStorage {
  /** The record store the auth-state commit shares, so `markDone` drops the previous seals (§33.5); linked by it. */
  escrow?: InMemoryRecoveryRecordV4Storage;
  readonly rows = new Map<string, UmkRotationRow>();
  private readonly grantRows = new Map<string, GrantDeliveryRow>();
  private key = (a: string, m: string) => `${a}|${m}`;
  async stage(row: UmkRotationRow): Promise<void> {
    for (const [k, r] of this.rows) if (r.accountId === row.accountId && r.state === "staged") this.rows.delete(k);
    this.rows.set(this.key(row.accountId, row.migrationId), { ...row });
  }
  async get(accountId: string, migrationId: string): Promise<UmkRotationRow | undefined> {
    const r = this.rows.get(this.key(accountId, migrationId));
    return r ? { ...r } : undefined;
  }
  async stagedFor(accountId: string, stateHash: string): Promise<UmkRotationRow | undefined> {
    for (const r of this.rows.values()) if (r.accountId === accountId && r.state === "staged" && r.stateHash === stateHash) return { ...r };
    return undefined;
  }
  async committed(accountId: string): Promise<UmkRotationRow[]> {
    return [...this.rows.values()].filter((r) => r.accountId === accountId && r.state === "committed").sort((a, b) => b.toEpoch - a.toEpoch).map((r) => ({ ...r }));
  }
  /** Used by the in-memory auth-state commit (same transaction as the head). */
  commit(accountId: string, migrationId: string, at: number): boolean {
    const r = this.rows.get(this.key(accountId, migrationId));
    if (!r || r.state !== "staged") return false;
    r.state = "committed";
    r.updatedAt = at;
    return true;
  }
  async markDone(accountId: string, migrationId: string, at: number): Promise<boolean> {
    const r = this.rows.get(this.key(accountId, migrationId));
    if (!r || r.state !== "committed") return false;
    this.escrow?.dropPreviousSeal(accountId, r.fromEpoch);
    r.state = "done";
    r.deliveriesJson = "[]";
    r.updatedAt = at;
    return true;
  }
  async putGrant(row: GrantDeliveryRow): Promise<void> {
    this.grantRows.set(`${row.accountId}|${row.credId}|${row.version}`, { ...row });
  }
  async grants(accountId: string, credId: string): Promise<GrantDeliveryRow[]> {
    return [...this.grantRows.values()].filter((g) => g.accountId === accountId && g.credId === credId).sort((a, b) => a.version - b.version).map((g) => ({ ...g }));
  }
  async dropCredentials(accountId: string, credIds: readonly string[]): Promise<void> {
    for (const [k, g] of this.grantRows) if (g.accountId === accountId && credIds.includes(g.credId)) this.grantRows.delete(k);
  }
  async deleteAccount(accountId: string): Promise<void> {
    for (const [k, r] of this.rows) if (r.accountId === accountId) this.rows.delete(k);
    for (const [k, g] of this.grantRows) if (g.accountId === accountId) this.grantRows.delete(k);
  }
}

interface RotationDbRow {
  account_id: string;
  migration_id: string;
  from_epoch: number;
  to_epoch: number;
  state_hash: string;
  compromise: number;
  state: UmkRotationState;
  initiator: string;
  seals_json: string;
  deliveries_json: string;
  created_at: number;
  updated_at: number;
}
const COLS = "account_id, migration_id, from_epoch, to_epoch, state_hash, compromise, state, initiator, seals_json, deliveries_json, created_at, updated_at";
const fromDb = (r: RotationDbRow): UmkRotationRow => ({
  accountId: r.account_id,
  migrationId: r.migration_id,
  fromEpoch: r.from_epoch,
  toEpoch: r.to_epoch,
  stateHash: r.state_hash,
  compromise: r.compromise === 1,
  state: r.state,
  initiator: r.initiator,
  sealsJson: r.seals_json,
  deliveriesJson: r.deliveries_json,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

export class D1UmkRotationStorage implements UmkRotationStorage {
  constructor(private readonly db: D1Database) {}
  async stage(row: UmkRotationRow): Promise<void> {
    await this.db.batch([
      this.db.prepare("DELETE FROM umk_rotations WHERE account_id = ?1 AND state = 'staged'").bind(row.accountId),
      this.db
        .prepare(`INSERT INTO umk_rotations (${COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`)
        .bind(row.accountId, row.migrationId, row.fromEpoch, row.toEpoch, row.stateHash, row.compromise ? 1 : 0, row.state, row.initiator, row.sealsJson, row.deliveriesJson, row.createdAt, row.updatedAt),
    ]);
  }
  async get(accountId: string, migrationId: string): Promise<UmkRotationRow | undefined> {
    const r = await this.db.prepare(`SELECT ${COLS} FROM umk_rotations WHERE account_id = ?1 AND migration_id = ?2`).bind(accountId, migrationId).first<RotationDbRow>();
    return r ? fromDb(r) : undefined;
  }
  async stagedFor(accountId: string, stateHash: string): Promise<UmkRotationRow | undefined> {
    const r = await this.db
      .prepare(`SELECT ${COLS} FROM umk_rotations WHERE account_id = ?1 AND state = 'staged' AND state_hash = ?2`)
      .bind(accountId, stateHash)
      .first<RotationDbRow>();
    return r ? fromDb(r) : undefined;
  }
  async committed(accountId: string): Promise<UmkRotationRow[]> {
    const r = await this.db.prepare(`SELECT ${COLS} FROM umk_rotations WHERE account_id = ?1 AND state = 'committed' ORDER BY to_epoch DESC`).bind(accountId).all<RotationDbRow>();
    return (r.results ?? []).map(fromDb);
  }
  async markDone(accountId: string, migrationId: string, at: number): Promise<boolean> {
    // §33.5: in the same batch, every person of the account drops the seal for the epoch this rotation left.
    const [, r] = await this.db.batch([
      this.db
        .prepare(
          `UPDATE recovery_escrow_v4 SET prev_umk_seals = (
             SELECT json_group_array(json(value)) FROM json_each(recovery_escrow_v4.prev_umk_seals)
             WHERE json_extract(value, '$.umkEpoch') != (SELECT from_epoch FROM umk_rotations WHERE account_id = ?1 AND migration_id = ?2))
           WHERE account_id = ?1 AND prev_umk_seals IS NOT NULL AND prev_umk_seals != '[]'
             AND EXISTS (SELECT 1 FROM umk_rotations WHERE account_id = ?1 AND migration_id = ?2 AND state = 'committed')`,
        )
        .bind(accountId, migrationId),
      this.db
        .prepare("UPDATE umk_rotations SET state = 'done', deliveries_json = '[]', updated_at = ?3 WHERE account_id = ?1 AND migration_id = ?2 AND state = 'committed'")
        .bind(accountId, migrationId, at),
    ]);
    return (r?.meta?.changes ?? 0) > 0;
  }
  async putGrant(row: GrantDeliveryRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO grant_deliveries (account_id, cred_id, version, body_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (account_id, cred_id, version) DO UPDATE SET body_json = excluded.body_json, created_at = excluded.created_at`,
      )
      .bind(row.accountId, row.credId, row.version, row.bodyJson, row.createdAt)
      .run();
  }
  async grants(accountId: string, credId: string): Promise<GrantDeliveryRow[]> {
    const r = await this.db
      .prepare("SELECT account_id, cred_id, version, body_json, created_at FROM grant_deliveries WHERE account_id = ?1 AND cred_id = ?2 ORDER BY version")
      .bind(accountId, credId)
      .all<{ account_id: string; cred_id: string; version: number; body_json: string; created_at: number }>();
    return (r.results ?? []).map((x) => ({ accountId: x.account_id, credId: x.cred_id, version: x.version, bodyJson: x.body_json, createdAt: x.created_at }));
  }
  async dropCredentials(accountId: string, credIds: readonly string[]): Promise<void> {
    if (credIds.length === 0) return;
    await this.db.batch(credIds.map((c) => this.db.prepare("DELETE FROM grant_deliveries WHERE account_id = ?1 AND cred_id = ?2").bind(accountId, c)));
  }
  async deleteAccount(accountId: string): Promise<void> {
    await this.db.batch([
      this.db.prepare("DELETE FROM umk_rotations WHERE account_id = ?1").bind(accountId),
      this.db.prepare("DELETE FROM grant_deliveries WHERE account_id = ?1").bind(accountId),
    ]);
  }
}
