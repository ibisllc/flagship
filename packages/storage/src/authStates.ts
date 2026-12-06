/**
 * `.com`'s copy of each account's authorization state (pq-suites.md §28, §30.2, §32.3; migration 0185, Q01 P04).
 * Rows hold what the control plane already verified: this layer checks nothing but its own write guards (one row per
 * version, a version only on top of the head, one accountId per name).
 */
import type { D1Database, D1PreparedStatement } from "./d1.js";
import type { InMemoryRecoveryRecordV4Storage } from "./recoveryRecordsV4.js";
import type { InMemoryUmkRotationStorage } from "./umkRotations.js";

export interface AuthStateRow {
  accountId: string;
  version: number;
  stateHash: string;
  transition: string;
  hopJson: string;
  acceptedAt: number;
}

export type RecoveryPendingRowState = "pending" | "cancelled" | "effective" | "void";

export interface RecoveryPendingRow {
  accountId: string;
  proposalHash: string;
  baseVersion: number;
  baseHash: string;
  hopJson: string;
  firstSeenAt: number;
  /** `hop.body.issuedAt + delay` (§32.3): a cancel must be signed before it. */
  cancelBy: number;
  effectAt: number;
  state: RecoveryPendingRowState;
  /** The honoured §32.6 cancel (factor-proved, not a command), kept so boxes can verify and replay it. */
  cancelJson: string | null;
  /** That cancel's `issuedAt`. */
  cancelledAt: number | null;
  updatedAt: number;
  /** The receipt-key-signed `cancelled` decision (§32.3, P46); absent before a cancel or without a receipt key. */
  decisionJson?: string | null;
}

/** One entry of `.com`'s append-only recovery history (§32.3 R2): a proposal, a cancel or a decision, as kept. */
export interface RecoveryHistoryRow {
  accountId: string;
  proposalHash: string;
  kind: "proposal" | "cancel" | "decision";
  entryJson: string;
  at: number;
}

/** A spent rp3 factor grant (§32.2 R2): single use, bound to the action it proved. */
export interface FactorGrantUse {
  grantId: string;
  accountId: string;
  personId: string;
  /** The proposalHash (start, cancel) or the retire hop's stateHash (standalone retire) it proved. */
  boundTo: string;
  usedAt: number;
  expiresAt: number;
}

/**
 * One authorization-state transaction (§28.11, §32.1, §32.3 R2): everything in it commits together or not at all.
 * It commits only while its preconditions hold: the head is `state.row.version − 1` with hash `state.prevHash`, the
 * pending recovery is `pending.expect` (null: none pending), the grant was never spent and each record v4 to activate
 * is held.
 */
export interface AuthCommit {
  accountId: string;
  /** A new head with the records it introduces (`prevHash` null for a genesis). */
  state?: { row: AuthStateRow; prevHash: string | null; records: ReadonlyArray<{ recordHash: string; recordJson: string }> };
  /** The recovery record after this transaction. */
  pending?: { expect: string | null; row: RecoveryPendingRow };
  history?: ReadonlyArray<RecoveryHistoryRow>;
  grant?: FactorGrantUse;
  /** Recovery records v4: the persons whose rows go (retired factors), the rows that become active. */
  escrow?: { retire: readonly string[]; activate: ReadonlyArray<{ personId: string; escrowDigest: string }>; at: number };
  /**
   * §33.2 step 3: the staged rotation `migrationId` (whose hop is this commit's head) becomes committed and each listed
   * person's active recovery row takes the new epoch's UMK seal, in this transaction. Precondition: the rotation is
   * staged for exactly this head.
   */
  umk?: { migrationId: string; stateHash: string; toEpoch: number; seals: ReadonlyArray<{ personId: string; umkSeal: string }>; at: number };
}

export interface UnlockWrapRow {
  serverId: string;
  credId: string;
  accountId: string;
  authVersion: number;
  shareGen: number;
  wrapJson: string;
  updatedAt: number;
}

export interface AuthStateStorage {
  /** Records `username` ↔ `accountId`; false when either is already taken. */
  bindAccount(accountId: string, username: string, at: number): Promise<boolean>;
  accountIdFor(username: string): Promise<string | undefined>;
  usernameFor(accountId: string): Promise<string | undefined>;
  /** Moves the name (an account rename); the id never changes. */
  renameAccount(accountId: string, username: string): Promise<boolean>;

  head(accountId: string): Promise<AuthStateRow | undefined>;
  /** The head of the account `username` is bound to, in one read (the read-token check on every gated request). */
  headForName(username: string): Promise<AuthStateRow | undefined>;
  /** Drops the account's binding, chain, records, pending recovery, history, spent grants and unlock wraps (account deletion). */
  deleteAccount(accountId: string): Promise<void>;
  /** Hops with `version > after`, ascending. */
  hopsAfter(accountId: string, after: number): Promise<AuthStateRow[]>;
  stateAt(accountId: string, version: number): Promise<AuthStateRow | undefined>;
  /**
   * Appends `row` as the new head with the records it introduced. False when the head is not `row.version - 1`
   * (a concurrent writer won, or the version is already held).
   */
  appendState(row: AuthStateRow, records: ReadonlyArray<{ recordHash: string; recordJson: string }>): Promise<boolean>;
  /** Runs one transaction; false (and nothing written) when a precondition failed. */
  commit(c: AuthCommit): Promise<boolean>;
  records(accountId: string): Promise<Map<string, string>>;

  /** The account's recovery history, oldest first. */
  recoveryHistory(accountId: string): Promise<RecoveryHistoryRow[]>;
  /** Whether a factor grant was spent. */
  grantUsed(grantId: string): Promise<boolean>;
  /** Forgets spent grants that expired before `now` (they are refused by expiry first). */
  sweepGrants(now: number): Promise<number>;

  recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined>;
  putRecoveryPending(row: RecoveryPendingRow): Promise<void>;
  /**
   * The recovery tick's one read: pending records whose delay ran out at `now`, plus those still in their delay whose
   * last reminder (or start) is at least `everyMs` before `now` (§32.3), soonest effect first.
   */
  recoveryTickRows(now: number, everyMs: number, limit: number): Promise<RecoveryPendingRow[]>;
  /** Claims the reminder of that pending record at `now`; false when another tick already took it or it is no longer pending. */
  markRecoveryReminded(accountId: string, proposalHash: string, now: number, everyMs: number): Promise<boolean>;

  putUnlockWrap(row: UnlockWrapRow): Promise<void>;
  unlockWrap(serverId: string, credId: string): Promise<UnlockWrapRow | undefined>;
  deleteUnlockWrapsBelow(serverId: string, authVersion: number): Promise<number>;
  /** The newest (authVersion, shareGen) held for a server, if any. */
  unlockWrapHead(serverId: string): Promise<{ authVersion: number; shareGen: number } | undefined>;
  /** Replaces every wrap held for `serverId` with `rows` (a deposit is the whole set, §30.2). */
  replaceUnlockWraps(serverId: string, rows: UnlockWrapRow[]): Promise<void>;
}

export class InMemoryAuthStateStorage implements AuthStateStorage {
  /** `escrow`: the recovery-record store a commit retires and activates rows in (the D1 store shares the database). */
  constructor(
    private readonly escrow?: InMemoryRecoveryRecordV4Storage,
    private readonly umk?: InMemoryUmkRotationStorage,
  ) {
    // The rotation store's `done` drops the previous seals in the same record store (§33.5).
    if (umk && escrow) umk.escrow ??= escrow;
  }
  private readonly history: RecoveryHistoryRow[] = [];
  private readonly grants = new Map<string, FactorGrantUse>();
  private readonly ids = new Map<string, string>();
  private readonly names = new Map<string, string>();
  private readonly states = new Map<string, AuthStateRow[]>();
  private readonly recs = new Map<string, Map<string, string>>();
  private readonly pending = new Map<string, RecoveryPendingRow>();
  /** `accountId|proposalHash` → when its last reminder went. */
  private readonly reminded = new Map<string, number>();
  private readonly wraps = new Map<string, UnlockWrapRow>();

  async bindAccount(accountId: string, username: string, _at: number): Promise<boolean> {
    if (this.ids.has(accountId) || this.names.has(username)) return false;
    this.ids.set(accountId, username);
    this.names.set(username, accountId);
    return true;
  }
  async accountIdFor(username: string): Promise<string | undefined> {
    return this.names.get(username);
  }
  async usernameFor(accountId: string): Promise<string | undefined> {
    return this.ids.get(accountId);
  }
  async renameAccount(accountId: string, username: string): Promise<boolean> {
    const old = this.ids.get(accountId);
    if (old === undefined || (this.names.has(username) && this.names.get(username) !== accountId)) return false;
    this.names.delete(old);
    this.names.set(username, accountId);
    this.ids.set(accountId, username);
    return true;
  }
  async headForName(username: string): Promise<AuthStateRow | undefined> {
    const id = this.names.get(username);
    return id ? await this.head(id) : undefined;
  }
  async deleteAccount(accountId: string): Promise<void> {
    const name = this.ids.get(accountId);
    if (name !== undefined) this.names.delete(name);
    this.ids.delete(accountId);
    this.states.delete(accountId);
    this.recs.delete(accountId);
    this.pending.delete(accountId);
    for (let i = this.history.length - 1; i >= 0; i--) if (this.history[i]!.accountId === accountId) this.history.splice(i, 1);
    for (const [k, g] of this.grants) if (g.accountId === accountId) this.grants.delete(k);
    for (const [k, w] of this.wraps) if (w.accountId === accountId) this.wraps.delete(k);
  }
  async head(accountId: string): Promise<AuthStateRow | undefined> {
    const l = this.states.get(accountId);
    const top = l?.[l.length - 1];
    return top ? { ...top } : undefined;
  }
  async hopsAfter(accountId: string, after: number): Promise<AuthStateRow[]> {
    return (this.states.get(accountId) ?? []).filter((r) => r.version > after).map((r) => ({ ...r }));
  }
  async stateAt(accountId: string, version: number): Promise<AuthStateRow | undefined> {
    const r = (this.states.get(accountId) ?? []).find((x) => x.version === version);
    return r ? { ...r } : undefined;
  }
  async appendState(row: AuthStateRow, records: ReadonlyArray<{ recordHash: string; recordJson: string }>): Promise<boolean> {
    const l = this.states.get(row.accountId) ?? [];
    const top = l[l.length - 1]?.version ?? 0;
    if (row.version !== top + 1) return false;
    l.push({ ...row });
    this.states.set(row.accountId, l);
    const m = this.recs.get(row.accountId) ?? new Map<string, string>();
    for (const r of records) if (!m.has(r.recordHash)) m.set(r.recordHash, r.recordJson);
    this.recs.set(row.accountId, m);
    return true;
  }
  async commit(c: AuthCommit): Promise<boolean> {
    if (c.state) {
      const head = await this.head(c.accountId);
      if ((head?.version ?? 0) !== c.state.row.version - 1 || (head?.stateHash ?? null) !== c.state.prevHash) return false;
    }
    if (c.pending) {
      const cur = this.pending.get(c.accountId);
      if ((cur?.state === "pending" ? cur.proposalHash : null) !== c.pending.expect) return false;
    }
    if (c.grant && this.grants.has(c.grant.grantId)) return false;
    if (c.escrow && !this.escrow) throw new Error("InMemoryAuthStateStorage: a commit with escrow writes needs the record store it shares");
    if (c.escrow && this.escrow) {
      for (const a of c.escrow.activate) if (!(await this.escrow.get(c.accountId, a.personId, a.escrowDigest))) return false;
    }
    if (c.umk && !this.umk) throw new Error("InMemoryAuthStateStorage: a commit with a UMK rotation needs the rotation store it shares");
    if (c.umk && this.umk) {
      const staged = await this.umk.get(c.accountId, c.umk.migrationId);
      if (!staged || staged.state !== "staged" || staged.stateHash !== c.umk.stateHash) return false;
    }
    if (c.state && !(await this.appendState(c.state.row, c.state.records))) return false;
    if (c.umk && this.umk) {
      this.umk.commit(c.accountId, c.umk.migrationId, c.umk.at);
      for (const x of c.umk.seals) this.escrow?.setActiveSeal(c.accountId, x.personId, x.umkSeal, c.umk.toEpoch, c.umk.at);
    }
    if (c.pending) this.pending.set(c.accountId, { ...c.pending.row });
    for (const h of c.history ?? []) this.history.push({ ...h });
    if (c.grant) this.grants.set(c.grant.grantId, { ...c.grant });
    if (c.escrow && this.escrow) {
      for (const p of c.escrow.retire) await this.escrow.deletePerson(c.accountId, p);
      for (const a of c.escrow.activate) await this.escrow.activate(c.accountId, a.personId, a.escrowDigest, c.escrow.at);
    }
    return true;
  }
  async records(accountId: string): Promise<Map<string, string>> {
    return new Map(this.recs.get(accountId) ?? []);
  }
  async recoveryHistory(accountId: string): Promise<RecoveryHistoryRow[]> {
    return this.history.filter((h) => h.accountId === accountId).map((h) => ({ ...h }));
  }
  async grantUsed(grantId: string): Promise<boolean> {
    return this.grants.has(grantId);
  }
  async sweepGrants(now: number): Promise<number> {
    let n = 0;
    for (const [k, g] of this.grants) {
      if (g.expiresAt < now) {
        this.grants.delete(k);
        n++;
      }
    }
    return n;
  }
  async recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined> {
    const r = this.pending.get(accountId);
    return r ? { ...r } : undefined;
  }
  async putRecoveryPending(row: RecoveryPendingRow): Promise<void> {
    this.pending.set(row.accountId, { ...row });
  }
  private remindable(r: RecoveryPendingRow, now: number, everyMs: number): boolean {
    const last = this.reminded.get(`${r.accountId}|${r.proposalHash}`) ?? r.firstSeenAt;
    return r.state === "pending" && r.effectAt > now && last <= now - everyMs;
  }
  async recoveryTickRows(now: number, everyMs: number, limit: number): Promise<RecoveryPendingRow[]> {
    return [...this.pending.values()]
      .filter((r) => (r.state === "pending" && r.effectAt <= now) || this.remindable(r, now, everyMs))
      .sort((a, b) => a.effectAt - b.effectAt)
      .slice(0, limit)
      .map((r) => ({ ...r }));
  }
  async markRecoveryReminded(accountId: string, proposalHash: string, now: number, everyMs: number): Promise<boolean> {
    const r = this.pending.get(accountId);
    if (!r || r.proposalHash !== proposalHash || !this.remindable(r, now, everyMs)) return false;
    this.reminded.set(`${accountId}|${proposalHash}`, now);
    return true;
  }
  async putUnlockWrap(row: UnlockWrapRow): Promise<void> {
    this.wraps.set(`${row.serverId}|${row.credId}`, { ...row });
  }
  async unlockWrap(serverId: string, credId: string): Promise<UnlockWrapRow | undefined> {
    const r = this.wraps.get(`${serverId}|${credId}`);
    return r ? { ...r } : undefined;
  }
  async unlockWrapHead(serverId: string): Promise<{ authVersion: number; shareGen: number } | undefined> {
    let best: { authVersion: number; shareGen: number } | undefined;
    for (const r of this.wraps.values()) {
      if (r.serverId !== serverId) continue;
      if (!best || r.authVersion > best.authVersion || (r.authVersion === best.authVersion && r.shareGen > best.shareGen)) best = { authVersion: r.authVersion, shareGen: r.shareGen };
    }
    return best;
  }
  async replaceUnlockWraps(serverId: string, rows: UnlockWrapRow[]): Promise<void> {
    for (const [k, r] of this.wraps) if (r.serverId === serverId) this.wraps.delete(k);
    for (const r of rows) this.wraps.set(`${r.serverId}|${r.credId}`, { ...r });
  }
  async deleteUnlockWrapsBelow(serverId: string, authVersion: number): Promise<number> {
    let n = 0;
    for (const [k, r] of this.wraps) {
      if (r.serverId === serverId && r.authVersion < authVersion) {
        this.wraps.delete(k);
        n++;
      }
    }
    return n;
  }
}

interface StateDbRow {
  account_id: string;
  version: number;
  state_hash: string;
  transition: string;
  hop_json: string;
  accepted_at: number;
}
const stateRow = (r: StateDbRow): AuthStateRow => ({
  accountId: r.account_id,
  version: r.version,
  stateHash: r.state_hash,
  transition: r.transition,
  hopJson: r.hop_json,
  acceptedAt: r.accepted_at,
});

interface PendingDbRow {
  account_id: string;
  proposal_hash: string;
  base_version: number;
  base_hash: string;
  hop_json: string;
  first_seen_at: number;
  cancel_by: number;
  effect_at: number;
  state: RecoveryPendingRowState;
  cancel_json: string | null;
  decision_json: string | null;
  cancelled_at: number | null;
  updated_at: number;
}
const pendingRow = (r: PendingDbRow): RecoveryPendingRow => ({
  accountId: r.account_id,
  proposalHash: r.proposal_hash,
  baseVersion: r.base_version,
  baseHash: r.base_hash,
  hopJson: r.hop_json,
  firstSeenAt: r.first_seen_at,
  cancelBy: r.cancel_by,
  effectAt: r.effect_at,
  state: r.state,
  cancelJson: r.cancel_json,
  decisionJson: r.decision_json,
  cancelledAt: r.cancelled_at,
  updatedAt: r.updated_at,
});

interface WrapDbRow {
  server_id: string;
  cred_id: string;
  account_id: string;
  auth_version: number;
  share_gen: number;
  wrap_json: string;
  updated_at: number;
}

const STATE_COLS = "account_id, version, state_hash, transition, hop_json, accepted_at";
const PENDING_COLS =
  "account_id, proposal_hash, base_version, base_hash, hop_json, first_seen_at, cancel_by, effect_at, state, cancel_json, cancelled_at, updated_at, decision_json";

export class D1AuthStateStorage implements AuthStateStorage {
  constructor(private readonly db: D1Database) {}

  async bindAccount(accountId: string, username: string, at: number): Promise<boolean> {
    const r = await this.db
      .prepare("INSERT INTO account_ids (account_id, username, created_at) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING")
      .bind(accountId, username, at)
      .run();
    return (r.meta?.changes ?? 0) === 1;
  }
  async accountIdFor(username: string): Promise<string | undefined> {
    const r = await this.db.prepare("SELECT account_id FROM account_ids WHERE username = ?1").bind(username).first<{ account_id: string }>();
    return r?.account_id;
  }
  async usernameFor(accountId: string): Promise<string | undefined> {
    const r = await this.db.prepare("SELECT username FROM account_ids WHERE account_id = ?1").bind(accountId).first<{ username: string }>();
    return r?.username;
  }
  async renameAccount(accountId: string, username: string): Promise<boolean> {
    try {
      const r = await this.db.prepare("UPDATE account_ids SET username = ?2 WHERE account_id = ?1").bind(accountId, username).run();
      return (r.meta?.changes ?? 0) === 1;
    } catch {
      return false;
    }
  }
  async headForName(username: string): Promise<AuthStateRow | undefined> {
    const r = await this.db
      .prepare(
        `SELECT s.account_id, s.version, s.state_hash, s.transition, s.hop_json, s.accepted_at FROM auth_state s
         JOIN account_ids a ON a.account_id = s.account_id WHERE a.username = ?1 ORDER BY s.version DESC LIMIT 1`,
      )
      .bind(username)
      .first<StateDbRow>();
    return r ? stateRow(r) : undefined;
  }
  async deleteAccount(accountId: string): Promise<void> {
    await this.db.batch(
      ["auth_state", "auth_records", "recovery_pending", "recovery_history", "recovery_grants_used", "unlock_wraps", "account_profiles_v3", "credential_labels", "umk_rotations", "grant_deliveries", "account_ids"].map((t) =>
        this.db.prepare(`DELETE FROM ${t} WHERE account_id = ?1`).bind(accountId),
      ),
    );
  }
  async head(accountId: string): Promise<AuthStateRow | undefined> {
    const r = await this.db
      .prepare(`SELECT ${STATE_COLS} FROM auth_state WHERE account_id = ?1 ORDER BY version DESC LIMIT 1`)
      .bind(accountId)
      .first<StateDbRow>();
    return r ? stateRow(r) : undefined;
  }
  async hopsAfter(accountId: string, after: number): Promise<AuthStateRow[]> {
    const r = await this.db
      .prepare(`SELECT ${STATE_COLS} FROM auth_state WHERE account_id = ?1 AND version > ?2 ORDER BY version ASC`)
      .bind(accountId, after)
      .all<StateDbRow>();
    return (r.results ?? []).map(stateRow);
  }
  async stateAt(accountId: string, version: number): Promise<AuthStateRow | undefined> {
    const r = await this.db
      .prepare(`SELECT ${STATE_COLS} FROM auth_state WHERE account_id = ?1 AND version = ?2`)
      .bind(accountId, version)
      .first<StateDbRow>();
    return r ? stateRow(r) : undefined;
  }
  async appendState(row: AuthStateRow, records: ReadonlyArray<{ recordHash: string; recordJson: string }>): Promise<boolean> {
    // The state row lands only on top of the current head (version − 1, or nothing for a genesis), so two writers
    // that verified against the same head cannot both append. The records go first in the same batch (a record
    // already held is ignored), so a head is never stored without the records it names.
    const recs = records.map((r) =>
      this.db
        .prepare("INSERT INTO auth_records (account_id, record_hash, record_json) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING")
        .bind(row.accountId, r.recordHash, r.recordJson),
    );
    const insert = this.db
      .prepare(
        `INSERT INTO auth_state (${STATE_COLS})
         SELECT ?1, ?2, ?3, ?4, ?5, ?6
         WHERE COALESCE((SELECT MAX(version) FROM auth_state WHERE account_id = ?1), 0) = ?2 - 1`,
      )
      .bind(row.accountId, row.version, row.stateHash, row.transition, row.hopJson, row.acceptedAt);
    try {
      const res = await this.db.batch([...recs, insert]);
      return (res[res.length - 1]?.meta?.changes ?? 0) === 1;
    } catch {
      return false;
    }
  }
  async records(accountId: string): Promise<Map<string, string>> {
    const r = await this.db
      .prepare("SELECT record_hash, record_json FROM auth_records WHERE account_id = ?1")
      .bind(accountId)
      .all<{ record_hash: string; record_json: string }>();
    return new Map((r.results ?? []).map((x) => [x.record_hash, x.record_json]));
  }
  async recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined> {
    const r = await this.db.prepare(`SELECT ${PENDING_COLS} FROM recovery_pending WHERE account_id = ?1`).bind(accountId).first<PendingDbRow>();
    return r ? pendingRow(r) : undefined;
  }
  async putRecoveryPending(row: RecoveryPendingRow): Promise<void> {
    await this.pendingUpsert(row).run();
  }
  private pendingUpsert(row: RecoveryPendingRow): D1PreparedStatement {
    return this.db
      .prepare(
        `INSERT INTO recovery_pending (${PENDING_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT (account_id) DO UPDATE SET proposal_hash = excluded.proposal_hash, base_version = excluded.base_version,
           base_hash = excluded.base_hash, hop_json = excluded.hop_json, first_seen_at = excluded.first_seen_at,
           cancel_by = excluded.cancel_by, effect_at = excluded.effect_at, state = excluded.state,
           cancel_json = excluded.cancel_json, cancelled_at = excluded.cancelled_at, updated_at = excluded.updated_at,
           decision_json = excluded.decision_json,
           reminded_at = CASE WHEN recovery_pending.proposal_hash = excluded.proposal_hash THEN recovery_pending.reminded_at ELSE NULL END`,
      )
      .bind(
        row.accountId, row.proposalHash, row.baseVersion, row.baseHash, row.hopJson, row.firstSeenAt, row.cancelBy, row.effectAt,
        row.state, row.cancelJson, row.cancelledAt, row.updatedAt, row.decisionJson ?? null,
      );
  }
  async commit(c: AuthCommit): Promise<boolean> {
    const db = this.db;
    // The preconditions, as one guard row whose insert fails (NOT NULL) unless all hold; the batch then rolls back.
    const conds: string[] = [];
    const args: unknown[] = [c.accountId];
    const arg = (v: unknown): string => {
      args.push(v);
      return `?${args.length}`;
    };
    if (c.state) {
      conds.push(`COALESCE((SELECT MAX(version) FROM auth_state WHERE account_id = ?1), 0) = ${arg(c.state.row.version - 1)}`);
      conds.push(`(SELECT state_hash FROM auth_state WHERE account_id = ?1 ORDER BY version DESC LIMIT 1) IS ${arg(c.state.prevHash)}`);
    }
    if (c.pending) {
      conds.push(
        c.pending.expect === null
          ? "NOT EXISTS (SELECT 1 FROM recovery_pending WHERE account_id = ?1 AND state = 'pending')"
          : `EXISTS (SELECT 1 FROM recovery_pending WHERE account_id = ?1 AND state = 'pending' AND proposal_hash = ${arg(c.pending.expect)})`,
      );
    }
    for (const a of c.escrow?.activate ?? []) {
      conds.push(`EXISTS (SELECT 1 FROM recovery_escrow_v4 WHERE account_id = ?1 AND person_id = ${arg(a.personId)} AND escrow_digest = ${arg(a.escrowDigest)})`);
    }
    if (c.umk) {
      conds.push(
        `EXISTS (SELECT 1 FROM umk_rotations WHERE account_id = ?1 AND migration_id = ${arg(c.umk.migrationId)} AND state = 'staged' AND state_hash = ${arg(c.umk.stateHash)})`,
      );
    }
    const stmts: D1PreparedStatement[] = [];
    if (conds.length) {
      stmts.push(db.prepare(`INSERT INTO auth_commit_guard (ok) SELECT CASE WHEN ${conds.join(" AND ")} THEN 1 ELSE NULL END`).bind(...args));
      stmts.push(db.prepare("DELETE FROM auth_commit_guard"));
    }
    if (c.state) {
      const row = c.state.row;
      for (const r of c.state.records) {
        stmts.push(
          db
            .prepare("INSERT INTO auth_records (account_id, record_hash, record_json) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING")
            .bind(row.accountId, r.recordHash, r.recordJson),
        );
      }
      stmts.push(
        db
          .prepare(`INSERT INTO auth_state (${STATE_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`)
          .bind(row.accountId, row.version, row.stateHash, row.transition, row.hopJson, row.acceptedAt),
      );
    }
    if (c.pending) stmts.push(this.pendingUpsert(c.pending.row));
    for (const h of c.history ?? []) {
      stmts.push(
        db
          .prepare("INSERT INTO recovery_history (account_id, proposal_hash, kind, entry_json, at) VALUES (?1, ?2, ?3, ?4, ?5)")
          .bind(h.accountId, h.proposalHash, h.kind, h.entryJson, h.at),
      );
    }
    if (c.grant) {
      const g = c.grant;
      // A grant spent before: the primary key refuses it, and the batch with it.
      stmts.push(
        db
          .prepare("INSERT INTO recovery_grants_used (grant_id, account_id, person_id, bound_to, used_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
          .bind(g.grantId, g.accountId, g.personId, g.boundTo, g.usedAt, g.expiresAt),
      );
    }
    if (c.escrow) {
      for (const p of c.escrow.retire) {
        stmts.push(db.prepare("DELETE FROM recovery_escrow_v4 WHERE account_id = ?1 AND person_id = ?2").bind(c.accountId, p));
      }
      for (const a of c.escrow.activate) {
        stmts.push(
          db
            .prepare("DELETE FROM recovery_escrow_v4 WHERE account_id = ?1 AND person_id = ?2 AND escrow_digest != ?3")
            .bind(c.accountId, a.personId, a.escrowDigest),
          db
            .prepare("UPDATE recovery_escrow_v4 SET state = 'active', updated_at = ?4 WHERE account_id = ?1 AND person_id = ?2 AND escrow_digest = ?3")
            .bind(c.accountId, a.personId, a.escrowDigest, c.escrow.at),
        );
      }
    }
    if (c.umk) {
      for (const x of c.umk.seals) {
        stmts.push(
          db
            .prepare(
              // §33.5: the replaced seal stays readable until the rotation is done (every expression reads the old row).
              `UPDATE recovery_escrow_v4 SET
                 prev_umk_seals = json_insert(COALESCE(prev_umk_seals, '[]'), '$[#]', json_object('umkEpoch', umk_epoch, 'umkSeal', umk_seal)),
                 umk_seal = ?3, umk_epoch = ?4, updated_at = ?5
               WHERE account_id = ?1 AND person_id = ?2 AND state = 'active' AND umk_epoch != ?4`,
            )
            .bind(c.accountId, x.personId, x.umkSeal, c.umk.toEpoch, c.umk.at),
        );
      }
      stmts.push(
        db.prepare("UPDATE umk_rotations SET state = 'committed', updated_at = ?3 WHERE account_id = ?1 AND migration_id = ?2").bind(c.accountId, c.umk.migrationId, c.umk.at),
      );
    }
    if (stmts.length === 0) return true;
    try {
      await db.batch(stmts);
      return true;
    } catch {
      return false;
    }
  }
  async recoveryHistory(accountId: string): Promise<RecoveryHistoryRow[]> {
    const r = await this.db
      .prepare("SELECT account_id, proposal_hash, kind, entry_json, at FROM recovery_history WHERE account_id = ?1 ORDER BY seq ASC")
      .bind(accountId)
      .all<{ account_id: string; proposal_hash: string; kind: RecoveryHistoryRow["kind"]; entry_json: string; at: number }>();
    return (r.results ?? []).map((x) => ({ accountId: x.account_id, proposalHash: x.proposal_hash, kind: x.kind, entryJson: x.entry_json, at: x.at }));
  }
  async grantUsed(grantId: string): Promise<boolean> {
    return !!(await this.db.prepare("SELECT 1 AS x FROM recovery_grants_used WHERE grant_id = ?1").bind(grantId).first<{ x: number }>());
  }
  async sweepGrants(now: number): Promise<number> {
    const r = await this.db.prepare("DELETE FROM recovery_grants_used WHERE expires_at < ?1").bind(now).run();
    return r.meta?.changes ?? 0;
  }
  async recoveryTickRows(now: number, everyMs: number, limit: number): Promise<RecoveryPendingRow[]> {
    const r = await this.db
      .prepare(
        `SELECT ${PENDING_COLS} FROM recovery_pending
         WHERE state = 'pending' AND (effect_at <= ?1 OR COALESCE(reminded_at, first_seen_at) <= ?1 - ?2)
         ORDER BY effect_at LIMIT ?3`,
      )
      .bind(now, everyMs, limit)
      .all<PendingDbRow>();
    return (r.results ?? []).map(pendingRow);
  }
  async markRecoveryReminded(accountId: string, proposalHash: string, now: number, everyMs: number): Promise<boolean> {
    const r = await this.db
      .prepare(
        `UPDATE recovery_pending SET reminded_at = ?3
         WHERE account_id = ?1 AND proposal_hash = ?2 AND state = 'pending' AND effect_at > ?3
           AND COALESCE(reminded_at, first_seen_at) <= ?3 - ?4`,
      )
      .bind(accountId, proposalHash, now, everyMs)
      .run();
    return (r.meta?.changes ?? 0) > 0;
  }
  async putUnlockWrap(row: UnlockWrapRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO unlock_wraps (server_id, cred_id, account_id, auth_version, share_gen, wrap_json, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (server_id, cred_id) DO UPDATE SET account_id = excluded.account_id, auth_version = excluded.auth_version,
           share_gen = excluded.share_gen, wrap_json = excluded.wrap_json, updated_at = excluded.updated_at`,
      )
      .bind(row.serverId, row.credId, row.accountId, row.authVersion, row.shareGen, row.wrapJson, row.updatedAt)
      .run();
  }
  async unlockWrap(serverId: string, credId: string): Promise<UnlockWrapRow | undefined> {
    const r = await this.db
      .prepare("SELECT server_id, cred_id, account_id, auth_version, share_gen, wrap_json, updated_at FROM unlock_wraps WHERE server_id = ?1 AND cred_id = ?2")
      .bind(serverId, credId)
      .first<WrapDbRow>();
    return r
      ? {
          serverId: r.server_id,
          credId: r.cred_id,
          accountId: r.account_id,
          authVersion: r.auth_version,
          shareGen: r.share_gen,
          wrapJson: r.wrap_json,
          updatedAt: r.updated_at,
        }
      : undefined;
  }
  async unlockWrapHead(serverId: string): Promise<{ authVersion: number; shareGen: number } | undefined> {
    const r = await this.db
      .prepare("SELECT auth_version, share_gen FROM unlock_wraps WHERE server_id = ?1 ORDER BY auth_version DESC, share_gen DESC LIMIT 1")
      .bind(serverId)
      .first<{ auth_version: number; share_gen: number }>();
    return r ? { authVersion: r.auth_version, shareGen: r.share_gen } : undefined;
  }
  async replaceUnlockWraps(serverId: string, rows: UnlockWrapRow[]): Promise<void> {
    const ins = rows.map((row) =>
      this.db
        .prepare("INSERT INTO unlock_wraps (server_id, cred_id, account_id, auth_version, share_gen, wrap_json, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
        .bind(row.serverId, row.credId, row.accountId, row.authVersion, row.shareGen, row.wrapJson, row.updatedAt),
    );
    await this.db.batch([this.db.prepare("DELETE FROM unlock_wraps WHERE server_id = ?1").bind(serverId), ...ins]);
  }
  async deleteUnlockWrapsBelow(serverId: string, authVersion: number): Promise<number> {
    const r = await this.db.prepare("DELETE FROM unlock_wraps WHERE server_id = ?1 AND auth_version < ?2").bind(serverId, authVersion).run();
    return r.meta?.changes ?? 0;
  }
}
