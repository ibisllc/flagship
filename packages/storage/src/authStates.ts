/**
 * `.com`'s copy of each account's authorization state (pq-suites.md §28, §30.2, §32.3; migration 0185, Q01 P04).
 * Rows hold what the control plane already verified: this layer checks nothing but its own write guards (one row per
 * version, a version only on top of the head, one accountId per name).
 */
import type { D1Database } from "./d1.js";

export interface AuthStateRow {
  accountId: string;
  version: number;
  stateHash: string;
  transition: string;
  hopJson: string;
  acceptedAt: number;
}

export interface AuthCheckpointRow {
  accountId: string;
  credId: string;
  version: number;
  issuedAt: number;
  checkpointJson: string;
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
  /** A retry within 30 days of a cancel: 7-day delay, never cancellable, freezes the state (O-12). */
  retry: boolean;
  state: RecoveryPendingRowState;
  /** The honoured §32.6 cancel (factor-proved, not a command), kept so boxes can verify and replay it. */
  cancelJson: string | null;
  /** That command's `issuedAt` (the retry rule reads it). */
  cancelledAt: number | null;
  updatedAt: number;
  /** The receipt-key-signed `cancelled` decision (§32.3, P46); absent before a cancel or without a receipt key. */
  decisionJson?: string | null;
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
  /** Drops the account's binding, chain, records, checkpoints, pending recovery and unlock wraps (account deletion). */
  deleteAccount(accountId: string): Promise<void>;
  /** Hops with `version > after`, ascending. */
  hopsAfter(accountId: string, after: number): Promise<AuthStateRow[]>;
  stateAt(accountId: string, version: number): Promise<AuthStateRow | undefined>;
  /**
   * Appends `row` as the new head with the records it introduced. False when the head is not `row.version - 1`
   * (a concurrent writer won, or the version is already held).
   */
  appendState(row: AuthStateRow, records: ReadonlyArray<{ recordHash: string; recordJson: string }>): Promise<boolean>;
  records(accountId: string): Promise<Map<string, string>>;

  /** Keeps the newer of the stored and the offered checkpoint of that credential. */
  putCheckpoint(row: AuthCheckpointRow): Promise<void>;
  /** Newest first by issuedAt. */
  checkpoints(accountId: string): Promise<AuthCheckpointRow[]>;

  recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined>;
  putRecoveryPending(row: RecoveryPendingRow): Promise<void>;
  /** Pending records whose delay has run out at `now`. */
  dueRecoveries(now: number, limit: number): Promise<RecoveryPendingRow[]>;

  putUnlockWrap(row: UnlockWrapRow): Promise<void>;
  unlockWrap(serverId: string, credId: string): Promise<UnlockWrapRow | undefined>;
  deleteUnlockWrapsBelow(serverId: string, authVersion: number): Promise<number>;
  /** The newest (authVersion, shareGen) held for a server, if any. */
  unlockWrapHead(serverId: string): Promise<{ authVersion: number; shareGen: number } | undefined>;
  /** Replaces every wrap held for `serverId` with `rows` (a deposit is the whole set, §30.2). */
  replaceUnlockWraps(serverId: string, rows: UnlockWrapRow[]): Promise<void>;
}

export class InMemoryAuthStateStorage implements AuthStateStorage {
  private readonly ids = new Map<string, string>();
  private readonly names = new Map<string, string>();
  private readonly states = new Map<string, AuthStateRow[]>();
  private readonly recs = new Map<string, Map<string, string>>();
  private readonly cps = new Map<string, Map<string, AuthCheckpointRow>>();
  private readonly pending = new Map<string, RecoveryPendingRow>();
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
    this.cps.delete(accountId);
    this.pending.delete(accountId);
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
  async records(accountId: string): Promise<Map<string, string>> {
    return new Map(this.recs.get(accountId) ?? []);
  }
  async putCheckpoint(row: AuthCheckpointRow): Promise<void> {
    const m = this.cps.get(row.accountId) ?? new Map<string, AuthCheckpointRow>();
    const cur = m.get(row.credId);
    if (!cur || cur.issuedAt < row.issuedAt) m.set(row.credId, { ...row });
    this.cps.set(row.accountId, m);
  }
  async checkpoints(accountId: string): Promise<AuthCheckpointRow[]> {
    return [...(this.cps.get(accountId)?.values() ?? [])].sort((a, b) => b.issuedAt - a.issuedAt).map((r) => ({ ...r }));
  }
  async recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined> {
    const r = this.pending.get(accountId);
    return r ? { ...r } : undefined;
  }
  async putRecoveryPending(row: RecoveryPendingRow): Promise<void> {
    this.pending.set(row.accountId, { ...row });
  }
  async dueRecoveries(now: number, limit: number): Promise<RecoveryPendingRow[]> {
    return [...this.pending.values()]
      .filter((r) => r.state === "pending" && r.effectAt <= now)
      .sort((a, b) => a.effectAt - b.effectAt)
      .slice(0, limit)
      .map((r) => ({ ...r }));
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
  retry: number;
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
  retry: r.retry === 1,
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
  "account_id, proposal_hash, base_version, base_hash, hop_json, first_seen_at, cancel_by, effect_at, retry, state, cancel_json, cancelled_at, updated_at, decision_json";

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
      ["auth_state", "auth_records", "auth_checkpoints", "recovery_pending", "unlock_wraps", "account_ids"].map((t) =>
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
  async putCheckpoint(row: AuthCheckpointRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO auth_checkpoints (account_id, cred_id, version, issued_at, checkpoint_json) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (account_id, cred_id) DO UPDATE SET version = excluded.version, issued_at = excluded.issued_at,
           checkpoint_json = excluded.checkpoint_json
         WHERE excluded.issued_at > auth_checkpoints.issued_at`,
      )
      .bind(row.accountId, row.credId, row.version, row.issuedAt, row.checkpointJson)
      .run();
  }
  async checkpoints(accountId: string): Promise<AuthCheckpointRow[]> {
    const r = await this.db
      .prepare("SELECT account_id, cred_id, version, issued_at, checkpoint_json FROM auth_checkpoints WHERE account_id = ?1 ORDER BY issued_at DESC")
      .bind(accountId)
      .all<{ account_id: string; cred_id: string; version: number; issued_at: number; checkpoint_json: string }>();
    return (r.results ?? []).map((x) => ({
      accountId: x.account_id,
      credId: x.cred_id,
      version: x.version,
      issuedAt: x.issued_at,
      checkpointJson: x.checkpoint_json,
    }));
  }
  async recoveryPending(accountId: string): Promise<RecoveryPendingRow | undefined> {
    const r = await this.db.prepare(`SELECT ${PENDING_COLS} FROM recovery_pending WHERE account_id = ?1`).bind(accountId).first<PendingDbRow>();
    return r ? pendingRow(r) : undefined;
  }
  async putRecoveryPending(row: RecoveryPendingRow): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO recovery_pending (${PENDING_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT (account_id) DO UPDATE SET proposal_hash = excluded.proposal_hash, base_version = excluded.base_version,
           base_hash = excluded.base_hash, hop_json = excluded.hop_json, first_seen_at = excluded.first_seen_at,
           cancel_by = excluded.cancel_by, effect_at = excluded.effect_at, retry = excluded.retry, state = excluded.state,
           cancel_json = excluded.cancel_json, cancelled_at = excluded.cancelled_at, updated_at = excluded.updated_at,
           decision_json = excluded.decision_json`,
      )
      .bind(
        row.accountId, row.proposalHash, row.baseVersion, row.baseHash, row.hopJson, row.firstSeenAt, row.cancelBy, row.effectAt,
        row.retry ? 1 : 0, row.state, row.cancelJson, row.cancelledAt, row.updatedAt, row.decisionJson ?? null,
      )
      .run();
  }
  async dueRecoveries(now: number, limit: number): Promise<RecoveryPendingRow[]> {
    const r = await this.db
      .prepare(`SELECT ${PENDING_COLS} FROM recovery_pending WHERE state = 'pending' AND effect_at <= ?1 ORDER BY effect_at LIMIT ?2`)
      .bind(now, limit)
      .all<PendingDbRow>();
    return (r.results ?? []).map(pendingRow);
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
