// Live sync's write lease, "the crown" (migration 0174, docs/app-sync-and-failover.md §10). The compare-and-set rule
// itself is `decideCrownClaim` in @flagship/protocol; these are its three writes, each guarded so a concurrent claim
// loses instead of overwriting.

export interface SyncCrownRow {
  username: string;
  serviceId: string;
  term: number;
  holder: string;
  grantedAt: number;
  confirmedAt: number;
}

export interface SyncCrownStorage {
  get(username: string, serviceId: string): Promise<SyncCrownRow | null>;
  /** Inserts the first crown of an app; false when a row already exists. */
  insert(row: SyncCrownRow): Promise<boolean>;
  /** Moves `confirmedAt` forward for the holder at that term; false when the row changed. */
  renew(username: string, serviceId: string, term: number, holder: string, confirmedAt: number): Promise<boolean>;
  /** Replaces `expected` with `next` only while the row still is `expected` (term, holder, confirmedAt). */
  replace(expected: SyncCrownRow, next: SyncCrownRow): Promise<boolean>;
  listForHolder(holder: string): Promise<SyncCrownRow[]>;
  /** The account's crowns renewed at or after `since` (the apps it syncs now: the `sync.apps` count). */
  listForUserSince(username: string, since: number): Promise<SyncCrownRow[]>;
}

interface D1Like {
  prepare(sql: string): {
    bind(...v: unknown[]): {
      run(): Promise<{ meta?: { changes?: number } } | unknown>;
      first<T>(): Promise<T | null>;
      all<T>(): Promise<{ results?: T[] }>;
    };
  };
}

interface Row {
  username: string;
  service_id: string;
  term: number;
  holder: string;
  granted_at: number;
  confirmed_at: number;
}

const rowOf = (r: Row): SyncCrownRow => ({
  username: r.username,
  serviceId: r.service_id,
  term: Number(r.term),
  holder: r.holder,
  grantedAt: Number(r.granted_at),
  confirmedAt: Number(r.confirmed_at),
});

const changes = (r: unknown): number => Number((r as { meta?: { changes?: number } } | null)?.meta?.changes ?? 0);

export class D1SyncCrownStorage implements SyncCrownStorage {
  constructor(private readonly db: D1Like) {}

  async get(username: string, serviceId: string) {
    const r = await this.db
      .prepare("SELECT * FROM app_sync_crowns WHERE username = ?1 AND service_id = ?2")
      .bind(username.toLowerCase(), serviceId)
      .first<Row>();
    return r ? rowOf(r) : null;
  }

  async insert(row: SyncCrownRow) {
    const r = await this.db
      .prepare(
        `INSERT INTO app_sync_crowns (username, service_id, term, holder, granted_at, confirmed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(username, service_id) DO NOTHING`,
      )
      .bind(row.username.toLowerCase(), row.serviceId, row.term, row.holder, row.grantedAt, row.confirmedAt)
      .run();
    return changes(r) > 0;
  }

  async renew(username: string, serviceId: string, term: number, holder: string, confirmedAt: number) {
    const r = await this.db
      .prepare(
        `UPDATE app_sync_crowns SET confirmed_at = MAX(confirmed_at, ?5)
         WHERE username = ?1 AND service_id = ?2 AND term = ?3 AND holder = ?4`,
      )
      .bind(username.toLowerCase(), serviceId, term, holder, confirmedAt)
      .run();
    return changes(r) > 0;
  }

  async replace(expected: SyncCrownRow, next: SyncCrownRow) {
    const r = await this.db
      .prepare(
        `UPDATE app_sync_crowns SET term = ?6, holder = ?7, granted_at = ?8, confirmed_at = ?9
         WHERE username = ?1 AND service_id = ?2 AND term = ?3 AND holder = ?4 AND confirmed_at = ?5 AND ?6 > term`,
      )
      .bind(
        expected.username.toLowerCase(),
        expected.serviceId,
        expected.term,
        expected.holder,
        expected.confirmedAt,
        next.term,
        next.holder,
        next.grantedAt,
        next.confirmedAt,
      )
      .run();
    return changes(r) > 0;
  }

  async listForHolder(holder: string) {
    const r = await this.db.prepare("SELECT * FROM app_sync_crowns WHERE holder = ?1 ORDER BY service_id").bind(holder).all<Row>();
    return (r.results ?? []).map(rowOf);
  }

  async listForUserSince(username: string, since: number) {
    const r = await this.db
      .prepare("SELECT * FROM app_sync_crowns WHERE username = ?1 AND confirmed_at >= ?2 ORDER BY service_id")
      .bind(username.toLowerCase(), since)
      .all<Row>();
    return (r.results ?? []).map(rowOf);
  }
}

export class InMemorySyncCrownStorage implements SyncCrownStorage {
  private readonly rows = new Map<string, SyncCrownRow>();
  private key(username: string, serviceId: string) {
    return `${username.toLowerCase()}|${serviceId}`;
  }

  async get(username: string, serviceId: string) {
    const r = this.rows.get(this.key(username, serviceId));
    return r ? { ...r } : null;
  }

  async insert(row: SyncCrownRow) {
    const k = this.key(row.username, row.serviceId);
    if (this.rows.has(k)) return false;
    this.rows.set(k, { ...row, username: row.username.toLowerCase() });
    return true;
  }

  async renew(username: string, serviceId: string, term: number, holder: string, confirmedAt: number) {
    const r = this.rows.get(this.key(username, serviceId));
    if (!r || r.term !== term || r.holder !== holder) return false;
    r.confirmedAt = Math.max(r.confirmedAt, confirmedAt);
    return true;
  }

  async replace(expected: SyncCrownRow, next: SyncCrownRow) {
    const k = this.key(expected.username, expected.serviceId);
    const r = this.rows.get(k);
    if (!r || r.term !== expected.term || r.holder !== expected.holder || r.confirmedAt !== expected.confirmedAt || next.term <= r.term) return false;
    this.rows.set(k, { ...next, username: r.username, serviceId: r.serviceId });
    return true;
  }

  async listForHolder(holder: string) {
    return [...this.rows.values()].filter((r) => r.holder === holder).map((r) => ({ ...r }));
  }

  async listForUserSince(username: string, since: number) {
    return [...this.rows.values()].filter((r) => r.username === username.toLowerCase() && r.confirmedAt >= since).map((r) => ({ ...r }));
  }
}
