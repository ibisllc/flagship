// The feature-rights policy (migration 0176, docs/payments-privacy-and-rails.md "configurable feature rights"). Storage
// keeps the rows and the compare-and-set; validation and the digest live in @flagship/protocol featureRights.ts and
// the publish rules in @flagship/control-plane rightsPolicy.ts.

export interface StoredRightsPolicy {
  revision: number;
  /** Canonical JSON of the policy (rightsPolicyText). */
  policyJson: string;
  digest: string;
  activatesAt: number;
  publishedAt: number;
  /** An operator label (never an account). */
  publishedBy: string;
  note: string;
  /** The revision this one copied back, when it brings an older policy back. */
  reactivates: number | null;
}

export type RightsPolicyPublishResult = { ok: true; revision: number } | { ok: false; reason: "conflict" };

export interface RightsPolicyStorage {
  /** The highest revision whose activation time has come, or null when none. */
  active(now: number): Promise<StoredRightsPolicy | null>;
  /** The newest revision published (active or still waiting for its time). */
  latest(): Promise<StoredRightsPolicy | null>;
  get(revision: number): Promise<StoredRightsPolicy | null>;
  /** Newest first. */
  list(limit: number): Promise<StoredRightsPolicy[]>;
  /** Inserts `prevRevision + 1` only while `prevRevision` is still the newest (0 when the table is empty). */
  publish(prevRevision: number, row: Omit<StoredRightsPolicy, "revision">): Promise<RightsPolicyPublishResult>;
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
  revision: number;
  policy_json: string;
  digest: string;
  activates_at: number;
  published_at: number;
  published_by: string;
  note: string | null;
  reactivates: number | null;
}

const rowOf = (r: Row): StoredRightsPolicy => ({
  revision: Number(r.revision),
  policyJson: r.policy_json,
  digest: r.digest,
  activatesAt: Number(r.activates_at),
  publishedAt: Number(r.published_at),
  publishedBy: r.published_by,
  note: r.note ?? "",
  reactivates: r.reactivates == null ? null : Number(r.reactivates),
});

const changes = (r: unknown): number => Number((r as { meta?: { changes?: number } } | null)?.meta?.changes ?? 0);

export class D1RightsPolicyStorage implements RightsPolicyStorage {
  constructor(private readonly db: D1Like) {}

  async active(now: number) {
    const r = await this.db
      .prepare("SELECT * FROM rights_policies WHERE activates_at <= ?1 ORDER BY revision DESC LIMIT 1")
      .bind(now)
      .first<Row>();
    return r ? rowOf(r) : null;
  }

  async latest() {
    const r = await this.db.prepare("SELECT * FROM rights_policies ORDER BY revision DESC LIMIT 1").bind().first<Row>();
    return r ? rowOf(r) : null;
  }

  async get(revision: number) {
    const r = await this.db.prepare("SELECT * FROM rights_policies WHERE revision = ?1").bind(revision).first<Row>();
    return r ? rowOf(r) : null;
  }

  async list(limit: number) {
    const r = await this.db
      .prepare("SELECT * FROM rights_policies ORDER BY revision DESC LIMIT ?1")
      .bind(Math.max(1, Math.min(500, Math.floor(limit))))
      .all<Row>();
    return (r.results ?? []).map(rowOf);
  }

  async publish(prevRevision: number, row: Omit<StoredRightsPolicy, "revision">): Promise<RightsPolicyPublishResult> {
    // One statement: the insert happens only while the newest revision is still `prevRevision`; a racing publisher
    // that read the same revision either finds the newest moved or collides on the primary key.
    const res = await this.db
      .prepare(
        `INSERT OR IGNORE INTO rights_policies (revision, policy_json, digest, activates_at, published_at, published_by, note, reactivates)
           SELECT ?1 + 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
           WHERE (SELECT COALESCE(MAX(revision), 0) FROM rights_policies) = ?1`,
      )
      .bind(prevRevision, row.policyJson, row.digest, row.activatesAt, row.publishedAt, row.publishedBy, row.note, row.reactivates)
      .run();
    return changes(res) === 1 ? { ok: true, revision: prevRevision + 1 } : { ok: false, reason: "conflict" };
  }
}

export class InMemoryRightsPolicyStorage implements RightsPolicyStorage {
  private rows: StoredRightsPolicy[] = [];

  /** Starts with `seed` as revision 1 (the migration's seed), or empty. */
  constructor(seed?: Omit<StoredRightsPolicy, "revision">) {
    if (seed) this.rows.push({ ...seed, revision: 1 });
  }

  async active(now: number) {
    const r = [...this.rows].reverse().find((x) => x.activatesAt <= now);
    return r ? { ...r } : null;
  }

  async latest() {
    const r = this.rows[this.rows.length - 1];
    return r ? { ...r } : null;
  }

  async get(revision: number) {
    const r = this.rows.find((x) => x.revision === revision);
    return r ? { ...r } : null;
  }

  async list(limit: number) {
    return [...this.rows].reverse().slice(0, Math.max(1, Math.floor(limit))).map((x) => ({ ...x }));
  }

  async publish(prevRevision: number, row: Omit<StoredRightsPolicy, "revision">): Promise<RightsPolicyPublishResult> {
    const newest = this.rows[this.rows.length - 1]?.revision ?? 0;
    if (newest !== prevRevision) return { ok: false, reason: "conflict" };
    this.rows.push({ ...row, revision: prevRevision + 1 });
    return { ok: true, revision: prevRevision + 1 };
  }
}
