// Flagship Vault (docs/plans-and-backup-offer.md §10.4; migration 0171): vaults by their UMK-derived id, the writer
// keys an owner let write one slot, and the objects (one per backup generation). No account or server name.

export interface VaultRecord {
  vaultId: string;
  ownerPub: string;
  createdAt: number;
  paidBlocks: number;
  paidUntil: number;
  includedBlocks: number;
  includedUntil: number;
  usedBytes: number;
  highWaterMonth: string | null;
  highWaterBytes: number;
  lapsedAt: number | null;
}

export interface VaultWriterRecord {
  vaultId: string;
  writerPub: string;
  slot: string;
  createdAt: number;
  revokedAt: number | null;
}

export type VaultObjectState = "uploading" | "stored";

export interface VaultObjectRecord {
  vaultId: string;
  slot: string;
  object: string;
  bytes: number;
  state: VaultObjectState;
  uploadId: string | null;
  createdAt: number;
}

export interface VaultStorage {
  get(vaultId: string): Promise<VaultRecord | null>;
  /** Insert unless the vault exists; false when it did. */
  create(vaultId: string, ownerPub: string, createdAt: number): Promise<boolean>;
  /** Set the paid blocks and end, only while the end is still `expectPaidUntil` (two spends can't both win). */
  setPaidIf(vaultId: string, blocks: number, paidUntil: number, expectPaidUntil: number): Promise<boolean>;
  setIncluded(vaultId: string, blocks: number, until: number): Promise<void>;
  setLapsed(vaultId: string, lapsedAt: number | null): Promise<void>;
  /** Add `delta` to the stored bytes and raise the month's high-water mark. */
  addUsed(vaultId: string, delta: number, month: string): Promise<void>;
  delete(vaultId: string): Promise<void>;
  /** Vaults not lapsed whose paid and included ends are both before `before` (one never paid: opened before `unpaidOpenedBefore`). */
  endedBefore(before: number, unpaidOpenedBefore: number, limit: number): Promise<VaultRecord[]>;
  /** Lapsed vaults (lapsed at or before `before`). */
  lapsedBefore(before: number, limit: number): Promise<VaultRecord[]>;

  writer(vaultId: string, writerPub: string): Promise<VaultWriterRecord | null>;
  /** Add a writer, or move it to `slot` and un-revoke it. */
  putWriter(w: Omit<VaultWriterRecord, "revokedAt">): Promise<void>;
  revokeWriter(vaultId: string, writerPub: string, at: number): Promise<boolean>;

  object(vaultId: string, slot: string, object: string): Promise<VaultObjectRecord | null>;
  /** Every object of the vault, or of one slot. */
  objects(vaultId: string, slot?: string): Promise<VaultObjectRecord[]>;
  putObject(o: VaultObjectRecord): Promise<void>;
  deleteObject(vaultId: string, slot: string, object: string): Promise<void>;
  /** Uploads started before `before` and never completed. */
  staleUploads(before: number, limit: number): Promise<VaultObjectRecord[]>;

  /** Record that `username` took month `month`'s included tokens; false when it already had. */
  markIncludedIssued(username: string, month: string, at: number): Promise<boolean>;
  /**
   * Claim month `month`'s included issue for exactly the blinded batch `batchDigest` (migration 0178): `first` when
   * this call claimed it, `retry` when the same batch claimed it before (answer it again), `other` when a different
   * batch did.
   */
  claimIncludedIssue(username: string, month: string, batchDigest: string, at: number): Promise<"first" | "retry" | "other">;
}

interface D1Like {
  prepare(sql: string): {
    bind(...v: unknown[]): {
      run(): Promise<unknown>;
      first<T>(): Promise<T | null>;
      all<T>(): Promise<{ results?: T[] }>;
    };
  };
}

interface VaultRow {
  vault_id: string;
  owner_pub: string;
  created_at: number;
  paid_blocks: number;
  paid_until: number;
  included_blocks: number;
  included_until: number;
  used_bytes: number;
  high_water_month: string | null;
  high_water_bytes: number;
  lapsed_at: number | null;
}

const vaultOf = (r: VaultRow): VaultRecord => ({
  vaultId: r.vault_id,
  ownerPub: r.owner_pub,
  createdAt: Number(r.created_at),
  paidBlocks: Number(r.paid_blocks),
  paidUntil: Number(r.paid_until),
  includedBlocks: Number(r.included_blocks),
  includedUntil: Number(r.included_until),
  usedBytes: Number(r.used_bytes),
  highWaterMonth: r.high_water_month,
  highWaterBytes: Number(r.high_water_bytes),
  lapsedAt: r.lapsed_at === null ? null : Number(r.lapsed_at),
});

interface ObjectRow {
  vault_id: string;
  slot: string;
  object: string;
  bytes: number;
  state: string;
  upload_id: string | null;
  created_at: number;
}

const objectOf = (r: ObjectRow): VaultObjectRecord => ({
  vaultId: r.vault_id,
  slot: r.slot,
  object: r.object,
  bytes: Number(r.bytes),
  state: r.state === "stored" ? "stored" : "uploading",
  uploadId: r.upload_id,
  createdAt: Number(r.created_at),
});

const changes = (r: unknown) => ((r as { meta?: { changes?: number } })?.meta?.changes ?? 1) > 0;

export class D1VaultStorage implements VaultStorage {
  constructor(private readonly db: D1Like) {}

  async get(vaultId: string) {
    const r = await this.db.prepare("SELECT * FROM vaults WHERE vault_id = ?1").bind(vaultId).first<VaultRow>();
    return r ? vaultOf(r) : null;
  }
  async create(vaultId: string, ownerPub: string, createdAt: number) {
    return changes(
      await this.db.prepare("INSERT OR IGNORE INTO vaults (vault_id, owner_pub, created_at) VALUES (?1, ?2, ?3)").bind(vaultId, ownerPub, createdAt).run(),
    );
  }
  async setPaidIf(vaultId: string, blocks: number, paidUntil: number, expect: number) {
    return changes(
      await this.db
        .prepare("UPDATE vaults SET paid_blocks = ?2, paid_until = ?3, lapsed_at = NULL WHERE vault_id = ?1 AND paid_until = ?4")
        .bind(vaultId, blocks, paidUntil, expect)
        .run(),
    );
  }
  async setIncluded(vaultId: string, blocks: number, until: number) {
    await this.db.prepare("UPDATE vaults SET included_blocks = ?2, included_until = ?3, lapsed_at = NULL WHERE vault_id = ?1").bind(vaultId, blocks, until).run();
  }
  async setLapsed(vaultId: string, at: number | null) {
    await this.db.prepare("UPDATE vaults SET lapsed_at = ?2 WHERE vault_id = ?1").bind(vaultId, at).run();
  }
  async addUsed(vaultId: string, delta: number, month: string) {
    await this.db
      .prepare(
        `UPDATE vaults SET used_bytes = MAX(0, used_bytes + ?2),
           high_water_bytes = CASE WHEN high_water_month = ?3 THEN MAX(high_water_bytes, MAX(0, used_bytes + ?2)) ELSE MAX(0, used_bytes + ?2) END,
           high_water_month = ?3
         WHERE vault_id = ?1`,
      )
      .bind(vaultId, delta, month)
      .run();
  }
  async delete(vaultId: string) {
    await this.db.prepare("DELETE FROM vault_objects WHERE vault_id = ?1").bind(vaultId).run();
    await this.db.prepare("DELETE FROM vault_writers WHERE vault_id = ?1").bind(vaultId).run();
    await this.db.prepare("DELETE FROM vaults WHERE vault_id = ?1").bind(vaultId).run();
  }
  async endedBefore(before: number, unpaidOpenedBefore: number, limit: number) {
    const r = await this.db
      .prepare(
        "SELECT * FROM vaults WHERE lapsed_at IS NULL AND paid_until < ?1 AND included_until < ?1 AND (paid_until > 0 OR included_until > 0 OR created_at < ?2) LIMIT ?3",
      )
      .bind(before, unpaidOpenedBefore, limit)
      .all<VaultRow>();
    return (r.results ?? []).map(vaultOf);
  }
  async lapsedBefore(before: number, limit: number) {
    const r = await this.db.prepare("SELECT * FROM vaults WHERE lapsed_at IS NOT NULL AND lapsed_at <= ?1 LIMIT ?2").bind(before, limit).all<VaultRow>();
    return (r.results ?? []).map(vaultOf);
  }
  async writer(vaultId: string, writerPub: string) {
    const r = await this.db
      .prepare("SELECT vault_id, writer_pub, slot, created_at, revoked_at FROM vault_writers WHERE vault_id = ?1 AND writer_pub = ?2")
      .bind(vaultId, writerPub)
      .first<{ vault_id: string; writer_pub: string; slot: string; created_at: number; revoked_at: number | null }>();
    return r
      ? { vaultId: r.vault_id, writerPub: r.writer_pub, slot: r.slot, createdAt: Number(r.created_at), revokedAt: r.revoked_at === null ? null : Number(r.revoked_at) }
      : null;
  }
  async putWriter(w: Omit<VaultWriterRecord, "revokedAt">) {
    await this.db
      .prepare(
        `INSERT INTO vault_writers (vault_id, writer_pub, slot, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(vault_id, writer_pub) DO UPDATE SET slot = excluded.slot, created_at = excluded.created_at, revoked_at = NULL`,
      )
      .bind(w.vaultId, w.writerPub, w.slot, w.createdAt)
      .run();
  }
  async revokeWriter(vaultId: string, writerPub: string, at: number) {
    return changes(
      await this.db.prepare("UPDATE vault_writers SET revoked_at = ?3 WHERE vault_id = ?1 AND writer_pub = ?2 AND revoked_at IS NULL").bind(vaultId, writerPub, at).run(),
    );
  }
  async object(vaultId: string, slot: string, object: string) {
    const r = await this.db
      .prepare("SELECT * FROM vault_objects WHERE vault_id = ?1 AND slot = ?2 AND object = ?3")
      .bind(vaultId, slot, object)
      .first<ObjectRow>();
    return r ? objectOf(r) : null;
  }
  async objects(vaultId: string, slot?: string) {
    const r = slot
      ? await this.db.prepare("SELECT * FROM vault_objects WHERE vault_id = ?1 AND slot = ?2").bind(vaultId, slot).all<ObjectRow>()
      : await this.db.prepare("SELECT * FROM vault_objects WHERE vault_id = ?1").bind(vaultId).all<ObjectRow>();
    return (r.results ?? []).map(objectOf);
  }
  async putObject(o: VaultObjectRecord) {
    await this.db
      .prepare(
        `INSERT INTO vault_objects (vault_id, slot, object, bytes, state, upload_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(vault_id, slot, object) DO UPDATE SET bytes = excluded.bytes, state = excluded.state, upload_id = excluded.upload_id, created_at = excluded.created_at`,
      )
      .bind(o.vaultId, o.slot, o.object, o.bytes, o.state, o.uploadId, o.createdAt)
      .run();
  }
  async deleteObject(vaultId: string, slot: string, object: string) {
    await this.db.prepare("DELETE FROM vault_objects WHERE vault_id = ?1 AND slot = ?2 AND object = ?3").bind(vaultId, slot, object).run();
  }
  async staleUploads(before: number, limit: number) {
    const r = await this.db.prepare("SELECT * FROM vault_objects WHERE state = 'uploading' AND created_at < ?1 LIMIT ?2").bind(before, limit).all<ObjectRow>();
    return (r.results ?? []).map(objectOf);
  }
  async markIncludedIssued(username: string, month: string, at: number) {
    return changes(
      await this.db.prepare("INSERT OR IGNORE INTO vault_included_issued (username, month, issued_at) VALUES (?1, ?2, ?3)").bind(username, month, at).run(),
    );
  }

  async claimIncludedIssue(username: string, month: string, batchDigest: string, at: number) {
    // The insert happens only for the first claim (the primary key); a later claim reads what the first one stored.
    const ins = await this.db
      .prepare("INSERT INTO vault_included_issued (username, month, issued_at, batch_digest) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(username, month) DO NOTHING RETURNING issued_at")
      .bind(username, month, at, batchDigest)
      .all<{ issued_at: number }>();
    if ((ins.results ?? []).length > 0) return "first" as const;
    const row = await this.db.prepare("SELECT batch_digest FROM vault_included_issued WHERE username = ?1 AND month = ?2").bind(username, month).first<{ batch_digest: string }>();
    const d = row?.batch_digest ?? "";
    return d !== "" && d === batchDigest ? ("retry" as const) : ("other" as const);
  }
}

export class InMemoryVaultStorage implements VaultStorage {
  readonly vaults = new Map<string, VaultRecord>();
  readonly writers = new Map<string, VaultWriterRecord>();
  readonly objs = new Map<string, VaultObjectRecord>();
  readonly issued = new Set<string>();

  async get(vaultId: string) {
    const v = this.vaults.get(vaultId);
    return v ? { ...v } : null;
  }
  async create(vaultId: string, ownerPub: string, createdAt: number) {
    if (this.vaults.has(vaultId)) return false;
    this.vaults.set(vaultId, {
      vaultId,
      ownerPub,
      createdAt,
      paidBlocks: 0,
      paidUntil: 0,
      includedBlocks: 0,
      includedUntil: 0,
      usedBytes: 0,
      highWaterMonth: null,
      highWaterBytes: 0,
      lapsedAt: null,
    });
    return true;
  }
  async setPaidIf(vaultId: string, blocks: number, paidUntil: number, expect: number) {
    const v = this.vaults.get(vaultId);
    if (!v || v.paidUntil !== expect) return false;
    Object.assign(v, { paidBlocks: blocks, paidUntil, lapsedAt: null });
    return true;
  }
  async setIncluded(vaultId: string, blocks: number, until: number) {
    const v = this.vaults.get(vaultId);
    if (v) Object.assign(v, { includedBlocks: blocks, includedUntil: until, lapsedAt: null });
  }
  async setLapsed(vaultId: string, at: number | null) {
    const v = this.vaults.get(vaultId);
    if (v) v.lapsedAt = at;
  }
  async addUsed(vaultId: string, delta: number, month: string) {
    const v = this.vaults.get(vaultId);
    if (!v) return;
    v.usedBytes = Math.max(0, v.usedBytes + delta);
    v.highWaterBytes = v.highWaterMonth === month ? Math.max(v.highWaterBytes, v.usedBytes) : v.usedBytes;
    v.highWaterMonth = month;
  }
  async delete(vaultId: string) {
    this.vaults.delete(vaultId);
    for (const [k, w] of this.writers) if (w.vaultId === vaultId) this.writers.delete(k);
    for (const [k, o] of this.objs) if (o.vaultId === vaultId) this.objs.delete(k);
  }
  async endedBefore(before: number, unpaidOpenedBefore: number, limit: number) {
    return [...this.vaults.values()]
      .filter((v) => v.lapsedAt === null && v.paidUntil < before && v.includedUntil < before && (v.paidUntil > 0 || v.includedUntil > 0 || v.createdAt < unpaidOpenedBefore))
      .slice(0, limit)
      .map((v) => ({ ...v }));
  }
  async lapsedBefore(before: number, limit: number) {
    return [...this.vaults.values()].filter((v) => v.lapsedAt !== null && v.lapsedAt <= before).slice(0, limit).map((v) => ({ ...v }));
  }
  async writer(vaultId: string, writerPub: string) {
    const w = this.writers.get(`${vaultId}|${writerPub}`);
    return w ? { ...w } : null;
  }
  async putWriter(w: Omit<VaultWriterRecord, "revokedAt">) {
    this.writers.set(`${w.vaultId}|${w.writerPub}`, { ...w, revokedAt: null });
  }
  async revokeWriter(vaultId: string, writerPub: string, at: number) {
    const w = this.writers.get(`${vaultId}|${writerPub}`);
    if (!w || w.revokedAt !== null) return false;
    w.revokedAt = at;
    return true;
  }
  async object(vaultId: string, slot: string, object: string) {
    const o = this.objs.get(`${vaultId}|${slot}|${object}`);
    return o ? { ...o } : null;
  }
  async objects(vaultId: string, slot?: string) {
    return [...this.objs.values()].filter((o) => o.vaultId === vaultId && (!slot || o.slot === slot)).map((o) => ({ ...o }));
  }
  async putObject(o: VaultObjectRecord) {
    this.objs.set(`${o.vaultId}|${o.slot}|${o.object}`, { ...o });
  }
  async deleteObject(vaultId: string, slot: string, object: string) {
    this.objs.delete(`${vaultId}|${slot}|${object}`);
  }
  async staleUploads(before: number, limit: number) {
    return [...this.objs.values()].filter((o) => o.state === "uploading" && o.createdAt < before).slice(0, limit).map((o) => ({ ...o }));
  }
  async markIncludedIssued(username: string, month: string) {
    const k = `${username}|${month}`;
    if (this.issued.has(k) || this.batches.has(k)) return false;
    this.issued.add(k);
    return true;
  }

  readonly batches = new Map<string, string>();
  async claimIncludedIssue(username: string, month: string, batchDigest: string) {
    const k = `${username}|${month}`;
    if (this.issued.has(k)) return "other" as const;
    const d = this.batches.get(k);
    if (d === undefined) {
      this.batches.set(k, batchDigest);
      return "first" as const;
    }
    return d === batchDigest ? ("retry" as const) : ("other" as const);
  }
}
