/**
 * The newest admin-key recovery request per account (migration 0166, docs/account-key-rotation.md "Lost the device
 * that held the admin key"). Every write is conditional on the row the caller read, so two requests, a veto and a
 * release can't race each other.
 */
import type { D1Database } from "./d1.js";

export type AdminRootRecoveryEnd = "vetoed" | "cancelled";

export interface AdminRootRecoveryRecord {
  username: string;
  requestPubHex: string;
  adminRootPubHex: string;
  initiatedAt: number;
  completesAt: number;
  endedAt: number | null;
  endKind: AdminRootRecoveryEnd | null;
  vetoedByHex: string | null;
  releasedAt: number | null;
  /** A vetoed request key that may not ask again before `blockedUntil`. */
  blockedKeyHex: string | null;
  blockedUntil: number | null;
}

export interface AdminRootRecoveryStorage {
  get(username: string): Promise<AdminRootRecoveryRecord | null>;
  /** Puts `rec` as the account's request, only while the current row's `initiatedAt` is `expect` (null: no row). */
  start(rec: AdminRootRecoveryRecord, expect: number | null): Promise<boolean>;
  /** Ends the request that began at `initiatedAt`, unless it already ended. A veto may block its key. */
  end(username: string, initiatedAt: number, kind: AdminRootRecoveryEnd, at: number, vetoerHex: string | null,
      block: { keyHex: string; until: number } | null): Promise<boolean>;
  /** Notes the first release of the request that began at `initiatedAt` (it stays releasable inside its window). */
  markReleased(username: string, initiatedAt: number, at: number): Promise<boolean>;
}

interface Row {
  username: string;
  request_pub_hex: string;
  admin_root_pub_hex: string;
  initiated_at: number;
  completes_at: number;
  ended_at: number | null;
  end_kind: string | null;
  vetoed_by_hex: string | null;
  released_at: number | null;
  blocked_key_hex: string | null;
  blocked_until: number | null;
}

function fromRow(r: Row): AdminRootRecoveryRecord {
  return {
    username: r.username,
    requestPubHex: r.request_pub_hex,
    adminRootPubHex: r.admin_root_pub_hex,
    initiatedAt: r.initiated_at,
    completesAt: r.completes_at,
    endedAt: r.ended_at,
    endKind: r.end_kind === "vetoed" || r.end_kind === "cancelled" ? r.end_kind : null,
    vetoedByHex: r.vetoed_by_hex,
    releasedAt: r.released_at,
    blockedKeyHex: r.blocked_key_hex,
    blockedUntil: r.blocked_until,
  };
}

export class D1AdminRootRecoveryStorage implements AdminRootRecoveryStorage {
  constructor(private readonly db: D1Database) {}

  async get(username: string): Promise<AdminRootRecoveryRecord | null> {
    const r = await this.db.prepare(`SELECT * FROM admin_root_recoveries WHERE username = ?1`).bind(username.toLowerCase()).first<Row>();
    return r ? fromRow(r) : null;
  }

  async start(rec: AdminRootRecoveryRecord, expect: number | null): Promise<boolean> {
    const u = rec.username.toLowerCase();
    const values = [u, rec.requestPubHex, rec.adminRootPubHex, rec.initiatedAt, rec.completesAt, rec.blockedKeyHex, rec.blockedUntil] as const;
    if (expect === null) {
      const res = await this.db
        .prepare(
          `INSERT INTO admin_root_recoveries
             (username, request_pub_hex, admin_root_pub_hex, initiated_at, completes_at, blocked_key_hex, blocked_until)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(username) DO NOTHING`,
        )
        .bind(...values)
        .run();
      return (res.meta.changes ?? 0) > 0;
    }
    const res = await this.db
      .prepare(
        `UPDATE admin_root_recoveries SET request_pub_hex = ?2, admin_root_pub_hex = ?3, initiated_at = ?4, completes_at = ?5,
           ended_at = NULL, end_kind = NULL, vetoed_by_hex = NULL, released_at = NULL, blocked_key_hex = ?6, blocked_until = ?7
         WHERE username = ?1 AND initiated_at = ?8`,
      )
      .bind(...values, expect)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async end(username: string, initiatedAt: number, kind: AdminRootRecoveryEnd, at: number, vetoerHex: string | null,
            block: { keyHex: string; until: number } | null): Promise<boolean> {
    const res = await this.db
      .prepare(
        `UPDATE admin_root_recoveries SET ended_at = ?3, end_kind = ?4, vetoed_by_hex = ?5,
           blocked_key_hex = COALESCE(?6, blocked_key_hex), blocked_until = COALESCE(?7, blocked_until)
         WHERE username = ?1 AND initiated_at = ?2 AND ended_at IS NULL`,
      )
      .bind(username.toLowerCase(), initiatedAt, at, kind, vetoerHex, block?.keyHex ?? null, block?.until ?? null)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async markReleased(username: string, initiatedAt: number, at: number): Promise<boolean> {
    const res = await this.db
      .prepare(
        `UPDATE admin_root_recoveries SET released_at = COALESCE(released_at, ?3)
         WHERE username = ?1 AND initiated_at = ?2 AND ended_at IS NULL`,
      )
      .bind(username.toLowerCase(), initiatedAt, at)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }
}

export class InMemoryAdminRootRecoveryStorage implements AdminRootRecoveryStorage {
  private readonly rows = new Map<string, AdminRootRecoveryRecord>();

  async get(username: string): Promise<AdminRootRecoveryRecord | null> {
    const r = this.rows.get(username.toLowerCase());
    return r ? { ...r } : null;
  }

  async start(rec: AdminRootRecoveryRecord, expect: number | null): Promise<boolean> {
    const u = rec.username.toLowerCase();
    const cur = this.rows.get(u);
    if (expect === null ? cur !== undefined : cur?.initiatedAt !== expect) return false;
    this.rows.set(u, { ...rec, username: u, endedAt: null, endKind: null, vetoedByHex: null, releasedAt: null });
    return true;
  }

  async end(username: string, initiatedAt: number, kind: AdminRootRecoveryEnd, at: number, vetoerHex: string | null,
            block: { keyHex: string; until: number } | null): Promise<boolean> {
    const r = this.rows.get(username.toLowerCase());
    if (!r || r.initiatedAt !== initiatedAt || r.endedAt !== null) return false;
    r.endedAt = at;
    r.endKind = kind;
    r.vetoedByHex = vetoerHex;
    if (block) {
      r.blockedKeyHex = block.keyHex;
      r.blockedUntil = block.until;
    }
    return true;
  }

  async markReleased(username: string, initiatedAt: number, at: number): Promise<boolean> {
    const r = this.rows.get(username.toLowerCase());
    if (!r || r.initiatedAt !== initiatedAt || r.endedAt !== null) return false;
    r.releasedAt ??= at;
    return true;
  }
}
