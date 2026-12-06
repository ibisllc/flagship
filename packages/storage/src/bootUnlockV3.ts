/**
 * `.com`'s boot-unlock v3 mailbox (pq-suites.md §30.4-§30.9; migration 0192, q01-plan-v2 P18): the parked request, the
 * reply the apps post for it, and the unattended-start leases. Rows hold the signed wires the control plane already
 * checked; this layer keeps them, lists them and drops them when they have expired.
 */
import type { D1Database } from "./d1.js";

export interface BootUnlockRequestRow {
  serverId: string;
  nonce: string;
  accountId: string;
  serverDomain: string;
  /** The request wire (`SecretRequestV3Wire`) as JSON. */
  requestJson: string;
  projVersion: number;
  shareGen: number;
  postedAt: number;
  expiresAt: number;
  lastPushAt: number;
  /** The reply wire (`BootReplyV3Wire`) as JSON, once one was posted. */
  replyJson: string | null;
  replySigner: string | null;
  repliedAt: number | null;
}

export interface BootLeaseV4Row {
  serverId: string;
  leaseId: string;
  accountId: string;
  credId: string;
  authVersion: number;
  shareGen: number;
  /** The lease wire (`LeaseV4Wire`) as JSON. */
  leaseJson: string;
  issuedAt: number;
  expiresAt: number;
  depositedAt: number;
}

/** Rows are kept this long past their expiry before the cleanup drops them (§30.8). */
export const BOOT_ROW_GRACE_MS = 24 * 3_600_000;
/** At most this many live leases per server: the TPM's slots (§30.9 step 8). */
export const BOOT_LEASE_SLOTS = 4;

export interface BootUnlockV3Storage {
  /**
   * Parks `row`. A request already parked under the same nonce is a heartbeat: nothing changes and `fresh` is false
   * (the first announce pushed the phone; a re-announce never does).
   */
  putRequest(row: BootUnlockRequestRow): Promise<{ fresh: boolean }>;
  getRequest(serverId: string, nonce: string): Promise<BootUnlockRequestRow | undefined>;
  /** The unexpired requests of an account that have no reply yet, newest first. */
  pendingForAccount(accountId: string, now: number, limit: number): Promise<BootUnlockRequestRow[]>;
  touchPush(serverId: string, nonce: string, at: number): Promise<void>;
  /** Stores the reply on its unexpired request (a later valid reply replaces an earlier one). False when there is none. */
  putReply(serverId: string, nonce: string, replyJson: string, signer: string, at: number, now: number): Promise<boolean>;
  /** The lease rows of a server that have not expired, newest first. */
  leasesFor(serverId: string, now: number): Promise<BootLeaseV4Row[]>;
  /** Keeps the lease (the same id again replaces it); false when the server already holds `BOOT_LEASE_SLOTS` other live ones. */
  putLease(row: BootLeaseV4Row, now: number): Promise<boolean>;
  revokeLease(serverId: string, leaseId: string): Promise<boolean>;
  revokeLeases(serverId: string): Promise<number>;
  /** Drops requests and leases that expired before `now - BOOT_ROW_GRACE_MS`. */
  cleanup(now: number): Promise<{ requests: number; leases: number }>;
  deleteAccount(accountId: string): Promise<void>;
}

interface ReqDb {
  server_id: string;
  nonce: string;
  account_id: string;
  server_domain: string;
  request_json: string;
  proj_version: number;
  share_gen: number;
  posted_at: number;
  expires_at: number;
  last_push_at: number;
  reply_json: string | null;
  reply_signer: string | null;
  replied_at: number | null;
}
interface LeaseDb {
  server_id: string;
  lease_id: string;
  account_id: string;
  cred_id: string;
  auth_version: number;
  share_gen: number;
  lease_json: string;
  issued_at: number;
  expires_at: number;
  deposited_at: number;
}

const reqFrom = (r: ReqDb): BootUnlockRequestRow => ({
  serverId: r.server_id,
  nonce: r.nonce,
  accountId: r.account_id,
  serverDomain: r.server_domain,
  requestJson: r.request_json,
  projVersion: r.proj_version,
  shareGen: r.share_gen,
  postedAt: r.posted_at,
  expiresAt: r.expires_at,
  lastPushAt: r.last_push_at,
  replyJson: r.reply_json,
  replySigner: r.reply_signer,
  repliedAt: r.replied_at,
});
const leaseFrom = (r: LeaseDb): BootLeaseV4Row => ({
  serverId: r.server_id,
  leaseId: r.lease_id,
  accountId: r.account_id,
  credId: r.cred_id,
  authVersion: r.auth_version,
  shareGen: r.share_gen,
  leaseJson: r.lease_json,
  issuedAt: r.issued_at,
  expiresAt: r.expires_at,
  depositedAt: r.deposited_at,
});
const changes = (r: unknown): number => (r as { meta?: { changes?: number } }).meta?.changes ?? 0;

export class D1BootUnlockV3Storage implements BootUnlockV3Storage {
  constructor(private readonly db: D1Database) {}

  async putRequest(row: BootUnlockRequestRow): Promise<{ fresh: boolean }> {
    const r = await this.db
      .prepare(
        `INSERT OR IGNORE INTO boot_unlock_requests
           (server_id, nonce, account_id, server_domain, request_json, proj_version, share_gen, posted_at, expires_at, last_push_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0)`,
      )
      .bind(row.serverId, row.nonce, row.accountId, row.serverDomain, row.requestJson, row.projVersion, row.shareGen, row.postedAt, row.expiresAt)
      .run();
    return { fresh: changes(r) === 1 };
  }

  async getRequest(serverId: string, nonce: string): Promise<BootUnlockRequestRow | undefined> {
    const r = await this.db.prepare("SELECT * FROM boot_unlock_requests WHERE server_id = ?1 AND nonce = ?2").bind(serverId, nonce).first<ReqDb>();
    return r ? reqFrom(r) : undefined;
  }

  async pendingForAccount(accountId: string, now: number, limit: number): Promise<BootUnlockRequestRow[]> {
    const r = await this.db
      .prepare("SELECT * FROM boot_unlock_requests WHERE account_id = ?1 AND expires_at > ?2 AND reply_json IS NULL ORDER BY posted_at DESC LIMIT ?3")
      .bind(accountId, now, limit)
      .all<ReqDb>();
    return (r.results ?? []).map(reqFrom);
  }

  async touchPush(serverId: string, nonce: string, at: number): Promise<void> {
    await this.db.prepare("UPDATE boot_unlock_requests SET last_push_at = ?3 WHERE server_id = ?1 AND nonce = ?2").bind(serverId, nonce, at).run();
  }

  async putReply(serverId: string, nonce: string, replyJson: string, signer: string, at: number, now: number): Promise<boolean> {
    const r = await this.db
      .prepare("UPDATE boot_unlock_requests SET reply_json = ?3, reply_signer = ?4, replied_at = ?5 WHERE server_id = ?1 AND nonce = ?2 AND expires_at > ?6")
      .bind(serverId, nonce, replyJson, signer, at, now)
      .run();
    return changes(r) === 1;
  }

  async leasesFor(serverId: string, now: number): Promise<BootLeaseV4Row[]> {
    const r = await this.db
      .prepare("SELECT * FROM boot_leases_v4 WHERE server_id = ?1 AND expires_at > ?2 ORDER BY deposited_at DESC")
      .bind(serverId, now)
      .all<LeaseDb>();
    return (r.results ?? []).map(leaseFrom);
  }

  async putLease(row: BootLeaseV4Row, now: number): Promise<boolean> {
    const live = await this.leasesFor(row.serverId, now);
    if (!live.some((l) => l.leaseId === row.leaseId) && live.length >= BOOT_LEASE_SLOTS) return false;
    await this.db
      .prepare(
        `INSERT INTO boot_leases_v4 (server_id, lease_id, account_id, cred_id, auth_version, share_gen, lease_json, issued_at, expires_at, deposited_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(server_id, lease_id) DO UPDATE SET account_id = excluded.account_id, cred_id = excluded.cred_id,
           auth_version = excluded.auth_version, share_gen = excluded.share_gen, lease_json = excluded.lease_json,
           issued_at = excluded.issued_at, expires_at = excluded.expires_at, deposited_at = excluded.deposited_at`,
      )
      .bind(row.serverId, row.leaseId, row.accountId, row.credId, row.authVersion, row.shareGen, row.leaseJson, row.issuedAt, row.expiresAt, row.depositedAt)
      .run();
    return true;
  }

  async revokeLease(serverId: string, leaseId: string): Promise<boolean> {
    return changes(await this.db.prepare("DELETE FROM boot_leases_v4 WHERE server_id = ?1 AND lease_id = ?2").bind(serverId, leaseId).run()) > 0;
  }

  async revokeLeases(serverId: string): Promise<number> {
    return changes(await this.db.prepare("DELETE FROM boot_leases_v4 WHERE server_id = ?1").bind(serverId).run());
  }

  async cleanup(now: number): Promise<{ requests: number; leases: number }> {
    const cut = now - BOOT_ROW_GRACE_MS;
    const [a, b] = await this.db.batch([
      this.db.prepare("DELETE FROM boot_unlock_requests WHERE expires_at <= ?1").bind(cut),
      this.db.prepare("DELETE FROM boot_leases_v4 WHERE expires_at <= ?1").bind(cut),
    ]);
    return { requests: changes(a), leases: changes(b) };
  }

  async deleteAccount(accountId: string): Promise<void> {
    await this.db.batch([
      this.db.prepare("DELETE FROM boot_unlock_requests WHERE account_id = ?1").bind(accountId),
      this.db.prepare("DELETE FROM boot_leases_v4 WHERE account_id = ?1").bind(accountId),
    ]);
  }
}

export class InMemoryBootUnlockV3Storage implements BootUnlockV3Storage {
  readonly requests = new Map<string, BootUnlockRequestRow>();
  readonly leases = new Map<string, BootLeaseV4Row>();
  private rk = (s: string, n: string) => `${s}|${n}`;

  async putRequest(row: BootUnlockRequestRow): Promise<{ fresh: boolean }> {
    const k = this.rk(row.serverId, row.nonce);
    if (this.requests.has(k)) return { fresh: false };
    this.requests.set(k, { ...row, lastPushAt: 0, replyJson: null, replySigner: null, repliedAt: null });
    return { fresh: true };
  }

  async getRequest(serverId: string, nonce: string): Promise<BootUnlockRequestRow | undefined> {
    const r = this.requests.get(this.rk(serverId, nonce));
    return r ? { ...r } : undefined;
  }

  async pendingForAccount(accountId: string, now: number, limit: number): Promise<BootUnlockRequestRow[]> {
    return [...this.requests.values()]
      .filter((r) => r.accountId === accountId && r.expiresAt > now && r.replyJson === null)
      .sort((a, b) => b.postedAt - a.postedAt)
      .slice(0, limit)
      .map((r) => ({ ...r }));
  }

  async touchPush(serverId: string, nonce: string, at: number): Promise<void> {
    const r = this.requests.get(this.rk(serverId, nonce));
    if (r) r.lastPushAt = at;
  }

  async putReply(serverId: string, nonce: string, replyJson: string, signer: string, at: number, now: number): Promise<boolean> {
    const r = this.requests.get(this.rk(serverId, nonce));
    if (!r || r.expiresAt <= now) return false;
    r.replyJson = replyJson;
    r.replySigner = signer;
    r.repliedAt = at;
    return true;
  }

  async leasesFor(serverId: string, now: number): Promise<BootLeaseV4Row[]> {
    return [...this.leases.values()]
      .filter((l) => l.serverId === serverId && l.expiresAt > now)
      .sort((a, b) => b.depositedAt - a.depositedAt)
      .map((l) => ({ ...l }));
  }

  async putLease(row: BootLeaseV4Row, now: number): Promise<boolean> {
    const live = await this.leasesFor(row.serverId, now);
    if (!live.some((l) => l.leaseId === row.leaseId) && live.length >= BOOT_LEASE_SLOTS) return false;
    this.leases.set(`${row.serverId}|${row.leaseId}`, { ...row });
    return true;
  }

  async revokeLease(serverId: string, leaseId: string): Promise<boolean> {
    return this.leases.delete(`${serverId}|${leaseId}`);
  }

  async revokeLeases(serverId: string): Promise<number> {
    let n = 0;
    for (const [k, l] of this.leases) if (l.serverId === serverId) (this.leases.delete(k), n++);
    return n;
  }

  async cleanup(now: number): Promise<{ requests: number; leases: number }> {
    const cut = now - BOOT_ROW_GRACE_MS;
    let requests = 0;
    let leases = 0;
    for (const [k, r] of this.requests) if (r.expiresAt <= cut) (this.requests.delete(k), requests++);
    for (const [k, l] of this.leases) if (l.expiresAt <= cut) (this.leases.delete(k), leases++);
    return { requests, leases };
  }

  async deleteAccount(accountId: string): Promise<void> {
    for (const [k, r] of this.requests) if (r.accountId === accountId) this.requests.delete(k);
    for (const [k, l] of this.leases) if (l.accountId === accountId) this.leases.delete(k);
  }
}
