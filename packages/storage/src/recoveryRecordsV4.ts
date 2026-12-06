/**
 * Cloud recovery records v4 on `.com`, one per admin person (pq-suites.md §32.1 R2; migration 0188, replacing 0186; Q01 P12,
 * P12R). Keyed by the random accountId and the person's id (a rename keeps recovery working). A row is `staged` when
 * it arrives beside the hop (or recovery proposal) that names its `escrowDigest`, and `active` once that hop is the
 * head; activating one drops every other row of the same person, and retiring the person's factors drops them all.
 * `.com` stores and gates the blob and the UMK seal; it can open neither.
 */
import type { D1Database } from "./d1.js";

export type RecoveryRecordV4State = "active" | "staged";

export interface RecoveryRecordV4Row {
  accountId: string;
  personId: string;
  /** `SHA-256(blob)`, hex: what the state's `people[P].recovery.escrowDigest` names. */
  escrowDigest: string;
  state: RecoveryRecordV4State;
  recipientKeyId: string;
  passkeyCredentialId: string;
  passkeyCoseHex: string;
  passkeyAlg: number;
  blob: string;
  /** `flagship/escrow-umk/v1` seal of UMK ‖ SRK to the person's escrow KEM key, for `umkEpoch`. */
  umkSeal: string;
  umkEpoch: number;
  /**
   * The person's seals for earlier epochs whose rotation is not yet done (§33.5, finding 7): a commit moves the replaced
   * seal here and the rotation's `done` drops it, so a factor-only recovery mid-migration can still open the UMK the
   * disk backups need. Newest first.
   */
  previousUmkSeals: PreviousUmkSeal[];
  createdAt: number;
  updatedAt: number;
}

export interface PreviousUmkSeal {
  umkEpoch: number;
  umkSeal: string;
}

/** At most this many staged rows per person (a client retrying with fresh factors); the oldest go first. */
export const RECOVERY_STAGED_MAX = 4;

export interface RecoveryRecordV4Storage {
  /** The person's active record. */
  active(accountId: string, personId: string): Promise<RecoveryRecordV4Row | undefined>;
  /** Every active record of the account (one per admin person with factors). */
  activeFor(accountId: string): Promise<RecoveryRecordV4Row[]>;
  /** The row of `(accountId, personId, escrowDigest)`, active or staged. */
  get(accountId: string, personId: string, escrowDigest: string): Promise<RecoveryRecordV4Row | undefined>;
  /** Writes a staged row (a row with the same digest stays as it is); keeps at most `RECOVERY_STAGED_MAX` staged. */
  stage(row: RecoveryRecordV4Row): Promise<void>;
  /** Makes `escrowDigest` the person's active row and drops the person's others; false when no such row exists. */
  activate(accountId: string, personId: string, escrowDigest: string, now: number): Promise<boolean>;
  /** Drops every row of the person (factors retired, the person removed, a cancel of their recovery). */
  deletePerson(accountId: string, personId: string): Promise<void>;
  /** Drops every row of the account (account deletion). */
  delete(accountId: string): Promise<void>;
}

const copy = (r: RecoveryRecordV4Row): RecoveryRecordV4Row => ({ ...r, previousUmkSeals: r.previousUmkSeals.map((x) => ({ ...x })) });

export class InMemoryRecoveryRecordV4Storage implements RecoveryRecordV4Storage {
  private readonly rows: RecoveryRecordV4Row[] = [];
  private find(a: string, p: string, d: string): number {
    return this.rows.findIndex((r) => r.accountId === a && r.personId === p && r.escrowDigest === d);
  }
  async active(accountId: string, personId: string): Promise<RecoveryRecordV4Row | undefined> {
    const r = this.rows.find((x) => x.accountId === accountId && x.personId === personId && x.state === "active");
    return r ? copy(r) : undefined;
  }
  async activeFor(accountId: string): Promise<RecoveryRecordV4Row[]> {
    return this.rows.filter((x) => x.accountId === accountId && x.state === "active").map(copy);
  }
  async get(accountId: string, personId: string, escrowDigest: string): Promise<RecoveryRecordV4Row | undefined> {
    const i = this.find(accountId, personId, escrowDigest);
    return i < 0 ? undefined : copy(this.rows[i]!);
  }
  async stage(row: RecoveryRecordV4Row): Promise<void> {
    if (this.find(row.accountId, row.personId, row.escrowDigest) >= 0) return;
    this.rows.push({ ...copy(row), state: "staged" });
    const staged = this.rows
      .filter((x) => x.accountId === row.accountId && x.personId === row.personId && x.state === "staged")
      .sort((a, b) => a.createdAt - b.createdAt);
    for (const old of staged.slice(0, Math.max(0, staged.length - RECOVERY_STAGED_MAX))) this.rows.splice(this.rows.indexOf(old), 1);
  }
  async activate(accountId: string, personId: string, escrowDigest: string, now: number): Promise<boolean> {
    const i = this.find(accountId, personId, escrowDigest);
    if (i < 0) return false;
    const keep = { ...this.rows[i]!, state: "active" as const, updatedAt: now };
    await this.deletePerson(accountId, personId);
    this.rows.push(keep);
    return true;
  }
  /** §33.2 step 3: the active row of `personId` takes the new epoch's UMK seal (inside the auth-state commit). */
  setActiveSeal(accountId: string, personId: string, umkSeal: string, umkEpoch: number, now: number): void {
    const r = this.rows.find((x) => x.accountId === accountId && x.personId === personId && x.state === "active");
    if (!r || r.umkEpoch === umkEpoch) return;
    const previousUmkSeals = [{ umkEpoch: r.umkEpoch, umkSeal: r.umkSeal }, ...r.previousUmkSeals];
    Object.assign(r, { umkSeal, umkEpoch, previousUmkSeals, updatedAt: now });
  }
  /** §33.5: the rotation away from `fromEpoch` is done; every person of the account drops their seal for it. */
  dropPreviousSeal(accountId: string, fromEpoch: number): void {
    for (const r of this.rows) {
      if (r.accountId === accountId) r.previousUmkSeals = r.previousUmkSeals.filter((x) => x.umkEpoch !== fromEpoch);
    }
  }
  async deletePerson(accountId: string, personId: string): Promise<void> {
    for (let i = this.rows.length - 1; i >= 0; i--) if (this.rows[i]!.accountId === accountId && this.rows[i]!.personId === personId) this.rows.splice(i, 1);
  }
  async delete(accountId: string): Promise<void> {
    for (let i = this.rows.length - 1; i >= 0; i--) if (this.rows[i]!.accountId === accountId) this.rows.splice(i, 1);
  }
}

interface Row {
  account_id: string;
  person_id: string;
  escrow_digest: string;
  state: RecoveryRecordV4State;
  recipient_key_id: string;
  passkey_credential_id: string;
  passkey_cose_hex: string;
  passkey_alg: number;
  blob: string;
  umk_seal: string;
  umk_epoch: number;
  prev_umk_seals: string | null;
  created_at: number;
  updated_at: number;
}

function parsePrevious(raw: string | null): PreviousUmkSeal[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw) as unknown;
    if (!Array.isArray(v)) return [];
    return v
      .filter((x): x is PreviousUmkSeal => typeof x === "object" && x !== null && Number.isSafeInteger(x.umkEpoch) && typeof x.umkSeal === "string")
      .map((x) => ({ umkEpoch: x.umkEpoch, umkSeal: x.umkSeal }))
      .sort((a, b) => b.umkEpoch - a.umkEpoch);
  } catch {
    return [];
  }
}

const fromRow = (r: Row): RecoveryRecordV4Row => ({
  accountId: r.account_id,
  personId: r.person_id,
  escrowDigest: r.escrow_digest,
  state: r.state,
  recipientKeyId: r.recipient_key_id,
  passkeyCredentialId: r.passkey_credential_id,
  passkeyCoseHex: r.passkey_cose_hex,
  passkeyAlg: r.passkey_alg,
  blob: r.blob,
  umkSeal: r.umk_seal,
  umkEpoch: r.umk_epoch,
  previousUmkSeals: parsePrevious(r.prev_umk_seals),
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

export class D1RecoveryRecordV4Storage implements RecoveryRecordV4Storage {
  constructor(private readonly db: D1Database) {}

  async active(accountId: string, personId: string): Promise<RecoveryRecordV4Row | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ? AND state = 'active'")
      .bind(accountId, personId)
      .first<Row>();
    return r ? fromRow(r) : undefined;
  }

  async activeFor(accountId: string): Promise<RecoveryRecordV4Row[]> {
    const r = await this.db
      .prepare("SELECT * FROM recovery_escrow_v4 WHERE account_id = ? AND state = 'active' ORDER BY person_id")
      .bind(accountId)
      .all<Row>();
    return (r.results ?? []).map(fromRow);
  }

  async get(accountId: string, personId: string, escrowDigest: string): Promise<RecoveryRecordV4Row | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ? AND escrow_digest = ?")
      .bind(accountId, personId, escrowDigest)
      .first<Row>();
    return r ? fromRow(r) : undefined;
  }

  async stage(row: RecoveryRecordV4Row): Promise<void> {
    await this.db.batch([
      this.db
        .prepare(
          `INSERT OR IGNORE INTO recovery_escrow_v4
             (account_id, person_id, escrow_digest, state, recipient_key_id, passkey_credential_id, passkey_cose_hex,
              passkey_alg, blob, umk_seal, umk_epoch, created_at, updated_at)
           VALUES (?, ?, ?, 'staged', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          row.accountId, row.personId, row.escrowDigest, row.recipientKeyId, row.passkeyCredentialId, row.passkeyCoseHex,
          row.passkeyAlg, row.blob, row.umkSeal, row.umkEpoch, row.createdAt, row.updatedAt,
        ),
      this.db
        .prepare(
          `DELETE FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ? AND state = 'staged' AND escrow_digest NOT IN
             (SELECT escrow_digest FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ? AND state = 'staged'
              ORDER BY created_at DESC, escrow_digest LIMIT ?)`,
        )
        .bind(row.accountId, row.personId, row.accountId, row.personId, RECOVERY_STAGED_MAX),
    ]);
  }

  async activate(accountId: string, personId: string, escrowDigest: string, now: number): Promise<boolean> {
    if (!(await this.get(accountId, personId, escrowDigest))) return false;
    await this.db.batch([
      this.db
        .prepare("DELETE FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ? AND escrow_digest != ?")
        .bind(accountId, personId, escrowDigest),
      this.db
        .prepare("UPDATE recovery_escrow_v4 SET state = 'active', updated_at = ? WHERE account_id = ? AND person_id = ? AND escrow_digest = ?")
        .bind(now, accountId, personId, escrowDigest),
    ]);
    return true;
  }

  async deletePerson(accountId: string, personId: string): Promise<void> {
    await this.db.prepare("DELETE FROM recovery_escrow_v4 WHERE account_id = ? AND person_id = ?").bind(accountId, personId).run();
  }

  async delete(accountId: string): Promise<void> {
    await this.db.prepare("DELETE FROM recovery_escrow_v4 WHERE account_id = ?").bind(accountId).run();
  }
}
