import {
  applyBootSuspension,
  initialSuspension,
  type BootSuspensionOrder,
  type BootSuspensionState,
  type SuspensionOutcome,
  voiciNameKey,
} from "@flagship/protocol";
import { D1ServerShareStorage, type ServerShareStorage } from "./serverShares.js";
import { D1AdminRootRecoveryStorage, type AdminRootRecoveryStorage } from "./adminRootRecoveries.js";
import { D1RecoveryTotpStorage, type RecoveryTotpStorage } from "./recoveryTotp.js";
import { D1ServerOrderStorage, type ServerOrderStorage } from "./serverOrders.js";
import { D1DirectAccessStorage, type DirectAccessStorage } from "./directAccess.js";
import { D1VoiciStorage, type VoiciStorage } from "./voici.js";
import { D1VoiciCallStorage, type VoiciCallStorage } from "./voiciCalls.js";
import { D1VoiciCommentsStorage, type VoiciCommentsStorage } from "./voiciComments.js";
import { D1AccountKeyRotationStorage } from "./accountKeyRotations.js";
import { D1ServerBootKeyStorage, type ServerBootKeyStorage } from "./serverBootKeys.js";
import { D1BoxClaimStorage, type BoxClaimStorage } from "./boxClaims.js";
import { D1OrgStorage, type OrgStorage } from "./orgs.js";
import { D1PqTrustStorage, type PqTrustStorage } from "./pqTrust.js";
import {
  accountGoneStatements,
  claimNameStatement,
  NAME_HOLD_MS,
  renameOwnerStatements,
  claimUsernameStatement,
  D1NameRegistryStorage,
  demoGoneStatements,
  isUniqueViolation,
  NAME_COLS,
  rowToName,
  type NameRecord,
} from "./names.js";
import {
  DROPPED_ON_RENAME_COLUMNS,
  RENAMED_ACCOUNT_COLUMNS,
  RENAMED_SERVER_DOMAIN_COLUMNS,
  RENAMED_SERVER_DOMAIN_JSON_COLUMNS,
  RENAMED_SERVER_URL_COLUMNS,
} from "./accountRename.js";
import { D1RelayHealthStorage, type RelayHealthStorage } from "./relayHealth.js";
import { SPEND_OP_KEEP_MS } from "./voucherSpendOps.js";
import { D1SyncCrownStorage, type SyncCrownStorage } from "./syncCrowns.js";
import { D1BoxProxyLaneStorage, type BoxProxyLaneStorage } from "./boxProxyLane.js";
import { D1VaultStorage, type VaultStorage } from "./vault.js";
import type {
  AccountType,
  AuditEventRecord,
  AuditEventStorage,
  AutoUnlockLeaseRecord,
  AutoUnlockLeaseStorage,
  SecretMailboxRecord,
  SecretMailboxStorage,
  PeerBackupManifestRecord,
  PeerBackupManifestStorage,
  SecretMailboxPurpose,
  PairingDepositRecord,
  ServerTransferRecord,
  ServerTransferStorage,
  ServerEvictionRecord,
  ServerEvictionStorage,
  ServerMigrationRecord,
  ServerMigrationStorage,
  AdminRootRotationRecord,
  AdminRootRotationStorage,
  AccountKeyRotationStorage,
  BoxSealedLeaseRecord,
  BoxSealedLeaseStorage,
  WatchBootKeyRecord,
  WatchBootKeyStorage,
  BootSuspensionStorage,
  PendingRePairRecord,
  PendingRePairStorage,
  RecoveryWipePolicy,
  WebauthnRecoveryRecord,
  WebauthnRecoveryStorage,
  EntitlementRevocationListRecord,
  EntitlementRevocationStorage,
  AuthCodeRecord,
  AuthCodeStorage,
  InstallEvent,
  InstallEventStorage,
  ProvisionStatusRecord,
  ProvisionStatusHistoryEntry,
  ServerSeenEntry,
  ProvisionStatusStorage,
  LlmPromoLifetimeRecord,
  LlmPromoStorage,
  LlmPromoUsageRecord,
  LuksKeyStorage,
  DiskKeyslotRecord,
  PutSealedOutcome,
  MarketplaceListingRecord,
  MarketplaceReportReason,
  MarketplaceReportRecord,
  MarketplaceSearchQuery,
  MarketplaceStorage,
  PushTokenRecord,
  PushTokenStorage,
  DeviceIdentityRecord,
  DeviceIdentityStorage,
  AccountProfileRecord,
  AccountProfileStorage,
  DeviceSelfProfileRecord,
  DeviceSelfProfileStorage,
  DeviceManagedProfileRecord,
  DeviceManagedProfileStorage,
  AccountDirectoryKeyGrantRecord,
  AccountDirectoryKeyGrantStorage,
  RoutingRecord,
  RoutingStorage,
  SealedLuksKeyRecord,
  ServerRecord,
  ServerStorage,
  Storage,
  TierStorage,
  TierSubscriptionRecord,
  VoucherStorage,
  VoucherRecord,
  StripeEventStore,
  AppPurchaseStorage,
  AppPurchaseRecord,
  AppSalesStorage,
  AppSaleRecord,
  AppSalesTotals,
  UsernameRecord,
  UsernameAliasRecord,
  UsernameAliasStorage,
  UsernameStorage,
  DaemonStatusRecord,
  DaemonStatusStorage,
  ServerHealthRecord,
  ServerHealthStorage,
  UserServiceAliasRecord,
  UserServiceAliasStorage,
  VoiciLinkRecord,
  VoiciLinkStorage,
  VoiciNameRecord,
  VoiciNameReleaseReason,
  VoiciNameStorage,
  VoiciNameChange,
  VoiciNameChangeKind,
  CustomDomainOrderRecord,
  CustomDomainOrderStorage,
  DemoLlmLedgerStorage,
  DemoUserRecord,
  DemoUserState,
  DemoUsersStorage,
  DemoAccountInitialization,
  DemoAccountInitializationResult,
  DemoAccountProvisioningStorage,
  AccountInitialization,
  AccountInitializationResult,
  AccountProvisioningStorage,
  InstallPolicyFanoutRecord,
  InstallPolicyFanoutStorage,
  DeviceCapabilityGrantRecord,
  DeviceCapabilityGrantStorage,
  SchemaVersionRecord,
  SchemaVersionStorage,
  SuggestionQueueStorage,
  SuggestThrottleStorage,
  SuggestThrottleRecord,
  UsernameOfferStorage,
  CtAlertStorage,
  TrustExceptionRecord,
  TrustExceptionStorage,
  ServiceInviteRecord,
  ServiceInviteStorage,
  ServiceInviteRedeemResult,
  ServiceInviteApprovalMode,
  ServiceInviteCreatorTier,
  RevokedInviteRecord,
  ServiceInviteRevokeProof,
  WatchDelegateRecord,
  WatchDelegateStorage,
  AcmeAccountKeyGrantRecord,
  AcmeAccountKeyGrantStorage,
  AcmeAccountKeyDeliveryRecord,
  AcmeAccountKeyDeliveryStorage,
  MintReservationRecord,
  MintReservationStorage,
  NameClaimRecord,
  NamespaceStorage,
  NameClaimKind,
  NameDibsClaimRecord,
  NameDibsClaimStorage,
  NameChangeRecord,
  NameChangeStorage,
  RenamePayment,
  RenamePaymentFailure,
} from "./types.js";

/**
 * Cloudflare D1 (SQLite) implementations of the storage interfaces.
 *
 * D1 isn't imported as a Worker type to keep this package buildable
 * outside the Worker; the binding is duck-typed via D1Database below.
 */

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch(stmts: D1PreparedStatement[]): Promise<D1Result[]>;
  exec?(query: string): Promise<unknown>;
}
export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[]; success: boolean; meta: D1Meta }>;
  run(): Promise<D1Result>;
}
export interface D1Result {
  success: boolean;
  meta: D1Meta;
  error?: string;
  /** Rows a statement returned (SELECT / RETURNING) when run in batch(). */
  results?: unknown[];
}
export interface D1Meta {
  changes?: number;
  last_row_id?: number;
  rows_read?: number;
  rows_written?: number;
}

interface UsernameRow {
  username: string;
  irk_pub_hex: string;
  claimed_at: number;
  /** Account master-key rotation (migration 0164); nullable for a pre-migration read. */
  key_epoch?: number | null;
  /** Migration 0165; nullable for a pre-migration read. */
  admin_root_attestation_json?: string | null;
  /** 0/1; nullable so a pre-migration row (no column) decodes safely. */
  is_demo?: number | null;
  // v1.2 — security-cascade columns (migration 0028). All four are
  // nullable here so a SELECT against a database that hasn't yet
  // applied the migration decodes without throwing; the rowTo* helper
  // defaults account_type to 'single' on absence, matching the
  // column-DEFAULT semantics in the migration.
  account_type?: string | null;
  totp_secret_encrypted?: string | null;
  recovery_codes_hashes_json?: string | null;
  totp_enrolled_at?: number | null;
  // Code protection (migration 0160): a begun, unconfirmed secret.
  totp_pending_secret_encrypted?: string | null;
  totp_pending_at?: number | null;
  // v2.1 — recovery-wipe policy column (migration 0032). Nullable for
  // pre-migration safety; the rowTo* helper defaults to 'graceful'.
  recovery_wipe_policy?: string | null;
  // gating v2 — stable AID pubkey (migration 0057). Nullable; absent ⇒
  // .com verifies service-invite create/revoke against the IRK only.
  aid_pub_hex?: string | null;
  // account-deletion / name-reclaim (migration 0058). Coarse "last seen"
  // epoch-ms; nullable so a pre-migration SELECT decodes safely.
  last_active?: number | null;
  // Slice D — pinned admin master-root pubkey (migration 0064). Nullable;
  // absent ⇒ the account has no admin authority anchor (deny sensitive ops).
  admin_root_pub_hex?: string | null;
}
interface AuthCodeRow {
  serial: string;
  username: string;
  server_name: string;
  server_domain: string;
  delegated_pubkey_hex: string;
  user_pubkey_hex: string;
  user_signature_hex: string;
  issued_at: number;
  expires_at: number;
  status: string;
  recorded_at: number;
  used_at: number | null;
  revoked_at: number | null;
  admin_root_pub_key_hex: string | null;
}
interface ServerRow {
  server_domain: string;
  username: string;
  identity_pubkey_hex: string;
  registered_at: number;
  revoked_at: number | null;
  revocation_reason: string | null;
}

function rowToUsername(r: UsernameRow): UsernameRecord {
  // v1.2 — account_type narrows TEXT to the AccountType union. A row
  // from a database that hasn't yet applied 0028 lands as undefined
  // here; we default to 'single' to mirror the column DEFAULT.
  const accountType: AccountType =
    r.account_type === "multi" || r.account_type === "demo"
      ? r.account_type
      : "single";
  // v2.1 — recovery_wipe_policy narrows TEXT to the RecoveryWipePolicy
  // union. Pre-0032 rows decode as undefined and we COALESCE to
  // 'graceful', matching the migration column DEFAULT.
  const recoveryWipePolicy: RecoveryWipePolicy =
    r.recovery_wipe_policy === "strict" ? "strict" : "graceful";
  return {
    username: r.username,
    irkPubHex: r.irk_pub_hex,
    claimedAt: r.claimed_at,
    isDemo: r.is_demo === 1,
    accountType,
    recoveryWipePolicy,
    ...(r.totp_secret_encrypted != null
      ? { totpSecretEncrypted: r.totp_secret_encrypted }
      : {}),
    ...(r.recovery_codes_hashes_json != null
      ? { recoveryCodesHashesJson: r.recovery_codes_hashes_json }
      : {}),
    ...(r.totp_enrolled_at != null ? { totpEnrolledAt: r.totp_enrolled_at } : {}),
    ...(r.totp_pending_secret_encrypted != null
      ? { totpPendingSecretEncrypted: r.totp_pending_secret_encrypted }
      : {}),
    ...(r.totp_pending_at != null ? { totpPendingAt: r.totp_pending_at } : {}),
    ...(r.aid_pub_hex != null ? { aidPubHex: r.aid_pub_hex } : {}),
    ...(r.last_active != null ? { lastActive: r.last_active } : {}),
    ...(r.admin_root_pub_hex != null
      ? { adminRootPubHex: r.admin_root_pub_hex }
      : {}),
    ...(r.key_epoch != null && r.key_epoch > 0 ? { keyEpoch: r.key_epoch } : {}),
    ...(r.admin_root_attestation_json != null ? { adminRootAttestationJson: r.admin_root_attestation_json } : {}),
  };
}
function rowToAuthCode(r: AuthCodeRow): AuthCodeRecord {
  return {
    serial: r.serial,
    username: r.username,
    serverName: r.server_name,
    serverDomain: r.server_domain,
    delegatedPubKeyHex: r.delegated_pubkey_hex,
    userPubKeyHex: r.user_pubkey_hex,
    userSignatureHex: r.user_signature_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    status: r.status as AuthCodeRecord["status"],
    recordedAt: r.recorded_at,
    usedAt: r.used_at ?? undefined,
    revokedAt: r.revoked_at ?? undefined,
    ...(r.admin_root_pub_key_hex != null
      ? { adminRootPubKeyHex: r.admin_root_pub_key_hex }
      : {}),
  };
}
function rowToServer(r: ServerRow): ServerRecord {
  return {
    serverDomain: r.server_domain,
    username: r.username,
    identityPubKeyHex: r.identity_pubkey_hex,
    registeredAt: r.registered_at,
    revokedAt: r.revoked_at ?? undefined,
    revocationReason: r.revocation_reason ?? undefined,
  };
}

export class D1UsernameStorage implements UsernameStorage {
  constructor(private db: D1Database) {}
  async put(rec: UsernameRecord) {
    const norm = rec.username.toLowerCase();
    // One transaction: the registry claim (refused when the safety key is blocked) and the account row. A re-claim
    // by the same IRK only moves claimed_at; another IRK changes nothing (the upsert's WHERE) and is refused.
    let results: D1Result[];
    try {
      results = await this.db.batch([
        claimUsernameStatement(this.db, norm, rec.claimedAt),
        this.db
          .prepare(
            "INSERT INTO usernames " +
              "(username, irk_pub_hex, claimed_at, is_demo, account_type, totp_secret_encrypted, recovery_codes_hashes_json, totp_enrolled_at, recovery_wipe_policy, aid_pub_hex, last_active, admin_root_pub_hex) " +
              "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
              // ON CONFLICT updates only claimed_at — is_demo, the v1.2 cascade fields, aid_pub_hex and
              // admin_root_pub_hex survive a benign re-claim — and only for the same IRK.
              "ON CONFLICT(username) DO UPDATE SET claimed_at = excluded.claimed_at WHERE lower(usernames.irk_pub_hex) = lower(excluded.irk_pub_hex)",
          )
          .bind(
            norm,
            rec.irkPubHex,
            rec.claimedAt,
            rec.isDemo ? 1 : 0,
            rec.accountType ?? "single",
            rec.totpSecretEncrypted ?? null,
            rec.recoveryCodesHashesJson ?? null,
            rec.totpEnrolledAt ?? null,
            rec.recoveryWipePolicy ?? "graceful",
            rec.aidPubHex ?? null,
            rec.lastActive ?? null,
            rec.adminRootPubHex ?? null,
          ),
      ]);
    } catch (e) {
      if (isUniqueViolation(e)) return { ok: false as const, reason: "taken" };
      throw e;
    }
    const changes = results[1]?.meta?.changes;
    if (changes === 0) return { ok: false as const, reason: "taken" };
    return { ok: true as const };
  }
  async get(username: string) {
    const r = await this.db
      .prepare("SELECT * FROM usernames WHERE username = ?")
      .bind(username.toLowerCase())
      .first<UsernameRow>();
    return r ? rowToUsername(r) : undefined;
  }
  async list() {
    const r = await this.db.prepare("SELECT * FROM usernames").all<UsernameRow>();
    return r.results.map(rowToUsername);
  }
  async swapIrkPub(username: string, expectedOldIrkPubHex: string, newIrkPubHex: string, at: number) {
    // Conditional update: only swaps if the current row's irk_pub_hex
    // matches `expectedOldIrkPubHex` (case-insensitive). meta.changes
    // tells us whether the swap happened.
    const r = await this.db
      .prepare(
        "UPDATE usernames SET irk_pub_hex = ?, claimed_at = ? " +
        "WHERE username = ? AND lower(irk_pub_hex) = lower(?)",
      )
      .bind(newIrkPubHex, at, username.toLowerCase(), expectedOldIrkPubHex)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async swapAdminRootPub(
    username: string,
    expectedOldAdminRootPubHex: string,
    newAdminRootPubHex: string,
  ) {
    // Conditional CAS: swap ONLY when the row's current admin_root_pub_hex
    // matches `expectedOldAdminRootPubHex` (case-insensitive) AND is non-NULL
    // (a fresh proof can only chain FROM an existing anchor). meta.changes
    // reports whether the swap happened.
    const r = await this.db
      .prepare(
        "UPDATE usernames SET admin_root_pub_hex = ? " +
        "WHERE username = ? AND admin_root_pub_hex IS NOT NULL " +
        "AND lower(admin_root_pub_hex) = lower(?)",
      )
      .bind(newAdminRootPubHex.toLowerCase(), username.toLowerCase(), expectedOldAdminRootPubHex)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async setAdminRootAttestation(
    username: string,
    json: string,
    expect: { irkPubHex: string; adminRootPubHex: string; keyEpoch: number },
  ) {
    const r = await this.db
      .prepare(
        "UPDATE usernames SET admin_root_attestation_json = ? WHERE username = ? AND lower(irk_pub_hex) = ? " +
          "AND lower(admin_root_pub_hex) = ? AND COALESCE(key_epoch, 0) = ?",
      )
      .bind(json, username.toLowerCase(), expect.irkPubHex.toLowerCase(), expect.adminRootPubHex.toLowerCase(), expect.keyEpoch)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async setDemo(username: string, isDemo: boolean) {
    const r = await this.db
      .prepare("UPDATE usernames SET is_demo = ? WHERE username = ?")
      .bind(isDemo ? 1 : 0, username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async setTotpPendingSecret(username: string, encrypted: string, at: number) {
    const r = await this.db
      .prepare(
        "UPDATE usernames SET totp_pending_secret_encrypted = ?, totp_pending_at = ? " +
          "WHERE username = ? AND totp_enrolled_at IS NULL",
      )
      .bind(encrypted, at, username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async finalizeTotpEnrollment(
    username: string,
    at: number,
    recoveryCodesHashesJson: string,
    pendingSecretEncrypted: string,
  ) {
    const r = await this.db
      .prepare(
        "UPDATE usernames SET account_type = 'multi', " +
          "totp_secret_encrypted = totp_pending_secret_encrypted, " +
          "totp_enrolled_at = ?, recovery_codes_hashes_json = ?, " +
          "totp_pending_secret_encrypted = NULL, totp_pending_at = NULL " +
          "WHERE username = ? AND totp_enrolled_at IS NULL AND totp_pending_secret_encrypted = ?",
      )
      .bind(at, recoveryCodesHashesJson, username.toLowerCase(), pendingSecretEncrypted)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async clearTotpPending(username: string) {
    const r = await this.db
      .prepare("UPDATE usernames SET totp_pending_secret_encrypted = NULL, totp_pending_at = NULL WHERE username = ?")
      .bind(username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async clearTotp(username: string) {
    const r = await this.db
      .prepare(
        "UPDATE usernames SET account_type = 'single', " +
          "totp_secret_encrypted = NULL, recovery_codes_hashes_json = NULL, " +
          "totp_enrolled_at = NULL, totp_pending_secret_encrypted = NULL, totp_pending_at = NULL WHERE username = ?",
      )
      .bind(username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async casRecoveryCodes(
    username: string,
    expectedJson: string,
    newJson: string,
  ) {
    // CAS the JSON column. SQLite/D1 doesn't have a native "compare
    // value or NULL" so we branch the WHERE: when the caller expects
    // an empty baseline (""), match either NULL or literal "".
    const norm = username.toLowerCase();
    const sql =
      expectedJson === ""
        ? "UPDATE usernames SET recovery_codes_hashes_json = ? " +
          "WHERE username = ? AND (recovery_codes_hashes_json IS NULL OR recovery_codes_hashes_json = '')"
        : "UPDATE usernames SET recovery_codes_hashes_json = ? " +
          "WHERE username = ? AND recovery_codes_hashes_json = ?";
    const stmt = this.db.prepare(sql);
    const bound =
      expectedJson === ""
        ? stmt.bind(newJson, norm)
        : stmt.bind(newJson, norm, expectedJson);
    const r = await bound.run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async touchLastActive(username: string, atMs: number) {
    const r = await this.db
      .prepare("UPDATE usernames SET last_active = ? WHERE username = ?")
      .bind(atMs, username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async delete(username: string, at = Date.now()) {
    const u = username.toLowerCase();
    const results = await this.db.batch([
      ...accountGoneStatements(this.db, u, at),
      // The account's demo row goes in the same transaction (also the FK's ON DELETE CASCADE, named here so it never
      // depends on it): a leftover row would make the name's next owner a demo account (security review M5).
      this.db.prepare("DELETE FROM demo_users WHERE username = ?").bind(u),
      this.db.prepare("DELETE FROM usernames WHERE username = ?").bind(u),
    ]);
    const meta = results[results.length - 1]?.meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
}

export class D1UsernameAliasStorage implements UsernameAliasStorage {
  constructor(private db: D1Database) {}
  async put(rec: UsernameAliasRecord) {
    const oldNorm = rec.oldUsername.toLowerCase();
    const newNorm = rec.newUsername.toLowerCase();
    const existing = await this.db
      .prepare(`SELECT new_username FROM usernames_aliases WHERE old_username = ?1`)
      .bind(oldNorm)
      .first<{ new_username: string }>();
    if (existing && existing.new_username.toLowerCase() !== newNorm) {
      return { ok: false as const, reason: "alias already points elsewhere" };
    }
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO usernames_aliases
         (old_username, new_username, effective_at, signature_hex)
         VALUES (?1, ?2, ?3, ?4)`,
      )
      .bind(oldNorm, newNorm, rec.effectiveAt, rec.signatureHex)
      .run();
    return { ok: true as const };
  }
  async resolve(username: string) {
    const chain: string[] = [];
    let current = username.toLowerCase();
    chain.push(current);
    for (let hops = 0; hops < 8; hops++) {
      const next = await this.db
        .prepare(`SELECT new_username FROM usernames_aliases WHERE old_username = ?1`)
        .bind(current)
        .first<{ new_username: string }>();
      if (!next) break;
      current = next.new_username.toLowerCase();
      chain.push(current);
    }
    return { current, chain };
  }
  async isConsumed(username: string) {
    const norm = username.toLowerCase();
    const r = await this.db
      .prepare(
        `SELECT 1 AS hit FROM usernames_aliases
         WHERE old_username = ?1 OR new_username = ?1 LIMIT 1`,
      )
      .bind(norm)
      .first<{ hit: number }>();
    return !!r;
  }
}

export class D1AuthCodeStorage implements AuthCodeStorage {
  constructor(private db: D1Database) {}
  async put(rec: AuthCodeRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO auth_codes (
            serial, username, server_name, server_domain,
            delegated_pubkey_hex, user_pubkey_hex, user_signature_hex,
            issued_at, expires_at, status, recorded_at, admin_root_pub_key_hex
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          rec.serial,
          rec.username,
          rec.serverName,
          rec.serverDomain,
          rec.delegatedPubKeyHex,
          rec.userPubKeyHex,
          rec.userSignatureHex,
          rec.issuedAt,
          rec.expiresAt,
          rec.status,
          rec.recordedAt,
          rec.adminRootPubKeyHex ?? null,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE/i.test(msg)) {
        return { ok: false as const, reason: "serial already issued" };
      }
      throw e;
    }
  }
  async get(serial: string) {
    const r = await this.db
      .prepare("SELECT * FROM auth_codes WHERE serial = ?")
      .bind(serial)
      .first<AuthCodeRow>();
    return r ? rowToAuthCode(r) : undefined;
  }
  async markUsed(serial: string, now: number) {
    const r = await this.db
      .prepare(
        `UPDATE auth_codes
         SET status = 'used', used_at = ?
         WHERE serial = ? AND status = 'active' AND expires_at >= ?`,
      )
      .bind(now, serial, now)
      .run();
    if (r.meta.changes && r.meta.changes > 0) return { ok: true as const };
    const cur = await this.get(serial);
    if (!cur) return { ok: false as const, reason: "unknown serial" };
    if (cur.status === "used") return { ok: false as const, reason: "already used" };
    if (cur.status === "revoked") return { ok: false as const, reason: "revoked" };
    if (now > cur.expiresAt) return { ok: false as const, reason: "expired" };
    return { ok: false as const, reason: "could not mark used" };
  }
  async markRevoked(serial: string, now: number) {
    const r = await this.db
      .prepare(
        `UPDATE auth_codes
         SET status = 'revoked', revoked_at = ?
         WHERE serial = ? AND status != 'revoked'`,
      )
      .bind(now, serial)
      .run();
    if (r.meta.changes && r.meta.changes > 0) return { ok: true as const };
    const cur = await this.get(serial);
    if (!cur) return { ok: false as const, reason: "unknown serial" };
    return { ok: true as const };
  }
  async listActiveByServerDomain(serverDomain: string) {
    const r = await this.db
      .prepare(
        "SELECT * FROM auth_codes WHERE server_domain = ? AND status = 'active'",
      )
      .bind(serverDomain)
      .all<AuthCodeRow>();
    return r.results.map(rowToAuthCode);
  }
  async latestByServerDomain(serverDomain: string) {
    const r = await this.db
      .prepare(
        "SELECT * FROM auth_codes WHERE server_domain = ? ORDER BY recorded_at DESC LIMIT 1",
      )
      .bind(serverDomain)
      .first<AuthCodeRow>();
    return r ? rowToAuthCode(r) : undefined;
  }
  async listOutstandingByUsername(username: string, now: number) {
    const r = await this.db
      .prepare(
        "SELECT * FROM auth_codes WHERE username = ? AND status = 'active' AND expires_at > ?",
      )
      .bind(username, now)
      .all<AuthCodeRow>();
    return r.results.map(rowToAuthCode);
  }
}

export class D1ServerStorage implements ServerStorage {
  constructor(private db: D1Database) {}
  async put(rec: ServerRecord) {
    await this.db
      .prepare(
        `INSERT INTO servers (
          server_domain, username, identity_pubkey_hex, registered_at
        ) VALUES (?, ?, ?, ?)
        ON CONFLICT(server_domain) DO UPDATE SET
          username = excluded.username,
          identity_pubkey_hex = excluded.identity_pubkey_hex,
          registered_at = excluded.registered_at,
          revoked_at = NULL,
          revocation_reason = NULL`,
      )
      .bind(rec.serverDomain, rec.username, rec.identityPubKeyHex, rec.registeredAt)
      .run();
  }
  async get(serverDomain: string) {
    const r = await this.db
      .prepare("SELECT * FROM servers WHERE server_domain = ?")
      .bind(serverDomain)
      .first<ServerRow>();
    return r ? rowToServer(r) : undefined;
  }
  async listForUser(username: string) {
    const r = await this.db
      .prepare("SELECT * FROM servers WHERE username = ?")
      .bind(username)
      .all<ServerRow>();
    return r.results.map(rowToServer);
  }
  async listAll() {
    const r = await this.db
      .prepare("SELECT * FROM servers")
      .all<ServerRow>();
    return r.results.map(rowToServer);
  }
  async revoke(serverDomain: string, reason: string, at: number) {
    const r = await this.db
      .prepare(
        "UPDATE servers SET revoked_at = ?, revocation_reason = ? WHERE server_domain = ?",
      )
      .bind(at, reason, serverDomain)
      .run();
    return Boolean(r.meta.changes && r.meta.changes > 0);
  }
  async unrevoke(serverDomain: string) {
    const r = await this.db
      .prepare(
        "UPDATE servers SET revoked_at = NULL, revocation_reason = NULL WHERE server_domain = ? AND revoked_at IS NOT NULL",
      )
      .bind(serverDomain)
      .run();
    return Boolean(r.meta.changes && r.meta.changes > 0);
  }
}

interface RoutingRow {
  subdomain: string;
  username: string;
  rck_pubkey_hex: string;
  current_target_hex: string;
  registered_at: number;
  last_target_update: number;
  last_target_nonce: string;
}

function rowToRouting(r: RoutingRow): RoutingRecord {
  return {
    subdomain: r.subdomain,
    username: r.username,
    rckPubKeyHex: r.rck_pubkey_hex,
    currentTargetHex: r.current_target_hex,
    registeredAt: r.registered_at,
    lastTargetUpdate: r.last_target_update,
    lastTargetNonce: r.last_target_nonce ?? "",
  };
}

export class D1RoutingStorage implements RoutingStorage {
  constructor(private db: D1Database) {}
  async register(rec: RoutingRecord) {
    const existing = await this.db
      .prepare("SELECT * FROM routing WHERE subdomain = ?")
      .bind(rec.subdomain)
      .first<RoutingRow>();
    if (existing && existing.rck_pubkey_hex !== rec.rckPubKeyHex) {
      return { ok: false as const, reason: "subdomain already controlled by a different RCK" };
    }
    // The check above and this write are two calls: a second registration of the same name with
    // another RCK can land between them. The write itself therefore refuses to change the RCK of a
    // name that exists (the WHERE), and no change at all means someone else holds the name.
    const written = await this.db
      .prepare(
        `INSERT INTO routing (
          subdomain, username, rck_pubkey_hex,
          current_target_hex, registered_at, last_target_update, last_target_nonce
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(subdomain) DO UPDATE SET
          username = excluded.username,
          rck_pubkey_hex = excluded.rck_pubkey_hex,
          registered_at = excluded.registered_at
        WHERE routing.rck_pubkey_hex = excluded.rck_pubkey_hex`,
      )
      .bind(
        rec.subdomain,
        rec.username,
        rec.rckPubKeyHex,
        rec.currentTargetHex,
        rec.registeredAt,
        rec.lastTargetUpdate,
        rec.lastTargetNonce,
      )
      .run();
    if (!(written.meta.changes && written.meta.changes > 0)) {
      return { ok: false as const, reason: "subdomain already controlled by a different RCK" };
    }
    return { ok: true as const };
  }
  async get(subdomain: string) {
    const r = await this.db
      .prepare("SELECT * FROM routing WHERE subdomain = ?")
      .bind(subdomain)
      .first<RoutingRow>();
    return r ? rowToRouting(r) : undefined;
  }
  async replaceUnactivatedRck(
    subdomain: string,
    username: string,
    newRckPubKeyHex: string,
    at: number,
  ) {
    const result = await this.db
      .prepare(
        `UPDATE routing
         SET rck_pubkey_hex = ?, registered_at = ?, last_target_update = 0, last_target_nonce = ''
         WHERE subdomain = ? AND username = ? AND current_target_hex = '' AND rck_pubkey_hex <> ?`,
      )
      .bind(newRckPubKeyHex, at, subdomain, username, newRckPubKeyHex)
      .run();
    return Boolean(result.meta.changes && result.meta.changes > 0);
  }
  async setTarget(subdomain: string, newTargetHex: string, nonce: string, at: number) {
    const result = await this.db
      .prepare(
        `UPDATE routing
         SET current_target_hex = ?, last_target_update = ?, last_target_nonce = ?
         WHERE subdomain = ? AND (last_target_nonce = '' OR last_target_nonce < ?)`,
      )
      .bind(newTargetHex, at, nonce, subdomain, nonce)
      .run();
    if (result.meta.changes && result.meta.changes > 0) return { ok: true as const };
    const cur = await this.get(subdomain);
    if (!cur) return { ok: false as const, reason: "unknown subdomain" };
    return { ok: false as const, reason: "stale nonce (replay)" };
  }
  async release(subdomain: string) {
    await this.db
      .prepare("DELETE FROM routing WHERE subdomain = ?")
      .bind(subdomain)
      .run();
    return { ok: true as const };
  }
}

interface InstallEventRow {
  serial: string;
  seq: number;
  event_name: string;
  detail: string;
  posted_at: number;
}

export class D1InstallEventStorage implements InstallEventStorage {
  constructor(private db: D1Database) {}
  async put(rec: Omit<InstallEvent, "seq">) {
    const seqRow = await this.db
      .prepare("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM install_events WHERE serial = ?")
      .bind(rec.serial)
      .first<{ max_seq: number }>();
    const seq = (seqRow?.max_seq ?? 0) + 1;
    await this.db
      .prepare(
        `INSERT INTO install_events (serial, seq, event_name, detail, posted_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(rec.serial, seq, rec.eventName, rec.detail, rec.postedAt)
      .run();
    // Cap at 100 events per serial; oldest dropped first.
    await this.db
      .prepare(
        `DELETE FROM install_events
         WHERE serial = ? AND seq <= (
           SELECT MAX(seq) - 100 FROM install_events WHERE serial = ?
         )`,
      )
      .bind(rec.serial, rec.serial)
      .run();
    return { ok: true as const, seq };
  }
  async list(serial: string, sinceSeq = 0) {
    const r = await this.db
      .prepare(
        "SELECT * FROM install_events WHERE serial = ? AND seq > ? ORDER BY seq ASC",
      )
      .bind(serial, sinceSeq)
      .all<InstallEventRow>();
    return r.results.map((row) => ({
      serial: row.serial,
      seq: row.seq,
      eventName: row.event_name,
      detail: row.detail,
      postedAt: row.posted_at,
    }));
  }
}

interface ProvisionStatusRow {
  serial: string;
  server_domain: string | null;
  phase: string;
  detail: string | null;
  updated_at: number;
  history: string;
  server_seen?: string | null;
}

export class D1ProvisionStatusStorage implements ProvisionStatusStorage {
  constructor(private db: D1Database) {}
  async putProvisionStatus(
    serial: string,
    entry: { serverDomain?: string; phase: string; detail?: string; ts: number },
  ): Promise<void> {
    const existing = await this.db
      .prepare("SELECT history, server_domain FROM provision_status WHERE serial = ?")
      .bind(serial)
      .first<{ history: string; server_domain: string | null }>();
    let history: ProvisionStatusHistoryEntry[] = [];
    if (existing?.history) {
      try {
        const parsed = JSON.parse(existing.history);
        if (Array.isArray(parsed)) history = parsed as ProvisionStatusHistoryEntry[];
      } catch {
        history = [];
      }
    }
    history.push({
      phase: entry.phase,
      ts: entry.ts,
      ...(entry.detail !== undefined ? { detail: entry.detail } : {}),
    });
    // Preserve a previously-recorded server_domain when this report omits it.
    const serverDomain = entry.serverDomain ?? existing?.server_domain ?? null;
    await this.db
      .prepare(
        `INSERT INTO provision_status (serial, server_domain, phase, detail, updated_at, history)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(serial) DO UPDATE SET
           server_domain = excluded.server_domain,
           phase = excluded.phase,
           detail = excluded.detail,
           updated_at = excluded.updated_at,
           history = excluded.history`,
      )
      .bind(
        serial,
        serverDomain,
        entry.phase,
        entry.detail ?? null,
        entry.ts,
        JSON.stringify(history),
      )
      .run();
  }
  async getProvisionStatus(serial: string): Promise<ProvisionStatusRecord | null> {
    // #56 — swallow a missing-table / query failure and return null. This
    // lookup only ENRICHES the authoritative server list (the merged `/pods`);
    // it must never be the reason the list 500s or comes back empty.
    let r: ProvisionStatusRow | null;
    try {
      r = await this.db
        .prepare("SELECT * FROM provision_status WHERE serial = ?")
        .bind(serial)
        .first<ProvisionStatusRow>();
    } catch {
      return null;
    }
    if (!r) return null;
    let history: ProvisionStatusHistoryEntry[] = [];
    try {
      const parsed = JSON.parse(r.history);
      if (Array.isArray(parsed)) history = parsed as ProvisionStatusHistoryEntry[];
    } catch {
      history = [];
    }
    let serverSeen: ServerSeenEntry[] | undefined;
    try {
      const parsed = r.server_seen ? JSON.parse(r.server_seen) : null;
      if (Array.isArray(parsed)) serverSeen = parsed as ServerSeenEntry[];
    } catch {
      serverSeen = undefined;
    }
    return {
      serial: r.serial,
      serverDomain: r.server_domain ?? undefined,
      phase: r.phase,
      detail: r.detail ?? undefined,
      updatedAt: r.updated_at,
      history,
      ...(serverSeen ? { serverSeen } : {}),
    };
  }

  async addServerSeen(serial: string, entry: ServerSeenEntry, max: number): Promise<boolean> {
    const row = await this.db.prepare("SELECT server_seen FROM provision_status WHERE serial = ?").bind(serial).first<{ server_seen: string | null }>();
    if (!row) return false;
    let list: ServerSeenEntry[] = [];
    try {
      const parsed = row.server_seen ? JSON.parse(row.server_seen) : [];
      if (Array.isArray(parsed)) list = parsed as ServerSeenEntry[];
    } catch {
      list = [];
    }
    list = [...list.filter((e) => !(e.stkPubHex === entry.stkPubHex && e.macHex === entry.macHex)), entry].slice(-max);
    await this.db.prepare("UPDATE provision_status SET server_seen = ? WHERE serial = ?").bind(JSON.stringify(list), serial).run();
    return true;
  }
}

export class D1AuditEventStorage implements AuditEventStorage {
  constructor(private db: D1Database) {}
  async append(rec: Omit<AuditEventRecord, "seq">): Promise<AuditEventRecord> {
    const username = rec.username.toLowerCase();
    // v1.2 Phase 5 — the three account-type-aware columns are
    // NULLable on storage so pre-migration rows don't break; we bind
    // null when the caller didn't provide them.
    const r = await this.db
      .prepare(
        `INSERT INTO audit_events
           (username, event_kind, detail, device_prefix, posted_at,
            account_type_at_event, quarantine_until, recovery_method)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         RETURNING seq`,
      )
      .bind(
        username,
        rec.eventKind,
        rec.detail,
        rec.devicePrefix,
        rec.postedAt,
        rec.accountTypeAtEvent ?? null,
        rec.quarantineUntil ?? null,
        rec.recoveryMethod ?? null,
      )
      .first<{ seq: number }>();
    return { ...rec, username, seq: r?.seq ?? 0 };
  }
  async list(username: string, sinceSeq: number, limit: number): Promise<AuditEventRecord[]> {
    const u = username.toLowerCase();
    const r = await this.db
      .prepare(
        `SELECT seq, username, event_kind, detail, device_prefix, posted_at,
                account_type_at_event, quarantine_until, recovery_method
         FROM audit_events
         WHERE username = ? AND seq > ?
         ORDER BY seq DESC
         LIMIT ?`,
      )
      .bind(u, sinceSeq, limit)
      .all<{
        seq: number;
        username: string;
        event_kind: string;
        detail: string;
        device_prefix: string;
        posted_at: number;
        account_type_at_event: string | null;
        quarantine_until: number | null;
        recovery_method: string | null;
      }>();
    return (r.results ?? []).map((row) => {
      const base: AuditEventRecord = {
        seq: row.seq,
        username: row.username,
        eventKind: row.event_kind as AuditEventRecord["eventKind"],
        detail: row.detail,
        devicePrefix: row.device_prefix,
        postedAt: row.posted_at,
      };
      if (row.account_type_at_event !== null && row.account_type_at_event !== undefined) {
        base.accountTypeAtEvent = row.account_type_at_event as AuditEventRecord["accountTypeAtEvent"];
      }
      if (row.quarantine_until !== null && row.quarantine_until !== undefined) {
        base.quarantineUntil = row.quarantine_until;
      }
      if (row.recovery_method !== null && row.recovery_method !== undefined) {
        base.recoveryMethod = row.recovery_method as AuditEventRecord["recoveryMethod"];
      }
      return base;
    });
  }
}

export class D1UserServiceAliasStorage implements UserServiceAliasStorage {
  constructor(private db: D1Database) {}
  async upsert(rec: UserServiceAliasRecord): Promise<void> {
    const u = rec.username.toLowerCase();
    await this.db
      .prepare(
        `INSERT INTO user_service_aliases (username, service_id, display_label, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(username, service_id) DO UPDATE SET
           display_label = excluded.display_label,
           updated_at    = excluded.updated_at`,
      )
      .bind(u, rec.serviceId, rec.displayLabel, rec.createdAt, rec.updatedAt)
      .run();
  }
  async get(username: string, serviceId: string): Promise<UserServiceAliasRecord | undefined> {
    const r = await this.db
      .prepare(
        `SELECT username, service_id, display_label, created_at, updated_at
         FROM user_service_aliases WHERE username = ? AND service_id = ?`,
      )
      .bind(username.toLowerCase(), serviceId)
      .first<{ username: string; service_id: string; display_label: string; created_at: number; updated_at: number }>();
    return r ? {
      username: r.username,
      serviceId: r.service_id,
      displayLabel: r.display_label,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    } : undefined;
  }
  async listForUser(username: string): Promise<UserServiceAliasRecord[]> {
    const r = await this.db
      .prepare(
        `SELECT username, service_id, display_label, created_at, updated_at
         FROM user_service_aliases WHERE username = ?`,
      )
      .bind(username.toLowerCase())
      .all<{ username: string; service_id: string; display_label: string; created_at: number; updated_at: number }>();
    return (r.results ?? []).map((row) => ({
      username: row.username,
      serviceId: row.service_id,
      displayLabel: row.display_label,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));
  }
  async delete(username: string, serviceId: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM user_service_aliases WHERE username = ? AND service_id = ?")
      .bind(username.toLowerCase(), serviceId)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }
}

/** A code row of the names registry as the link record the handlers use. */
function nameToLink(r: NameRecord): VoiciLinkRecord {
  return {
    code: r.name,
    username: r.owner ?? "",
    ...(r.serviceId ? { serviceId: r.serviceId } : {}),
    targetUrl: r.target ?? "",
    createdAt: r.createdAt,
    ...(r.expiresAt !== null ? { expiresAt: r.expiresAt } : {}),
    ...(r.status === "retired" ? { retiredAt: r.statusChangedAt } : {}),
  };
}

/** A link row of the names registry as the custom-name record the handlers use. */
function nameToVoiciName(r: NameRecord): VoiciNameRecord {
  return {
    key: r.name,
    display: r.name,
    username: r.owner ?? "",
    serviceId: r.serviceId ?? "",
    state: r.status === "active" ? "live" : "retired",
    setAt: r.createdAt,
    lastActiveAt: r.lastActiveAt ?? r.createdAt,
    warned: r.warned,
    ...(r.status === "retired" ? { releasedAt: r.statusChangedAt } : {}),
    ...(r.status === "retired" && r.reason ? { releaseReason: r.reason as VoiciNameReleaseReason } : {}),
  };
}

/** Codes: `code` rows of the names registry (migration 0127). A code is never deleted, only retired (D7). */
export class D1VoiciLinkStorage implements VoiciLinkStorage {
  constructor(private db: D1Database) {}
  async insert(rec: VoiciLinkRecord) {
    try {
      await claimNameStatement(this.db, {
        name: rec.code,
        kind: "code",
        owner: rec.username.toLowerCase(),
        serviceId: rec.serviceId ?? null,
        target: rec.targetUrl,
        expiresAt: rec.expiresAt ?? null,
        at: rec.createdAt,
      }).run();
      return { ok: true as const };
    } catch (e) {
      // The registry's unique safety key is the only collision check: the caller mints another code.
      if (isUniqueViolation(e)) return { ok: false as const, reason: "code already taken" };
      throw e;
    }
  }
  async get(code: string): Promise<VoiciLinkRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT ${NAME_COLS} FROM names WHERE kind = 'code' AND name = ? AND status <> 'released' LIMIT 1`)
      .bind(code)
      .first<Parameters<typeof rowToName>[0]>();
    return r ? nameToLink(rowToName(r)) : undefined;
  }
  async getByService(username: string, serviceId: string): Promise<VoiciLinkRecord | undefined> {
    const r = await this.db
      .prepare(
        `SELECT ${NAME_COLS} FROM names
         WHERE kind = 'code' AND owner = ? AND service_id = ? AND status = 'active'
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
      )
      .bind(username.toLowerCase(), serviceId)
      .first<Parameters<typeof rowToName>[0]>();
    return r ? nameToLink(rowToName(r)) : undefined;
  }
  async retireByService(username: string, serviceId: string, at: number): Promise<number> {
    const r = await this.db
      .prepare("UPDATE names SET status = 'retired', reason = 'deleted', status_changed_at = ? WHERE kind = 'code' AND owner = ? AND service_id = ? AND status = 'active'")
      .bind(at, username.toLowerCase(), serviceId)
      .run();
    return r.meta?.changes ?? 0;
  }
  async retireAllForUser(username: string, at: number): Promise<number> {
    const r = await this.db
      .prepare("UPDATE names SET status = 'retired', reason = 'deleted', status_changed_at = ? WHERE kind = 'code' AND owner = ? AND service_id IS NOT NULL AND status = 'active'")
      .bind(at, username.toLowerCase())
      .run();
    return r.meta?.changes ?? 0;
  }
  async retireExpired(before: number): Promise<number> {
    const r = await this.db
      .prepare("UPDATE names SET status = 'retired', reason = 'expired', status_changed_at = ?1 WHERE kind = 'code' AND status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1")
      .bind(before)
      .run();
    return r.meta?.changes ?? 0;
  }
}

/** Custom link names: `link` rows of the names registry (migration 0127); the change log stays in voici_name_changes. */
export class D1VoiciNameStorage implements VoiciNameStorage {
  constructor(private db: D1Database) {}
  private async one(sql: string, ...binds: unknown[]): Promise<VoiciNameRecord | undefined> {
    const r = await this.db.prepare(sql).bind(...binds).first<Parameters<typeof rowToName>[0]>();
    return r ? nameToVoiciName(rowToName(r)) : undefined;
  }
  private async many(sql: string, ...binds: unknown[]): Promise<VoiciNameRecord[]> {
    const rs = await this.db.prepare(sql).bind(...binds).all<Parameters<typeof rowToName>[0]>();
    return (rs.results ?? []).map((r) => nameToVoiciName(rowToName(r)));
  }
  async get(name: string) {
    return this.one(`SELECT ${NAME_COLS} FROM names WHERE kind = 'link' AND name = ? AND status <> 'released' LIMIT 1`, name);
  }
  async getLiveByService(username: string, serviceId: string) {
    return this.one(
      `SELECT ${NAME_COLS} FROM names WHERE kind = 'link' AND owner = ? AND service_id = ? AND status = 'active' ORDER BY id LIMIT 1`,
      username.toLowerCase(),
      serviceId,
    );
  }
  async listLive(username: string) {
    return this.many(`SELECT ${NAME_COLS} FROM names WHERE kind = 'link' AND owner = ? AND status = 'active' ORDER BY created_at, id`, username.toLowerCase());
  }
  async countLive(username: string) {
    const r = await this.db
      .prepare("SELECT COUNT(*) AS n FROM names WHERE kind = 'link' AND owner = ? AND status = 'active'")
      .bind(username.toLowerCase())
      .first<{ n: number }>();
    return r?.n ?? 0;
  }
  async claim(rec: VoiciNameRecord, opts: { maxLive?: number } = {}) {
    const n = {
      name: rec.display.toLowerCase(),
      kind: "link" as const,
      owner: rec.username.toLowerCase(),
      serviceId: rec.serviceId,
      lastActiveAt: rec.lastActiveAt,
      at: rec.setAt,
    };
    try {
      if (opts.maxLive === undefined) {
        await claimNameStatement(this.db, n).run();
        return { ok: true as const };
      }
      const r = await this.db
        .prepare(
          `INSERT INTO names (name, safety_key, kind, status, owner, service_id, target, expires_at, last_active_at, warned, created_at, status_changed_at)
           SELECT ?1, ?2, 'link', 'active', ?3, ?4, NULL, NULL, ?5, 0, ?6, ?6
            WHERE (SELECT COUNT(*) FROM names WHERE kind = 'link' AND owner = ?3 AND status = 'active' AND service_id IS NOT ?4) < ?7`,
        )
        .bind(n.name, voiciNameKey(n.name), n.owner, n.serviceId, n.lastActiveAt, n.at, opts.maxLive)
        .run();
      return (r.meta?.changes ?? 0) > 0 ? { ok: true as const } : { ok: false as const, reason: "limit" as const };
    } catch (e) {
      if (isUniqueViolation(e)) return { ok: false as const, reason: "taken" as const };
      throw e;
    }
  }
  async release(username: string, serviceId: string, reason: VoiciNameReleaseReason, at: number, key?: string) {
    const cur =
      key === undefined
        ? await this.getLiveByService(username, serviceId)
        : await this.one(
            `SELECT ${NAME_COLS} FROM names WHERE kind = 'link' AND name = ? AND owner = ? AND service_id = ? AND status = 'active' LIMIT 1`,
            key,
            username.toLowerCase(),
            serviceId,
          );
    if (!cur) return undefined;
    const r = await this.db
      .prepare("UPDATE names SET status = 'retired', reason = ?, status_changed_at = ? WHERE kind = 'link' AND name = ? AND status = 'active'")
      .bind(reason, at, cur.key)
      .run();
    if ((r.meta?.changes ?? 0) === 0) return undefined;
    return { ...cur, state: "retired" as const, releasedAt: at, releaseReason: reason };
  }
  async releaseAllForUser(username: string, reason: VoiciNameReleaseReason, at: number) {
    const r = await this.db
      .prepare("UPDATE names SET status = 'retired', reason = ?, status_changed_at = ? WHERE kind = 'link' AND owner = ? AND status = 'active'")
      .bind(reason, at, username.toLowerCase())
      .run();
    return r.meta?.changes ?? 0;
  }
  async listLivePage(offset: number, limit: number) {
    return this.many(`SELECT ${NAME_COLS} FROM names WHERE kind = 'link' AND status = 'active' ORDER BY name LIMIT ? OFFSET ?`, limit, offset);
  }
  async countAllLive() {
    const r = await this.db.prepare("SELECT COUNT(*) AS n FROM names WHERE kind = 'link' AND status = 'active'").first<{ n: number }>();
    return r?.n ?? 0;
  }
  async markActive(key: string, at: number) {
    await this.db.prepare("UPDATE names SET last_active_at = ?, warned = 0 WHERE kind = 'link' AND name = ? AND status = 'active'").bind(at, key).run();
  }
  async setWarned(key: string, warned: number) {
    await this.db.prepare("UPDATE names SET warned = ? WHERE kind = 'link' AND name = ? AND status = 'active'").bind(warned, key).run();
  }
  async recordChange(username: string, serviceId: string, at: number, nonce: string, kind: VoiciNameChangeKind = { op: "set", counted: true }) {
    await this.db
      .prepare("INSERT INTO voici_name_changes (username, service_id, at, nonce, op, counted) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(username.toLowerCase(), serviceId, at, nonce, kind.op, kind.counted ? 1 : 0)
      .run();
  }
  async nonceUsed(nonce: string) {
    const r = await this.db.prepare("SELECT 1 AS x FROM voici_name_changes WHERE nonce = ? LIMIT 1").bind(nonce).first<{ x: number }>();
    return r !== null && r !== undefined;
  }
  async changesForService(username: string, serviceId: string, since: number) {
    const rs = await this.db
      .prepare("SELECT at FROM voici_name_changes WHERE username = ? AND service_id = ? AND at >= ? AND counted = 1 ORDER BY at")
      .bind(username.toLowerCase(), serviceId, since)
      .all<{ at: number }>();
    return (rs.results ?? []).map((x) => x.at);
  }
  async lastChangeForService(username: string, serviceId: string): Promise<VoiciNameChange | undefined> {
    const r = await this.db
      .prepare("SELECT at, op, counted FROM voici_name_changes WHERE username = ? AND service_id = ? ORDER BY at DESC, rowid DESC LIMIT 1")
      .bind(username.toLowerCase(), serviceId)
      .first<{ at: number; op: string; counted: number }>();
    return r ? { at: r.at, op: r.op === "clear" ? "clear" : "set", counted: r.counted !== 0 } : undefined;
  }
  async claimsForUser(username: string, since: number) {
    const rs = await this.db
      .prepare("SELECT at FROM voici_name_changes WHERE username = ? AND op = 'set' AND at >= ? ORDER BY at")
      .bind(username.toLowerCase(), since)
      .all<{ at: number }>();
    return (rs.results ?? []).map((x) => x.at);
  }
  async countChangesForUser(username: string, since: number) {
    const r = await this.db
      .prepare("SELECT COUNT(*) AS n FROM voici_name_changes WHERE username = ? AND at >= ?")
      .bind(username.toLowerCase(), since)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }
  async pruneChanges(before: number) {
    const r = await this.db.prepare("DELETE FROM voici_name_changes WHERE at < ?").bind(before).run();
    return r.meta?.changes ?? 0;
  }
}

type DiskBackupRow = {
  server_domain: string;
  keyslot_gen: number;
  server_id: string;
  account_id: string;
  umk_epoch: number;
  wire_json: string;
  manifest_json: string;
  stored_at: number;
};

const diskBackupRec = (r: DiskBackupRow): SealedLuksKeyRecord => ({
  serverDomain: r.server_domain,
  keyslotGen: r.keyslot_gen,
  serverId: r.server_id,
  accountId: r.account_id,
  umkEpoch: r.umk_epoch,
  wireJson: r.wire_json,
  manifestJson: r.manifest_json,
  storedAt: r.stored_at,
});

export class D1LuksKeyStorage implements LuksKeyStorage {
  constructor(private db: D1Database) {}
  async putSealed(rec: SealedLuksKeyRecord): Promise<PutSealedOutcome> {
    const newest = await this.db
      .prepare("SELECT MAX(keyslot_gen) AS g FROM disk_backups WHERE server_domain = ?")
      .bind(rec.serverDomain)
      .first<{ g: number | null }>();
    if (newest?.g != null && rec.keyslotGen < newest.g) return "older-generation";
    // The insert lands only for a new generation, or a re-seal of the same one for an epoch at least as new; the
    // prune in the same batch keeps this generation and the one before it.
    const [put] = await this.db.batch([
      this.db
        .prepare(
          `INSERT INTO disk_backups (server_domain, keyslot_gen, server_id, account_id, umk_epoch, wire_json, manifest_json, stored_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(server_domain, keyslot_gen) DO UPDATE SET
             server_id = excluded.server_id, account_id = excluded.account_id, umk_epoch = excluded.umk_epoch,
             wire_json = excluded.wire_json, manifest_json = excluded.manifest_json, stored_at = excluded.stored_at
           WHERE excluded.umk_epoch >= disk_backups.umk_epoch`,
        )
        .bind(rec.serverDomain, rec.keyslotGen, rec.serverId, rec.accountId, rec.umkEpoch, rec.wireJson, rec.manifestJson, rec.storedAt),
      this.db
        .prepare(
          `DELETE FROM disk_backups WHERE server_domain = ?1 AND keyslot_gen < (
             SELECT MAX(keyslot_gen) FROM disk_backups WHERE server_domain = ?1) - 1`,
        )
        .bind(rec.serverDomain),
    ]);
    const changed = put?.meta?.changes;
    return changed === undefined || changed > 0 ? "kept" : "older-epoch";
  }
  async listSealed(serverDomain: string): Promise<SealedLuksKeyRecord[]> {
    const r = await this.db
      .prepare("SELECT * FROM disk_backups WHERE server_domain = ? ORDER BY keyslot_gen DESC LIMIT 2")
      .bind(serverDomain)
      .all<DiskBackupRow>();
    return (r.results ?? []).map(diskBackupRec);
  }
  async deleteSealed(serverDomain: string): Promise<void> {
    await this.db.batch([
      this.db.prepare("DELETE FROM disk_backups WHERE server_domain = ?").bind(serverDomain),
      this.db.prepare("DELETE FROM disk_keyslots WHERE server_domain = ?").bind(serverDomain),
    ]);
  }
  async putKeyslot(rec: DiskKeyslotRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO disk_keyslots (server_domain, keyslot_gen, report_json, reported_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(server_domain) DO UPDATE SET
           keyslot_gen = excluded.keyslot_gen, report_json = excluded.report_json, reported_at = excluded.reported_at
         WHERE excluded.keyslot_gen >= disk_keyslots.keyslot_gen`,
      )
      .bind(rec.serverDomain, rec.keyslotGen, rec.reportJson, rec.reportedAt)
      .run();
  }
  async getKeyslot(serverDomain: string): Promise<DiskKeyslotRecord | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM disk_keyslots WHERE server_domain = ?")
      .bind(serverDomain)
      .first<{ server_domain: string; keyslot_gen: number; report_json: string; reported_at: number }>();
    return r ? { serverDomain: r.server_domain, keyslotGen: r.keyslot_gen, reportJson: r.report_json, reportedAt: r.reported_at } : undefined;
  }
}

export class D1AutoUnlockLeaseStorage implements AutoUnlockLeaseStorage {
  constructor(private readonly db: D1Database) {}

  async put(rec: AutoUnlockLeaseRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO auto_unlock_leases
           (server_domain, lease_id, unlock_key_hex, multi_use, deposited_at, expires_at)
         VALUES (?,?,?,?,?,?)
         ON CONFLICT(server_domain, lease_id) DO UPDATE SET
           unlock_key_hex = excluded.unlock_key_hex,
           multi_use = excluded.multi_use,
           deposited_at = excluded.deposited_at,
           expires_at = excluded.expires_at`,
      )
      .bind(
        rec.serverDomain,
        rec.leaseId,
        rec.unlockKeyHex,
        rec.multiUse ? 1 : 0,
        rec.depositedAt,
        rec.expiresAt,
      )
      .run();
  }

  async consume(
    serverDomain: string,
    now: number,
  ): Promise<AutoUnlockLeaseRecord | undefined> {
    // Pick the freshest non-expired row. There's a small race when two
    // boot stages call simultaneously — single-server production case
    // where this can't happen, so we accept it. GC of expired rows
    // happens here too so the table doesn't grow unbounded.
    await this.db
      .prepare("DELETE FROM auto_unlock_leases WHERE server_domain = ? AND expires_at <= ?")
      .bind(serverDomain, now)
      .run();
    const r = await this.db
      .prepare(
        "SELECT * FROM auto_unlock_leases WHERE server_domain = ? ORDER BY deposited_at DESC LIMIT 1",
      )
      .bind(serverDomain)
      .first<{
        server_domain: string;
        lease_id: string;
        unlock_key_hex: string;
        multi_use: number;
        deposited_at: number;
        expires_at: number;
      }>();
    if (!r) return undefined;
    if (r.multi_use === 0) {
      await this.db
        .prepare("DELETE FROM auto_unlock_leases WHERE server_domain = ? AND lease_id = ?")
        .bind(serverDomain, r.lease_id)
        .run();
    }
    return {
      serverDomain: r.server_domain,
      leaseId: r.lease_id,
      unlockKeyHex: r.unlock_key_hex,
      multiUse: r.multi_use === 1,
      depositedAt: r.deposited_at,
      expiresAt: r.expires_at,
    };
  }

  async revoke(serverDomain: string, leaseId: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM auto_unlock_leases WHERE server_domain = ? AND lease_id = ?")
      .bind(serverDomain, leaseId)
      .run();
    // D1's `meta.changes` reports rows affected. Older bindings may not
    // expose it; fall back to assuming success when undefined.
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }

  async list(
    serverDomain: string,
    now: number,
  ): Promise<AutoUnlockLeaseRecord[]> {
    const r = await this.db
      .prepare(
        "SELECT * FROM auto_unlock_leases WHERE server_domain = ? AND expires_at > ? ORDER BY deposited_at DESC",
      )
      .bind(serverDomain, now)
      .all<{
        server_domain: string;
        lease_id: string;
        unlock_key_hex: string;
        multi_use: number;
        deposited_at: number;
        expires_at: number;
      }>();
    return (r.results ?? []).map((row) => ({
      serverDomain: row.server_domain,
      leaseId: row.lease_id,
      unlockKeyHex: row.unlock_key_hex,
      multiUse: row.multi_use === 1,
      depositedAt: row.deposited_at,
      expiresAt: row.expires_at,
    }));
  }
}

interface SecretMailboxRow {
  server_domain: string;
  username: string;
  request_nonce_hex: string;
  stk_pub_hex: string;
  purpose: string;
  request_issued_at: number;
  request_signature_hex: string;
  device_info_json: string | null;
  posted_at: number;
  expires_at: number;
  last_push_at: number;
  response_sealed_hex: string | null;
  response_issued_at: number | null;
  responded_at: number | null;
  consumed_at: number | null;
}

function rowToSecretMailbox(r: SecretMailboxRow): SecretMailboxRecord {
  return {
    serverDomain: r.server_domain,
    username: r.username,
    requestNonceHex: r.request_nonce_hex,
    stkPubHex: r.stk_pub_hex,
    purpose: r.purpose as SecretMailboxPurpose,
    requestIssuedAt: r.request_issued_at,
    requestSignatureHex: r.request_signature_hex,
    deviceInfoJson: r.device_info_json,
    postedAt: r.posted_at,
    expiresAt: r.expires_at,
    lastPushAt: r.last_push_at,
    responseSealedHex: r.response_sealed_hex,
    responseIssuedAt: r.response_issued_at,
    respondedAt: r.responded_at,
    consumedAt: r.consumed_at,
  };
}

export class D1SecretMailboxStorage implements SecretMailboxStorage {
  constructor(private readonly db: D1Database) {}

  async putRequest(rec: SecretMailboxRecord) {
    // The PRIMARY KEY (server_domain, request_nonce_hex) enforces the
    // single-use nonce at the DB level. We catch the surfaced
    // UNIQUE/PRIMARY-KEY message rather than read-then-write so the
    // reason string is byte-identical to the InMemory adapter.
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                   NULL, NULL, NULL, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.purpose,
          rec.requestIssuedAt,
          rec.requestSignatureHex,
          rec.deviceInfoJson,
          rec.postedAt,
          rec.expiresAt,
          rec.lastPushAt,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  async getRequest(serverDomain: string, requestNonceHex: string) {
    const r = await this.db
      .prepare(
        "SELECT * FROM secret_mailbox WHERE server_domain = ?1 AND request_nonce_hex = ?2",
      )
      .bind(serverDomain, requestNonceHex)
      .first<SecretMailboxRow>();
    return r ? rowToSecretMailbox(r) : undefined;
  }

  async listPendingForUser(username: string, now: number, limit = 50) {
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE username = ?1
           AND expires_at > ?2
           AND response_sealed_hex IS NULL
           AND consumed_at IS NULL
         ORDER BY posted_at DESC
         LIMIT ?3`,
      )
      .bind(username.toLowerCase(), now, Math.max(0, limit))
      .all<SecretMailboxRow>();
    return (r.results ?? []).map(rowToSecretMailbox);
  }

  async touchLastPushAt(serverDomain: string, requestNonceHex: string, at: number) {
    await this.db
      .prepare(
        "UPDATE secret_mailbox SET last_push_at = ?1 WHERE server_domain = ?2 AND request_nonce_hex = ?3",
      )
      .bind(at, serverDomain, requestNonceHex)
      .run();
  }

  async refreshExpiry(serverDomain: string, requestNonceHex: string, expiresAt: number) {
    await this.db
      .prepare(
        "UPDATE secret_mailbox SET expires_at = ?1 WHERE server_domain = ?2 AND request_nonce_hex = ?3",
      )
      .bind(expiresAt, serverDomain, requestNonceHex)
      .run();
  }

  async putResponse(
    serverDomain: string,
    requestNonceHex: string,
    responseSealedHex: string,
    responseIssuedAt: number,
    now: number,
  ) {
    const existing = await this.db
      .prepare(
        "SELECT response_sealed_hex, expires_at FROM secret_mailbox WHERE server_domain = ?1 AND request_nonce_hex = ?2",
      )
      .bind(serverDomain, requestNonceHex)
      .first<{ response_sealed_hex: string | null; expires_at: number }>();
    if (!existing || existing.expires_at <= now) {
      return { ok: false as const, reason: "unknown request" };
    }
    if (existing.response_sealed_hex !== null) {
      return { ok: false as const, reason: "already answered" };
    }
    // Conditional UPDATE — write-once even under a concurrent second
    // device: the WHERE response_sealed_hex IS NULL loses the race.
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox
         SET response_sealed_hex = ?1, response_issued_at = ?2, responded_at = ?3
         WHERE server_domain = ?4 AND request_nonce_hex = ?5
           AND response_sealed_hex IS NULL`,
      )
      .bind(responseSealedHex, responseIssuedAt, now, serverDomain, requestNonceHex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) {
      return { ok: false as const, reason: "already answered" };
    }
    return { ok: true as const };
  }

  async consumeResponse(serverDomain: string, requestNonceHex: string, now: number) {
    const r = await this.db
      .prepare(
        "SELECT * FROM secret_mailbox WHERE server_domain = ?1 AND request_nonce_hex = ?2",
      )
      .bind(serverDomain, requestNonceHex)
      .first<SecretMailboxRow>();
    if (!r) return undefined;
    if (r.expires_at <= now) {
      await this.db
        .prepare("DELETE FROM secret_mailbox WHERE server_domain = ?1 AND request_nonce_hex = ?2")
        .bind(serverDomain, requestNonceHex)
        .run();
      return undefined;
    }
    if (r.response_sealed_hex === null || r.consumed_at !== null) return undefined;
    // Single-use release — the conditional WHERE consumed_at IS NULL
    // makes a concurrent double-consume return at-most-once.
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, requestNonceHex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    return rowToSecretMailbox({ ...r, consumed_at: now });
  }

  // ── Deposit-on-unlock pairing lane (purpose:"pairing") ────────────────
  async putPairingDeposit(rec: PairingDepositRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, 'pairing', ?5, '',
                   NULL, ?5, ?6, 0, ?7, ?5, ?5, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.issuedAt,
          rec.expiresAt,
          rec.sealedHex.toLowerCase(),
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  async consumePairingDeposit(serverDomain: string, now: number) {
    // GC expired pairing rows for this domain first (best-effort).
    await this.db
      .prepare(
        "DELETE FROM secret_mailbox WHERE server_domain = ?1 AND purpose = 'pairing' AND expires_at <= ?2",
      )
      .bind(serverDomain, now)
      .run();
    // Freshest un-consumed, un-expired pairing deposit.
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = 'pairing'
           AND expires_at > ?2 AND consumed_at IS NULL
           AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, now)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    // Single-use release — the conditional WHERE consumed_at IS NULL makes a
    // concurrent double-consume return at-most-once.
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, r.request_nonce_hex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }

  async putEntitlementDeposit(rec: PairingDepositRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, 'entitlement-deposit', ?5, '',
                   NULL, ?5, ?6, 0, ?7, ?5, ?5, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.issuedAt,
          rec.expiresAt,
          // PUBLIC IRK-signed entitlement carrier (not sealed) — see types.ts.
          rec.sealedHex.toLowerCase(),
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  async consumeEntitlementDeposit(serverDomain: string, now: number) {
    // GC expired entitlement-deposit rows for this domain first (best-effort).
    await this.db
      .prepare(
        "DELETE FROM secret_mailbox WHERE server_domain = ?1 AND purpose = 'entitlement-deposit' AND expires_at <= ?2",
      )
      .bind(serverDomain, now)
      .run();
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = 'entitlement-deposit'
           AND expires_at > ?2 AND consumed_at IS NULL
           AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, now)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, r.request_nonce_hex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }

  // ── Account-death content-wipe lane (purpose:"self-delete") ───────────
  async putSelfDeleteDeposit(rec: PairingDepositRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, 'self-delete', ?5, '',
                   NULL, ?5, ?6, 0, ?7, ?5, ?5, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.issuedAt,
          rec.expiresAt,
          // PUBLIC owner-IRK-signed servers-self-delete order carrier — see types.ts.
          rec.sealedHex.toLowerCase(),
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  async getSelfDeleteDeposit(serverDomain: string, stkPubHex: string, now: number) {
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = 'self-delete' AND stk_pub_hex = ?2
           AND expires_at > ?3 AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, stkPubHex.toLowerCase(), now)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }

  async consumeSelfDeleteDeposit(serverDomain: string, now: number) {
    // GC expired self-delete rows for this domain first (best-effort).
    await this.db
      .prepare(
        "DELETE FROM secret_mailbox WHERE server_domain = ?1 AND purpose = 'self-delete' AND expires_at <= ?2",
      )
      .bind(serverDomain, now)
      .run();
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = 'self-delete'
           AND expires_at > ?2 AND consumed_at IS NULL
           AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, now)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, r.request_nonce_hex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }

  // ── Secret-free-recipe SWK delivery lane (purpose:"swk") ──────────────
  async putSwkDeposit(rec: PairingDepositRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, 'swk', ?5, '',
                   NULL, ?5, ?6, 0, ?7, ?5, ?5, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.issuedAt,
          rec.expiresAt,
          // SEALED SWK-delivery carrier — the box unseals it with its identity key.
          rec.sealedHex.toLowerCase(),
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  async pendingDepositPurposes(serverDomain: string, now: number): Promise<string[]> {
    const r = await this.db
      .prepare(
        `SELECT DISTINCT purpose FROM secret_mailbox
         WHERE server_domain = ?1
           AND purpose IN ('pairing','entitlement-deposit','swk','cgk','update','self-delete','rekey')
           AND expires_at > ?2 AND response_sealed_hex IS NOT NULL
           AND (consumed_at IS NULL OR purpose = 'self-delete')`,
      )
      .bind(serverDomain, now)
      .all<{ purpose: string }>();
    return r.results.map((x) => x.purpose).sort();
  }

  async consumeSwkDeposit(serverDomain: string, now: number) {
    // GC expired swk rows for this domain first (best-effort).
    await this.db
      .prepare(
        "DELETE FROM secret_mailbox WHERE server_domain = ?1 AND purpose = 'swk' AND expires_at <= ?2",
      )
      .bind(serverDomain, now)
      .run();
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = 'swk'
           AND expires_at > ?2 AND consumed_at IS NULL
           AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, now)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, r.request_nonce_hex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }

  // ── CGK delivery lane (purpose:"cgk") — Phase 6 ───────────────────────
  async putCgkDeposit(rec: PairingDepositRecord) {
    return this.putGenericDeposit(rec, "cgk");
  }

  async consumeCgkDeposit(serverDomain: string, now: number) {
    return this.consumeGenericDeposit(serverDomain, now, "cgk");
  }

  // ── Admin-authorized server-update order lane (purpose:"update") ───────
  async putUpdateDeposit(rec: PairingDepositRecord) {
    return this.putGenericDeposit(rec, "update");
  }

  async consumeUpdateDeposit(serverDomain: string, now: number) {
    return this.consumeGenericDeposit(serverDomain, now, "update");
  }

  async putRekeyDeposit(rec: PairingDepositRecord) {
    return this.putGenericDeposit(rec, "rekey");
  }

  async consumeRekeyDeposit(serverDomain: string, now: number) {
    return this.consumeGenericDeposit(serverDomain, now, "rekey");
  }

  // Shared deposit-lane helpers — the SWK/cgk/update lanes are identical
  // store-and-forward shapes on `secret_mailbox`, distinguished only by purpose
  // (no migration — the column is plain TEXT, the SWK lane already inserts a
  // literal). Parameterized so a new lane is one purpose string.
  private async putGenericDeposit(
    rec: PairingDepositRecord,
    purpose: "cgk" | "update" | "rekey",
  ) {
    try {
      await this.db
        .prepare(
          `INSERT INTO secret_mailbox
             (server_domain, username, request_nonce_hex, stk_pub_hex,
              purpose, request_issued_at, request_signature_hex,
              device_info_json, posted_at, expires_at, last_push_at,
              response_sealed_hex, response_issued_at, responded_at,
              consumed_at)
           VALUES (?1, ?2, ?3, ?4, ?8, ?5, '',
                   NULL, ?5, ?6, 0, ?7, ?5, ?5, NULL)`,
        )
        .bind(
          rec.serverDomain,
          rec.username.toLowerCase(),
          rec.requestNonceHex,
          rec.stkPubHex.toLowerCase(),
          rec.issuedAt,
          rec.expiresAt,
          rec.sealedHex.toLowerCase(),
          purpose,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate nonce" };
      }
      throw e;
    }
  }

  private async consumeGenericDeposit(
    serverDomain: string,
    now: number,
    purpose: "cgk" | "update" | "rekey",
  ) {
    await this.db
      .prepare(
        "DELETE FROM secret_mailbox WHERE server_domain = ?1 AND purpose = ?3 AND expires_at <= ?2",
      )
      .bind(serverDomain, now, purpose)
      .run();
    const r = await this.db
      .prepare(
        `SELECT * FROM secret_mailbox
         WHERE server_domain = ?1 AND purpose = ?3
           AND expires_at > ?2 AND consumed_at IS NULL
           AND response_sealed_hex IS NOT NULL
         ORDER BY posted_at DESC LIMIT 1`,
      )
      .bind(serverDomain, now, purpose)
      .first<SecretMailboxRow>();
    if (!r || r.response_sealed_hex === null) return undefined;
    const w = await this.db
      .prepare(
        `UPDATE secret_mailbox SET consumed_at = ?1
         WHERE server_domain = ?2 AND request_nonce_hex = ?3 AND consumed_at IS NULL`,
      )
      .bind(now, serverDomain, r.request_nonce_hex)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return undefined;
    if (purpose === "update") {
      // An older order is one the owner superseded; left in the lane it would be
      // served next and could apply after a rollback.
      await this.db
        .prepare(
          `UPDATE secret_mailbox SET consumed_at = ?1
           WHERE server_domain = ?2 AND purpose = 'update' AND consumed_at IS NULL AND posted_at <= ?3`,
        )
        .bind(now, serverDomain, r.posted_at)
        .run();
    }
    return {
      serverDomain: r.server_domain,
      username: r.username,
      requestNonceHex: r.request_nonce_hex,
      stkPubHex: r.stk_pub_hex,
      sealedHex: r.response_sealed_hex,
      issuedAt: r.request_issued_at,
      expiresAt: r.expires_at,
    };
  }
}

interface ServerTransferRow {
  server_domain: string;
  giver_username: string;
  transfer_nonce: string;
  giver_irk_pub_hex: string;
  issued_at: number;
  expires_at: number;
  offer_signature_hex: string;
  claimed_at: number | null;
  acquirer_username: string | null;
  acquirer_irk_pub_hex: string | null;
  claim_issued_at: number | null;
  claim_signature_hex: string | null;
  disk_key_handoff_hex: string | null;
  disk_key_handoff_at: number | null;
  acquirer_admin_root_pub_hex: string | null;
  admin_handoff_old_root_hex: string | null;
  admin_handoff_new_root_hex: string | null;
  admin_handoff_issued_at: number | null;
  admin_handoff_sig_hex: string | null;
  rehome_auth_issued_at: number | null;
  rehome_auth_sig_hex: string | null;
}

function rowToServerTransfer(r: ServerTransferRow): ServerTransferRecord {
  return {
    serverDomain: r.server_domain,
    giverUsername: r.giver_username,
    transferNonce: r.transfer_nonce,
    giverIrkPubHex: r.giver_irk_pub_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    offerSignatureHex: r.offer_signature_hex,
    claimedAt: r.claimed_at,
    acquirerUsername: r.acquirer_username,
    acquirerIrkPubHex: r.acquirer_irk_pub_hex,
    claimIssuedAt: r.claim_issued_at,
    claimSignatureHex: r.claim_signature_hex,
    diskKeyHandoffHex: r.disk_key_handoff_hex ?? null,
    diskKeyHandoffAt: r.disk_key_handoff_at ?? null,
    acquirerAdminRootPubHex: r.acquirer_admin_root_pub_hex ?? null,
    adminHandoffOldRootHex: r.admin_handoff_old_root_hex ?? null,
    adminHandoffNewRootHex: r.admin_handoff_new_root_hex ?? null,
    adminHandoffIssuedAt: r.admin_handoff_issued_at ?? null,
    adminHandoffSigHex: r.admin_handoff_sig_hex ?? null,
    rehomeAuthIssuedAt: r.rehome_auth_issued_at ?? null,
    rehomeAuthSigHex: r.rehome_auth_sig_hex ?? null,
  };
}

export class D1ServerTransferStorage implements ServerTransferStorage {
  constructor(private readonly db: D1Database) {}

  async putOffer(rec: ServerTransferRecord): Promise<void> {
    // One offer per box — INSERT OR REPLACE on the server_domain PK so a
    // re-issued offer overwrites any prior unclaimed row.
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO server_transfers
           (server_domain, giver_username, transfer_nonce, giver_irk_pub_hex,
            issued_at, expires_at, offer_signature_hex,
            claimed_at, acquirer_username, acquirer_irk_pub_hex,
            claim_issued_at, claim_signature_hex, acquirer_admin_root_pub_hex,
            admin_handoff_old_root_hex, admin_handoff_new_root_hex,
            admin_handoff_issued_at, admin_handoff_sig_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)`,
      )
      .bind(
        rec.serverDomain,
        rec.giverUsername.toLowerCase(),
        rec.transferNonce.toLowerCase(),
        rec.giverIrkPubHex.toLowerCase(),
        rec.issuedAt,
        rec.expiresAt,
        rec.offerSignatureHex.toLowerCase(),
        rec.claimedAt,
        rec.acquirerUsername === null ? null : rec.acquirerUsername.toLowerCase(),
        rec.acquirerIrkPubHex === null ? null : rec.acquirerIrkPubHex.toLowerCase(),
        rec.claimIssuedAt,
        rec.claimSignatureHex === null ? null : rec.claimSignatureHex.toLowerCase(),
        rec.acquirerAdminRootPubHex === null ? null : rec.acquirerAdminRootPubHex.toLowerCase(),
        rec.adminHandoffOldRootHex === null ? null : rec.adminHandoffOldRootHex.toLowerCase(),
        rec.adminHandoffNewRootHex === null ? null : rec.adminHandoffNewRootHex.toLowerCase(),
        rec.adminHandoffIssuedAt,
        rec.adminHandoffSigHex === null ? null : rec.adminHandoffSigHex.toLowerCase(),
      )
      .run();
  }

  async getOffer(serverDomain: string, now: number): Promise<ServerTransferRecord | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM server_transfers WHERE server_domain = ?1")
      .bind(serverDomain)
      .first<ServerTransferRow>();
    if (!r) return undefined;
    // GC an unclaimed offer past its TTL; keep a claimed row so the giver's
    // phone can still complete the re-seal after expiry.
    if (r.claimed_at === null && r.expires_at <= now) {
      await this.db
        .prepare("DELETE FROM server_transfers WHERE server_domain = ?1 AND claimed_at IS NULL")
        .bind(serverDomain)
        .run();
      return undefined;
    }
    return rowToServerTransfer(r);
  }

  async claim(
    serverDomain: string,
    transferNonce: string,
    acquirerUsername: string,
    acquirerIrkPubHex: string,
    acquirerAdminRootPubHex: string,
    claimIssuedAt: number,
    claimSignatureHex: string,
    now: number,
  ): Promise<{ ok: true; record: ServerTransferRecord } | { ok: false; reason: string }> {
    const r = await this.db
      .prepare("SELECT * FROM server_transfers WHERE server_domain = ?1")
      .bind(serverDomain)
      .first<ServerTransferRow>();
    if (!r) return { ok: false as const, reason: "no offer" };
    if (r.claimed_at !== null) return { ok: false as const, reason: "already claimed" };
    if (r.expires_at <= now) return { ok: false as const, reason: "expired" };
    if (r.transfer_nonce !== transferNonce.toLowerCase()) {
      return { ok: false as const, reason: "nonce mismatch" };
    }
    // Conditional UPDATE (CAS on claimed_at IS NULL) so two racing claims
    // can't both win.
    const w = await this.db
      .prepare(
        `UPDATE server_transfers
           SET claimed_at = ?1, acquirer_username = ?2, acquirer_irk_pub_hex = ?3,
               claim_issued_at = ?4, claim_signature_hex = ?5,
               acquirer_admin_root_pub_hex = ?6
         WHERE server_domain = ?7 AND claimed_at IS NULL`,
      )
      .bind(
        now,
        acquirerUsername.toLowerCase(),
        acquirerIrkPubHex.toLowerCase(),
        claimIssuedAt,
        claimSignatureHex.toLowerCase(),
        acquirerAdminRootPubHex.toLowerCase(),
        serverDomain,
      )
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) {
      return { ok: false as const, reason: "already claimed" };
    }
    return {
      ok: true as const,
      record: {
        serverDomain: r.server_domain,
        giverUsername: r.giver_username,
        transferNonce: r.transfer_nonce,
        giverIrkPubHex: r.giver_irk_pub_hex,
        issuedAt: r.issued_at,
        expiresAt: r.expires_at,
        offerSignatureHex: r.offer_signature_hex,
        claimedAt: now,
        acquirerUsername: acquirerUsername.toLowerCase(),
        acquirerIrkPubHex: acquirerIrkPubHex.toLowerCase(),
        claimIssuedAt,
        claimSignatureHex: claimSignatureHex.toLowerCase(),
        acquirerAdminRootPubHex: acquirerAdminRootPubHex.toLowerCase(),
        diskKeyHandoffHex: r.disk_key_handoff_hex ?? null,
        diskKeyHandoffAt: r.disk_key_handoff_at ?? null,
        adminHandoffOldRootHex: r.admin_handoff_old_root_hex ?? null,
        adminHandoffNewRootHex: r.admin_handoff_new_root_hex ?? null,
        adminHandoffIssuedAt: r.admin_handoff_issued_at ?? null,
        adminHandoffSigHex: r.admin_handoff_sig_hex ?? null,
        rehomeAuthIssuedAt: r.rehome_auth_issued_at ?? null,
        rehomeAuthSigHex: r.rehome_auth_sig_hex ?? null,
      },
    };
  }

  async putDiskKeyHandoff(
    serverDomain: string,
    diskKeyHandoffHex: string,
    now: number,
  ): Promise<boolean> {
    // Only a CLAIMED row accepts the disk-key handoff (the giver re-seals to
    // the acquirer IRK learned from the claim).
    const w = await this.db
      .prepare(
        `UPDATE server_transfers
           SET disk_key_handoff_hex = ?1, disk_key_handoff_at = ?2
         WHERE server_domain = ?3 AND claimed_at IS NOT NULL`,
      )
      .bind(diskKeyHandoffHex.toLowerCase(), now, serverDomain)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async putAdminHandoff(
    serverDomain: string,
    handoff: { oldRootHex: string; newRootHex: string; issuedAt: number; sigHex: string },
  ): Promise<boolean> {
    // Only a CLAIMED row accepts the admin-root handoff (the giver signs the
    // proof for the acquirer root learned from the claim). Idempotent replace.
    const w = await this.db
      .prepare(
        `UPDATE server_transfers
           SET admin_handoff_old_root_hex = ?1, admin_handoff_new_root_hex = ?2,
               admin_handoff_issued_at = ?3, admin_handoff_sig_hex = ?4
         WHERE server_domain = ?5 AND claimed_at IS NOT NULL`,
      )
      .bind(
        handoff.oldRootHex.toLowerCase(),
        handoff.newRootHex.toLowerCase(),
        handoff.issuedAt,
        handoff.sigHex.toLowerCase(),
        serverDomain,
      )
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async putRehomeAuth(
    serverDomain: string,
    auth: { issuedAt: number; sigHex: string },
  ): Promise<boolean> {
    // Only a CLAIMED row accepts the legacy re-home authorization (the giver
    // signs it for the acquirer IRK learned from the claim). Idempotent replace.
    const w = await this.db
      .prepare(
        `UPDATE server_transfers
           SET rehome_auth_issued_at = ?1, rehome_auth_sig_hex = ?2
         WHERE server_domain = ?3 AND claimed_at IS NOT NULL`,
      )
      .bind(auth.issuedAt, auth.sigHex.toLowerCase(), serverDomain)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async remove(serverDomain: string): Promise<void> {
    await this.db
      .prepare("DELETE FROM server_transfers WHERE server_domain = ?1")
      .bind(serverDomain)
      .run();
  }
}

interface ServerEvictionRow {
  pod_canonical: string;
  retired_stk_pub_hex: string;
  order_json: string;
  order_signature_hex: string;
  issued_at: number;
  old_acked_at: number | null;
  new_acked_at: number | null;
  epoch_complete_at: number | null;
}

function rowToServerEviction(r: ServerEvictionRow): ServerEvictionRecord {
  return {
    podCanonical: r.pod_canonical,
    retiredStkPubHex: r.retired_stk_pub_hex,
    orderJson: r.order_json,
    orderSignatureHex: r.order_signature_hex,
    issuedAt: r.issued_at,
    oldAckedAt: r.old_acked_at,
    newAckedAt: r.new_acked_at,
    epochCompleteAt: r.epoch_complete_at,
  };
}

export class D1ServerEvictionStorage implements ServerEvictionStorage {
  constructor(private readonly db: D1Database) {}

  async recordEviction(rec: ServerEvictionRecord): Promise<void> {
    // One row per retired instance — INSERT OR REPLACE on the
    // (pod_canonical, retired_stk_pub_hex) PK so re-issuing the same order
    // upserts. Store hex lowercase.
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO server_evictions
           (pod_canonical, retired_stk_pub_hex, order_json, order_signature_hex,
            issued_at, old_acked_at, new_acked_at, epoch_complete_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      )
      .bind(
        rec.podCanonical.toLowerCase(),
        rec.retiredStkPubHex.toLowerCase(),
        rec.orderJson,
        rec.orderSignatureHex.toLowerCase(),
        rec.issuedAt,
        rec.oldAckedAt,
        rec.newAckedAt,
        rec.epochCompleteAt,
      )
      .run();
  }

  async getEviction(
    podCanonical: string,
    retiredStkPubHex: string,
  ): Promise<ServerEvictionRecord | undefined> {
    const r = await this.db
      .prepare(
        "SELECT * FROM server_evictions WHERE pod_canonical = ?1 AND retired_stk_pub_hex = ?2",
      )
      .bind(podCanonical.toLowerCase(), retiredStkPubHex.toLowerCase())
      .first<ServerEvictionRow>();
    return r ? rowToServerEviction(r) : undefined;
  }

  async listEvictions(podCanonical: string): Promise<ServerEvictionRecord[]> {
    const res = await this.db
      .prepare(
        "SELECT * FROM server_evictions WHERE pod_canonical = ?1 ORDER BY issued_at ASC",
      )
      .bind(podCanonical.toLowerCase())
      .all<ServerEvictionRow>();
    return (res.results ?? []).map(rowToServerEviction);
  }

  async markOldAcked(
    podCanonical: string,
    retiredStkPubHex: string,
    now: number,
  ): Promise<boolean> {
    const w = await this.db
      .prepare(
        `UPDATE server_evictions SET old_acked_at = ?1
         WHERE pod_canonical = ?2 AND retired_stk_pub_hex = ?3`,
      )
      .bind(now, podCanonical.toLowerCase(), retiredStkPubHex.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async markNewAcked(podCanonical: string, now: number): Promise<number> {
    // Marks every row for the pod (the successor acks the whole chain at once).
    const w = await this.db
      .prepare("UPDATE server_evictions SET new_acked_at = ?1 WHERE pod_canonical = ?2")
      .bind(now, podCanonical.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes ?? 0;
  }

  async markEpochComplete(
    podCanonical: string,
    retiredStkPubHex: string,
    now: number,
  ): Promise<boolean> {
    const w = await this.db
      .prepare(
        `UPDATE server_evictions SET epoch_complete_at = ?1
         WHERE pod_canonical = ?2 AND retired_stk_pub_hex = ?3`,
      )
      .bind(now, podCanonical.toLowerCase(), retiredStkPubHex.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async gcEvictions(now: number, ttlMs: number): Promise<number> {
    // Delete rows acked by the successor past their TTL, except wipe orders:
    // those stay until the retired box comes back and acts on them, however
    // long that takes (a few hundred bytes each).
    const w = await this.db
      .prepare(
        `DELETE FROM server_evictions
          WHERE new_acked_at IS NOT NULL AND new_acked_at <= ?1
            AND COALESCE(json_extract(order_json, '$.diskDisposition'), 'keep') = 'keep'`,
      )
      .bind(now - ttlMs)
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes ?? 0;
  }

  async deleteEviction(podCanonical: string, retiredStkPubHex: string): Promise<boolean> {
    const w = await this.db
      .prepare(
        "DELETE FROM server_evictions WHERE pod_canonical = ?1 AND retired_stk_pub_hex = ?2",
      )
      .bind(podCanonical.toLowerCase(), retiredStkPubHex.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return (meta?.changes ?? 0) > 0;
  }
}

interface ServerMigrationRow {
  server_domain: string;
  username: string;
  old_stk_pub_hex: string;
  order_json: string;
  order_signature_hex: string;
  disposition: string;
  phase: string;
  initiated_at: number;
  new_server_domain: string | null;
  new_stk_pub_hex: string | null;
  attached_at: number | null;
  pre_seeded_at: number | null;
  ready_at: number | null;
  freeze_at: number | null;
  taken_over_at: number | null;
  aborted_at: number | null;
}

function rowToServerMigration(r: ServerMigrationRow): ServerMigrationRecord {
  return {
    serverDomain: r.server_domain,
    username: r.username,
    oldStkPubHex: r.old_stk_pub_hex,
    orderJson: r.order_json,
    orderSignatureHex: r.order_signature_hex,
    disposition: r.disposition,
    phase: r.phase as ServerMigrationRecord["phase"],
    initiatedAt: r.initiated_at,
    newServerDomain: r.new_server_domain,
    newStkPubHex: r.new_stk_pub_hex,
    attachedAt: r.attached_at,
    preSeededAt: r.pre_seeded_at,
    readyAt: r.ready_at,
    freezeAt: r.freeze_at,
    takenOverAt: r.taken_over_at,
    abortedAt: r.aborted_at,
  };
}

/**
 * D1 ServerMigrationStorage (migration 0081) — one session row per migrating
 * FQDN (docs/server-migration.md). The `phase` column is the authoritative
 * cursor; each mark* stamps its timestamp column + the phase, mirroring the
 * server_evictions handshake style. The handlers own the transition legality.
 */
export class D1ServerMigrationStorage implements ServerMigrationStorage {
  constructor(private readonly db: D1Database) {}

  async putSession(rec: ServerMigrationRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO server_migrations
           (server_domain, username, old_stk_pub_hex, order_json,
            order_signature_hex, disposition, phase, initiated_at,
            new_server_domain, new_stk_pub_hex, attached_at, pre_seeded_at,
            ready_at, freeze_at, taken_over_at, aborted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`,
      )
      .bind(
        rec.serverDomain.toLowerCase(),
        rec.username.toLowerCase(),
        rec.oldStkPubHex.toLowerCase(),
        rec.orderJson,
        rec.orderSignatureHex.toLowerCase(),
        rec.disposition,
        rec.phase,
        rec.initiatedAt,
        rec.newServerDomain?.toLowerCase() ?? null,
        rec.newStkPubHex?.toLowerCase() ?? null,
        rec.attachedAt,
        rec.preSeededAt,
        rec.readyAt,
        rec.freezeAt,
        rec.takenOverAt,
        rec.abortedAt,
      )
      .run();
  }

  async getSession(serverDomain: string): Promise<ServerMigrationRecord | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM server_migrations WHERE server_domain = ?1")
      .bind(serverDomain.toLowerCase())
      .first<ServerMigrationRow>();
    return r ? rowToServerMigration(r) : undefined;
  }

  async listForUser(username: string): Promise<ServerMigrationRecord[]> {
    const res = await this.db
      .prepare(
        "SELECT * FROM server_migrations WHERE username = ?1 ORDER BY initiated_at ASC",
      )
      .bind(username.toLowerCase())
      .all<ServerMigrationRow>();
    return (res.results ?? []).map(rowToServerMigration);
  }

  async attachNewBox(
    serverDomain: string,
    newServerDomain: string,
    newStkPubHex: string,
    at: number,
  ): Promise<boolean> {
    const w = await this.db
      .prepare(
        `UPDATE server_migrations
           SET new_server_domain = ?1, new_stk_pub_hex = ?2, attached_at = ?3,
               phase = 'provisioned'
         WHERE server_domain = ?4`,
      )
      .bind(newServerDomain.toLowerCase(), newStkPubHex.toLowerCase(), at, serverDomain.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  private async stamp(
    serverDomain: string,
    phase: string,
    column: string,
    at: number,
  ): Promise<boolean> {
    // `column` is one of a fixed internal set — never caller input.
    const w = await this.db
      .prepare(
        `UPDATE server_migrations SET ${column} = ?1, phase = ?2 WHERE server_domain = ?3`,
      )
      .bind(at, phase, serverDomain.toLowerCase())
      .run();
    const meta = (w as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined || meta.changes > 0;
  }

  async markPreSeeded(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "pre-seeded", "pre_seeded_at", at);
  }
  async markReady(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "ready", "ready_at", at);
  }
  async markFreeze(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "freezing", "freeze_at", at);
  }
  async markTakenOver(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "taken-over", "taken_over_at", at);
  }
  async markAborted(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "aborted", "aborted_at", at);
  }
}

interface AdminRootRotationRow {
  username: string;
  seq: number;
  old_admin_root_pub_hex: string;
  new_admin_root_pub_hex: string;
  issued_at: number;
  signature_hex: string;
  pq_json?: string | null;
}

function rowToAdminRootRotation(r: AdminRootRotationRow): AdminRootRotationRecord {
  return {
    username: r.username,
    seq: r.seq,
    oldAdminRootPubHex: r.old_admin_root_pub_hex,
    newAdminRootPubHex: r.new_admin_root_pub_hex,
    issuedAt: r.issued_at,
    signatureHex: r.signature_hex,
    ...(r.pq_json ? { pqJson: r.pq_json } : {}),
  };
}

export class D1AdminRootRotationStorage implements AdminRootRotationStorage {
  constructor(private readonly db: D1Database) {}

  async append(rec: Omit<AdminRootRotationRecord, "seq">): Promise<number> {
    const username = rec.username.toLowerCase();
    // Next seq = current max + 1 (or 1). One writer per account at a time in
    // practice (a rotation is a rare recovery event), so a read-then-insert is
    // safe; the (username, seq) PK would surface any genuine collision.
    const maxRow = await this.db
      .prepare("SELECT MAX(seq) AS max_seq FROM admin_root_rotations WHERE username = ?1")
      .bind(username)
      .first<{ max_seq: number | null }>();
    const seq = (maxRow?.max_seq ?? 0) + 1;
    await this.db
      .prepare(
        `INSERT INTO admin_root_rotations
           (username, seq, old_admin_root_pub_hex, new_admin_root_pub_hex, issued_at, signature_hex, pq_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      )
      .bind(
        username,
        seq,
        rec.oldAdminRootPubHex.toLowerCase(),
        rec.newAdminRootPubHex.toLowerCase(),
        rec.issuedAt,
        rec.signatureHex.toLowerCase(),
        rec.pqJson ?? null,
      )
      .run();
    return seq;
  }

  async list(username: string): Promise<AdminRootRotationRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM admin_root_rotations WHERE username = ?1 ORDER BY seq ASC")
      .bind(username.toLowerCase())
      .all<AdminRootRotationRow>();
    return (res.results ?? []).map(rowToAdminRootRotation);
  }
}

interface BoxSealedLeaseRow {
  server_domain: string;
  lease_id: string;
  stk_pub_hex: string;
  sealed_key_hex: string;
  issued_at: number;
  expires_at: number;
  max_uses: number | null;
  uses_consumed: number;
  signature_hex: string;
  deposited_at: number;
}

function rowToBoxSealedLease(r: BoxSealedLeaseRow): BoxSealedLeaseRecord {
  return {
    serverDomain: r.server_domain,
    leaseId: r.lease_id,
    stkPubHex: r.stk_pub_hex,
    sealedKeyHex: r.sealed_key_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    maxUses: r.max_uses,
    usesConsumed: r.uses_consumed,
    signatureHex: r.signature_hex,
    depositedAt: r.deposited_at,
  };
}

interface BootSuspensionRow {
  server_domain: string;
  epoch: number;
  seq: number;
  suspended: number;
  reason: string | null;
  signer: string | null;
  order_issued_at: number;
  updated_at: number;
  signature_hex: string;
}

function rowToBootSuspension(r: BootSuspensionRow): BootSuspensionState {
  return {
    serverDomain: r.server_domain,
    epoch: r.epoch,
    seq: r.seq,
    suspended: r.suspended === 1,
    reason: (r.reason as BootSuspensionState["reason"]) ?? null,
    signer: (r.signer as BootSuspensionState["signer"]) ?? null,
    orderIssuedAt: r.order_issued_at,
    updatedAt: r.updated_at,
    signatureHex: r.signature_hex,
  };
}

export class D1BootSuspensionStorage implements BootSuspensionStorage {
  constructor(private readonly db: D1Database) {}

  async get(serverDomain: string): Promise<BootSuspensionState | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM boot_suspensions WHERE server_domain = ?1")
      .bind(serverDomain.toLowerCase())
      .first<BootSuspensionRow>();
    return r ? rowToBootSuspension(r) : undefined;
  }

  async apply(order: BootSuspensionOrder, signatureHex: string, now: number): Promise<SuspensionOutcome> {
    // Compare-and-swap on (epoch, seq, suspended): two writers can never both win.
    for (let attempt = 0; attempt < 4; attempt++) {
      const cur = (await this.get(order.serverDomain)) ?? null;
      const out = applyBootSuspension(cur, order, signatureHex, now);
      if (!out.ok || !out.changed) return out;
      const st = out.state;
      let changes: number;
      if (cur === null) {
        const r = await this.db
          .prepare(
            `INSERT OR IGNORE INTO boot_suspensions
               (server_domain, epoch, seq, suspended, reason, signer, order_issued_at, updated_at, signature_hex)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
          )
          .bind(st.serverDomain, st.epoch, st.seq, st.suspended ? 1 : 0, st.reason, st.signer, st.orderIssuedAt, st.updatedAt, st.signatureHex)
          .run();
        changes = (r as { meta?: { changes?: number } }).meta?.changes ?? 1;
      } else {
        const r = await this.db
          .prepare(
            `UPDATE boot_suspensions
                SET epoch = ?2, seq = ?3, suspended = ?4, reason = ?5, signer = ?6,
                    order_issued_at = ?7, updated_at = ?8, signature_hex = ?9
              WHERE server_domain = ?1 AND epoch = ?10 AND seq = ?11 AND suspended = ?12`,
          )
          .bind(st.serverDomain, st.epoch, st.seq, st.suspended ? 1 : 0, st.reason, st.signer, st.orderIssuedAt, st.updatedAt, st.signatureHex, cur.epoch, cur.seq, cur.suspended ? 1 : 0)
          .run();
        changes = (r as { meta?: { changes?: number } }).meta?.changes ?? 1;
      }
      if (changes > 0) return out;
    }
    // Lost every race: report the freshest record as a stale write so the caller re-reads.
    const cur = (await this.get(order.serverDomain)) ?? initialSuspension(order.serverDomain);
    return { ok: false, code: "stale-epoch", current: cur };
  }
}

interface WatchBootKeyRow {
  server_domain: string;
  delegate_pub_hex: string;
  decrypt_pub_hex: string;
  sealed_key_hex: string;
  key_sha256_hex: string;
  issued_at: number;
  expires_at: number;
  signature_hex: string;
  deposited_at: number;
}

function rowToWatchBootKey(r: WatchBootKeyRow): WatchBootKeyRecord {
  return {
    serverDomain: r.server_domain,
    delegatePubHex: r.delegate_pub_hex,
    decryptPubHex: r.decrypt_pub_hex,
    sealedKeyHex: r.sealed_key_hex,
    keySha256Hex: r.key_sha256_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    signatureHex: r.signature_hex,
    depositedAt: r.deposited_at,
  };
}

export class D1WatchBootKeyStorage implements WatchBootKeyStorage {
  constructor(private readonly db: D1Database) {}

  async put(rec: WatchBootKeyRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO watch_boot_keys
           (server_domain, delegate_pub_hex, decrypt_pub_hex, sealed_key_hex, key_sha256_hex,
            issued_at, expires_at, signature_hex, deposited_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(server_domain, delegate_pub_hex) DO UPDATE SET
           decrypt_pub_hex = excluded.decrypt_pub_hex,
           sealed_key_hex = excluded.sealed_key_hex,
           key_sha256_hex = excluded.key_sha256_hex,
           issued_at = excluded.issued_at,
           expires_at = excluded.expires_at,
           signature_hex = excluded.signature_hex,
           deposited_at = excluded.deposited_at`,
      )
      .bind(
        rec.serverDomain.toLowerCase(),
        rec.delegatePubHex.toLowerCase(),
        rec.decryptPubHex.toLowerCase(),
        rec.sealedKeyHex,
        rec.keySha256Hex.toLowerCase(),
        rec.issuedAt,
        rec.expiresAt,
        rec.signatureHex,
        rec.depositedAt,
      )
      .run();
  }

  async release(serverDomain: string, delegatePubHex: string, now: number): Promise<WatchBootKeyRecord | undefined> {
    // A suspended server releases nothing, and a record we cannot read counts as suspended.
    try {
      const sus = await this.db
        .prepare("SELECT suspended FROM boot_suspensions WHERE server_domain = ?1")
        .bind(serverDomain.toLowerCase())
        .first<{ suspended: number }>();
      if (sus && sus.suspended !== 0) return undefined;
    } catch {
      return undefined;
    }
    await this.db.prepare("DELETE FROM watch_boot_keys WHERE server_domain = ?1 AND expires_at <= ?2").bind(serverDomain.toLowerCase(), now).run();
    const r = await this.db
      .prepare("SELECT * FROM watch_boot_keys WHERE server_domain = ?1 AND delegate_pub_hex = ?2")
      .bind(serverDomain.toLowerCase(), delegatePubHex.toLowerCase())
      .first<WatchBootKeyRow>();
    return r ? rowToWatchBootKey(r) : undefined;
  }

  async list(serverDomain: string, now: number): Promise<WatchBootKeyRecord[]> {
    const r = await this.db
      .prepare("SELECT * FROM watch_boot_keys WHERE server_domain = ?1 AND expires_at > ?2 ORDER BY deposited_at DESC")
      .bind(serverDomain.toLowerCase(), now)
      .all<WatchBootKeyRow>();
    return (r.results ?? []).map(rowToWatchBootKey);
  }

  async revoke(serverDomain: string, delegatePubHex?: string): Promise<number> {
    const stmt = delegatePubHex
      ? this.db.prepare("DELETE FROM watch_boot_keys WHERE server_domain = ?1 AND delegate_pub_hex = ?2").bind(serverDomain.toLowerCase(), delegatePubHex.toLowerCase())
      : this.db.prepare("DELETE FROM watch_boot_keys WHERE server_domain = ?1").bind(serverDomain.toLowerCase());
    const res = await stmt.run();
    return (res as { meta?: { changes?: number } }).meta?.changes ?? 0;
  }
}

export class D1BoxSealedLeaseStorage implements BoxSealedLeaseStorage {
  constructor(private readonly db: D1Database) {}

  async put(rec: BoxSealedLeaseRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO box_sealed_leases
           (server_domain, lease_id, stk_pub_hex, sealed_key_hex,
            issued_at, expires_at, max_uses, uses_consumed,
            signature_hex, deposited_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(server_domain, lease_id) DO UPDATE SET
           stk_pub_hex = excluded.stk_pub_hex,
           sealed_key_hex = excluded.sealed_key_hex,
           issued_at = excluded.issued_at,
           expires_at = excluded.expires_at,
           max_uses = excluded.max_uses,
           uses_consumed = excluded.uses_consumed,
           signature_hex = excluded.signature_hex,
           deposited_at = excluded.deposited_at`,
      )
      .bind(
        rec.serverDomain,
        rec.leaseId,
        rec.stkPubHex.toLowerCase(),
        rec.sealedKeyHex,
        rec.issuedAt,
        rec.expiresAt,
        rec.maxUses,
        rec.usesConsumed,
        rec.signatureHex,
        rec.depositedAt,
      )
      .run();
  }

  async release(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord | undefined> {
    // A suspended server releases nothing, and a record we cannot read counts
    // as suspended (SEC-LOCK-001): check before touching any lease row.
    try {
      const sus = await this.db
        .prepare("SELECT suspended FROM boot_suspensions WHERE server_domain = ?1")
        .bind(serverDomain.toLowerCase())
        .first<{ suspended: number }>();
      if (sus && sus.suspended !== 0) return undefined;
    } catch {
      return undefined;
    }
    // GC expired + exhausted rows first so they never win the pick.
    await this.db
      .prepare(
        `DELETE FROM box_sealed_leases
         WHERE server_domain = ?1
           AND (expires_at <= ?2 OR (max_uses IS NOT NULL AND uses_consumed >= max_uses))`,
      )
      .bind(serverDomain, now)
      .run();
    const r = await this.db
      .prepare(
        "SELECT * FROM box_sealed_leases WHERE server_domain = ?1 ORDER BY deposited_at DESC LIMIT 1",
      )
      .bind(serverDomain)
      .first<BoxSealedLeaseRow>();
    if (!r) return undefined;
    const nextUses = r.uses_consumed + 1;
    if (r.max_uses !== null && nextUses >= r.max_uses) {
      await this.db
        .prepare("DELETE FROM box_sealed_leases WHERE server_domain = ?1 AND lease_id = ?2")
        .bind(serverDomain, r.lease_id)
        .run();
    } else {
      await this.db
        .prepare(
          "UPDATE box_sealed_leases SET uses_consumed = ?1 WHERE server_domain = ?2 AND lease_id = ?3",
        )
        .bind(nextUses, serverDomain, r.lease_id)
        .run();
    }
    return rowToBoxSealedLease({ ...r, uses_consumed: nextUses });
  }

  async revoke(serverDomain: string, leaseId: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM box_sealed_leases WHERE server_domain = ?1 AND lease_id = ?2")
      .bind(serverDomain, leaseId)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }

  async revokeAll(serverDomain: string): Promise<number> {
    const r = await this.db
      .prepare("DELETE FROM box_sealed_leases WHERE server_domain = ?1")
      .bind(serverDomain)
      .run();
    return (r as { meta?: { changes?: number } }).meta?.changes ?? 0;
  }

  async list(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord[]> {
    const r = await this.db
      .prepare(
        `SELECT * FROM box_sealed_leases
         WHERE server_domain = ?1 AND expires_at > ?2
           AND (max_uses IS NULL OR uses_consumed < max_uses)
         ORDER BY deposited_at DESC`,
      )
      .bind(serverDomain, now)
      .all<BoxSealedLeaseRow>();
    return (r.results ?? []).map(rowToBoxSealedLease);
  }
}

export class D1PendingRePairStorage implements PendingRePairStorage {
  constructor(private readonly db: D1Database) {}

  async initiate(rec: PendingRePairRecord) {
    const key = rec.username.toLowerCase();
    try {
      // v1.2 — grace_seconds + totp_required + totp_proof_consumed are
      // captured explicitly so a row crossing the cascade boundary
      // keeps its original grace (the migration default of 86_400
      // matches v1.1 behavior; Phase 2 widens to 604_800 for single-
      // device callers). alerts_fired_bitmap defaults to 1 (bit 0 =
      // T+0 fired-on-initiate) when callers stamp it; otherwise the
      // column DEFAULT 0 takes over and the cron scheduler will fire
      // the T+0 alert + OR-in the bit on its next pass.
      await this.db
        .prepare(
          `INSERT INTO pending_re_pairs
             (username, new_irk_pub_hex, old_irk_pub_hex,
              initiated_at, completes_at, objected_at,
              grace_seconds, totp_required, totp_proof_consumed,
              alerts_fired_bitmap, proof_json, offline_alert_ms)
           VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          key,
          rec.newIrkPubHex,
          rec.oldIrkPubHex,
          rec.initiatedAt,
          rec.completesAt,
          rec.graceSeconds ?? 86_400,
          rec.totpRequired ? 1 : 0,
          rec.totpProofConsumed ? 1 : 0,
          rec.alertsFiredBitmap ?? 0,
          rec.proof ? JSON.stringify(rec.proof) : null,
          rec.offlineAlertMs ?? null,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      // PK conflict: an existing pending row blocks initiation.
      return { ok: false as const, reason: "re-pair already pending" };
    }
  }

  async get(username: string) {
    const r = await this.db
      .prepare("SELECT * FROM pending_re_pairs WHERE username = ?")
      .bind(username.toLowerCase())
      .first<RawPendingRePairRow>();
    if (!r) return undefined;
    return rawPendingRePairToRecord(r);
  }

  private async changed(stmt: D1PreparedStatement): Promise<boolean> {
    const r = await stmt.run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }

  async object(username: string, at: number): Promise<boolean> {
    return this.changed(
      this.db
        .prepare("UPDATE pending_re_pairs SET objected_at = ? WHERE username = ? AND objected_at IS NULL AND completing_at IS NULL")
        .bind(at, username.toLowerCase()),
    );
  }

  async veto(username: string, at: number, byHex: string, signatureHex: string): Promise<boolean> {
    return this.changed(
      this.db
        .prepare(
          "UPDATE pending_re_pairs SET objected_at = ?, vetoed_by_hex = ?, veto_signature_hex = ? WHERE username = ? AND objected_at IS NULL AND completing_at IS NULL",
        )
        .bind(at, byHex, signatureHex, username.toLowerCase()),
    );
  }

  async claimCompletion(username: string, at: number): Promise<boolean> {
    return this.changed(
      this.db
        .prepare("UPDATE pending_re_pairs SET completing_at = ? WHERE username = ? AND objected_at IS NULL AND completing_at IS NULL")
        .bind(at, username.toLowerCase()),
    );
  }

  async delete(username: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM pending_re_pairs WHERE username = ?")
      .bind(username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }

  async listActive(limit = 100): Promise<PendingRePairRecord[]> {
    // Phase 2's alert scheduler only cares about rows that haven't
    // been objected to — an objected row's grace is moot. Caller
    // (schedulePendingRePairAlerts) further filters by alert-due-at
    // time vs. its internal now() against the row's initiatedAt
    // + threshold offsets.
    const r = await this.db
      .prepare(
        "SELECT * FROM pending_re_pairs WHERE objected_at IS NULL ORDER BY initiated_at ASC LIMIT ?",
      )
      .bind(limit)
      .all<RawPendingRePairRow>();
    return (r.results ?? []).map(rawPendingRePairToRecord);
  }

  async orInAlertsFiredBit(username: string, bit: number): Promise<number> {
    // bit is a power-of-2 offset (1, 2, 4, 8, 16). SQLite supports
    // the bitwise-OR operator (`|`) inside UPDATE expressions, so
    // the OR-in is atomic at the database without a read-modify-write
    // round-trip. Reading the post-state needs a follow-up SELECT —
    // D1 does not yet support `RETURNING`.
    await this.db
      .prepare(
        "UPDATE pending_re_pairs SET alerts_fired_bitmap = alerts_fired_bitmap | ? WHERE username = ?",
      )
      .bind(bit, username.toLowerCase())
      .run();
    const after = await this.db
      .prepare("SELECT alerts_fired_bitmap FROM pending_re_pairs WHERE username = ?")
      .bind(username.toLowerCase())
      .first<{ alerts_fired_bitmap: number | null }>();
    return after?.alerts_fired_bitmap ?? 0;
  }

  async claimInitiate(digestHex: string, expiresAt: number, now: number): Promise<boolean> {
    await this.db.prepare("DELETE FROM re_pair_initiates_used WHERE expires_at < ?").bind(now).run();
    const r = await this.db
      .prepare("INSERT OR IGNORE INTO re_pair_initiates_used (digest_hex, expires_at) VALUES (?, ?)")
      .bind(digestHex.toLowerCase(), expiresAt)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return (meta?.changes ?? 0) > 0;
  }

  async blockVetoedKey(username: string, newIrkPubHex: string, until: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO re_pair_vetoed_keys (username, new_irk_pub_hex, until) VALUES (?, ?, ?)
         ON CONFLICT (username, new_irk_pub_hex) DO UPDATE SET until = excluded.until`,
      )
      .bind(username.toLowerCase(), newIrkPubHex.toLowerCase(), until)
      .run();
  }

  async vetoedKeyBlockedUntil(username: string, newIrkPubHex: string, now: number): Promise<number | undefined> {
    await this.db.prepare("DELETE FROM re_pair_vetoed_keys WHERE until <= ?").bind(now).run();
    const r = await this.db
      .prepare("SELECT until FROM re_pair_vetoed_keys WHERE username = ? AND new_irk_pub_hex = ?")
      .bind(username.toLowerCase(), newIrkPubHex.toLowerCase())
      .first<{ until: number }>();
    return r?.until ?? undefined;
  }
}

interface RawPendingRePairRow {
  username: string;
  new_irk_pub_hex: string;
  old_irk_pub_hex: string;
  initiated_at: number;
  completes_at: number;
  objected_at: number | null;
  grace_seconds?: number | null;
  totp_required?: number | null;
  totp_proof_consumed?: number | null;
  alerts_fired_bitmap?: number | null;
  proof_json?: string | null;
  completing_at?: number | null;
  vetoed_by_hex?: string | null;
  veto_signature_hex?: string | null;
  offline_alert_ms?: number | null;
}

function parseRePairProof(raw: string | null | undefined): PendingRePairRecord["proof"] | undefined {
  if (!raw) return undefined;
  try {
    const p = JSON.parse(raw) as Record<string, unknown>;
    if (typeof p.issuedAt !== "number" || typeof p.newIrkSignature !== "string") return undefined;
    return {
      issuedAt: p.issuedAt,
      newIrkSignature: p.newIrkSignature,
      ...(typeof p.oldIrkSignature === "string" ? { oldIrkSignature: p.oldIrkSignature } : {}),
    };
  } catch {
    return undefined;
  }
}

function rawPendingRePairToRecord(r: RawPendingRePairRow): PendingRePairRecord {
  return {
    username: r.username,
    newIrkPubHex: r.new_irk_pub_hex,
    oldIrkPubHex: r.old_irk_pub_hex,
    initiatedAt: r.initiated_at,
    completesAt: r.completes_at,
    ...(r.objected_at != null ? { objectedAt: r.objected_at } : {}),
    graceSeconds: r.grace_seconds ?? 86_400,
    totpRequired: r.totp_required === 1,
    totpProofConsumed: r.totp_proof_consumed === 1,
    alertsFiredBitmap: r.alerts_fired_bitmap ?? 0,
    ...(parseRePairProof(r.proof_json) ? { proof: parseRePairProof(r.proof_json)! } : {}),
    ...(r.completing_at != null ? { completingAt: r.completing_at } : {}),
    ...(r.vetoed_by_hex ? { vetoedByHex: r.vetoed_by_hex } : {}),
    ...(r.veto_signature_hex ? { vetoSignatureHex: r.veto_signature_hex } : {}),
    ...(r.offline_alert_ms != null ? { offlineAlertMs: r.offline_alert_ms } : {}),
  };
}

export class D1WebauthnRecoveryStorage implements WebauthnRecoveryStorage {
  constructor(private readonly db: D1Database) {}

  private static readonly COLUMNS = `username, credential_id_hex, wrapped_umk_b64, irk_pub_hex,
            wrapped_acme_account_key_b64,
            wrapped_admin_root_b64, record_digest_hex, generation, signed_claim_json,
            signature_hex, passkey_cose_hex, passkey_alg, created_at, updated_at`;

  private bindAll(rec: WebauthnRecoveryRecord): unknown[] {
    return [
      rec.username.toLowerCase(),
      rec.credentialIdHex,
      rec.wrappedUmkB64,
      rec.irkPubHex,
      rec.wrappedAcmeAccountKeyB64 ?? null,
      rec.wrappedAdminRootB64 ?? null,
      rec.signed?.digestHex ?? null,
      rec.signed?.generation ?? null,
      rec.signed?.signedClaimJson ?? null,
      rec.signed?.signatureHex ?? null,
      rec.passkey?.coseHex ?? null,
      rec.passkey?.alg ?? null,
      rec.createdAt,
      rec.updatedAt,
    ];
  }

  async upsert(rec: WebauthnRecoveryRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO webauthn_recovery_records (${D1WebauthnRecoveryStorage.COLUMNS})
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(username) DO UPDATE SET
           credential_id_hex = excluded.credential_id_hex,
           wrapped_umk_b64 = excluded.wrapped_umk_b64,
           irk_pub_hex = excluded.irk_pub_hex,
           wrapped_acme_account_key_b64 = excluded.wrapped_acme_account_key_b64,
           wrapped_admin_root_b64 = excluded.wrapped_admin_root_b64,
           record_digest_hex = excluded.record_digest_hex,
           generation = excluded.generation,
           signed_claim_json = excluded.signed_claim_json,
           signature_hex = excluded.signature_hex,
           passkey_cose_hex = excluded.passkey_cose_hex,
           passkey_alg = excluded.passkey_alg,
           updated_at = excluded.updated_at`,
      )
      .bind(...this.bindAll(rec))
      .run();
  }

  async replaceIfDigest(rec: WebauthnRecoveryRecord, expectedPriorDigest: string): Promise<boolean> {
    const changes = (r: unknown) => (r as { meta?: { changes?: number } }).meta?.changes ?? 0;
    if (expectedPriorDigest === "genesis") {
      const r = await this.db
        .prepare(
          `INSERT INTO webauthn_recovery_records (${D1WebauthnRecoveryStorage.COLUMNS})
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(username) DO NOTHING`,
        )
        .bind(...this.bindAll(rec))
        .run();
      return changes(r) > 0;
    }
    const guard = expectedPriorDigest === "legacy" ? "record_digest_hex IS NULL" : "record_digest_hex = ?";
    const r = await this.db
      .prepare(
        `UPDATE webauthn_recovery_records SET
           credential_id_hex = ?, wrapped_umk_b64 = ?, irk_pub_hex = ?,
           wrapped_acme_account_key_b64 = ?, wrapped_admin_root_b64 = ?,
           record_digest_hex = ?, generation = ?, signed_claim_json = ?, signature_hex = ?,
           passkey_cose_hex = ?, passkey_alg = ?, updated_at = ?
         WHERE username = ? AND ${guard}`,
      )
      .bind(
        rec.credentialIdHex,
        rec.wrappedUmkB64,
        rec.irkPubHex,
        rec.wrappedAcmeAccountKeyB64 ?? null,
        rec.wrappedAdminRootB64 ?? null,
        rec.signed?.digestHex ?? null,
        rec.signed?.generation ?? null,
        rec.signed?.signedClaimJson ?? null,
        rec.signed?.signatureHex ?? null,
        rec.passkey?.coseHex ?? null,
        rec.passkey?.alg ?? null,
        rec.updatedAt,
        rec.username.toLowerCase(),
        ...(expectedPriorDigest === "legacy" ? [] : [expectedPriorDigest]),
      )
      .run();
    return changes(r) > 0;
  }

  async deleteIfDigest(username: string, expectedDigest: string): Promise<boolean> {
    const guard = expectedDigest === "legacy" ? "record_digest_hex IS NULL" : "record_digest_hex = ?";
    const r = await this.db
      .prepare(`DELETE FROM webauthn_recovery_records WHERE username = ? AND ${guard}`)
      .bind(username.toLowerCase(), ...(expectedDigest === "legacy" ? [] : [expectedDigest]))
      .run();
    return ((r as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
  }

  async get(username: string): Promise<WebauthnRecoveryRecord | undefined> {
    const r = await this.db
      .prepare("SELECT * FROM webauthn_recovery_records WHERE username = ?")
      .bind(username.toLowerCase())
      .first<{
        username: string;
        credential_id_hex: string;
        wrapped_umk_b64: string;
        irk_pub_hex: string;
        wrapped_acme_account_key_b64: string | null;
        wrapped_admin_root_b64: string | null;
        record_digest_hex: string | null;
        generation: number | null;
        signed_claim_json: string | null;
        signature_hex: string | null;
        passkey_cose_hex: string | null;
        passkey_alg: number | null;
        created_at: number;
        updated_at: number;
      }>();
    if (!r) return undefined;
    return {
      username: r.username,
      credentialIdHex: r.credential_id_hex,
      wrappedUmkB64: r.wrapped_umk_b64,
      irkPubHex: r.irk_pub_hex,
      ...(r.wrapped_acme_account_key_b64
        ? { wrappedAcmeAccountKeyB64: r.wrapped_acme_account_key_b64 }
        : {}),
      ...(r.wrapped_admin_root_b64
        ? { wrappedAdminRootB64: r.wrapped_admin_root_b64 }
        : {}),
      ...(r.record_digest_hex && r.signed_claim_json && r.signature_hex
        ? {
            signed: {
              digestHex: r.record_digest_hex,
              generation: r.generation ?? 1,
              signedClaimJson: r.signed_claim_json,
              signatureHex: r.signature_hex,
            },
          }
        : {}),
      ...(r.passkey_cose_hex && r.passkey_alg !== null ? { passkey: { coseHex: r.passkey_cose_hex, alg: r.passkey_alg } } : {}),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  }

  async delete(username: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM webauthn_recovery_records WHERE username = ?")
      .bind(username.toLowerCase())
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }

  async consumeChallenge(nonceHex: string, expiresAt: number, now: number): Promise<boolean> {
    await this.db.prepare("DELETE FROM recovery_challenges_used WHERE expires_at < ?").bind(now).run();
    const r = await this.db
      .prepare("INSERT OR IGNORE INTO recovery_challenges_used (nonce_hex, expires_at) VALUES (?, ?)")
      .bind(nonceHex.toLowerCase(), expiresAt)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return (meta?.changes ?? 0) > 0;
  }
}

export class D1MarketplaceStorage implements MarketplaceStorage {
  constructor(private readonly db: D1Database) {}

  async upsert(rec: MarketplaceListingRecord): Promise<void> {
    // The handler decides the scan columns (kept for the same bundle, cleared for a new one); a takedown is never
    // written here, so a republish cannot undo it.
    await this.db
      .prepare(
        `INSERT INTO marketplace_listings (
           creator, slug, name, tagline, description_md, category, tags_csv,
           canonical_url, manifest_hash_hex, manifest_json, screenshot_keys_json, status,
           scan_grade, scan_report_key, scan_completed_at, featured_until,
           rank_score, install_count, public_distribution, listed_at, updated_at,
           irk_signature_hex, bundle_sha256_hex, bundle_tree_digest, bundle_bytes
         ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(creator, slug) DO UPDATE SET
           name=excluded.name,
           tagline=excluded.tagline,
           description_md=excluded.description_md,
           category=excluded.category,
           tags_csv=excluded.tags_csv,
           canonical_url=excluded.canonical_url,
           manifest_hash_hex=excluded.manifest_hash_hex,
           manifest_json=excluded.manifest_json,
           screenshot_keys_json=excluded.screenshot_keys_json,
           status=excluded.status,
           scan_grade=excluded.scan_grade,
           scan_report_key=excluded.scan_report_key,
           scan_completed_at=excluded.scan_completed_at,
           public_distribution=excluded.public_distribution,
           updated_at=excluded.updated_at,
           irk_signature_hex=excluded.irk_signature_hex,
           bundle_sha256_hex=excluded.bundle_sha256_hex,
           bundle_tree_digest=excluded.bundle_tree_digest,
           bundle_bytes=excluded.bundle_bytes`,
      )
      .bind(
        rec.creator, rec.slug, rec.name, rec.tagline, rec.descriptionMd,
        rec.category, rec.tagsCsv, rec.canonicalUrl, rec.manifestHashHex,
        rec.manifestJson ?? "",
        rec.screenshotKeysJson, rec.status,
        rec.scanGrade ?? null, rec.scanReportKey ?? null, rec.scanCompletedAt ?? null,
        rec.featuredUntil ?? null,
        rec.rankScore, rec.installCount, rec.publicDistribution ? 1 : 0,
        rec.listedAt, rec.updatedAt, rec.irkSignatureHex,
        rec.bundleSha256Hex ?? null, rec.bundleTreeDigest ?? null, rec.bundleBytes ?? null,
      )
      .run();
  }

  async get(creator: string, slug: string): Promise<MarketplaceListingRecord | undefined> {
    const row = await this.db
      .prepare(`SELECT * FROM marketplace_listings WHERE creator = ? AND slug = ?`)
      .bind(creator, slug)
      .first<RawMarketplaceRow>();
    return row ? rowToRecord(row) : undefined;
  }

  async search(q: MarketplaceSearchQuery): Promise<MarketplaceListingRecord[]> {
    const limit = Math.min(q.limit ?? 30, 100);
    const offset = q.offset ?? 0;
    const wheres: string[] = [`status = 'listed'`, `taken_down_at IS NULL`, `bundle_sha256_hex IS NOT NULL`];
    const args: unknown[] = [];
    if (q.category) {
      wheres.push(`category = ?`);
      args.push(q.category);
    }
    if (q.verifiedOnly) {
      // "Verified" means scanned and passed well, not merely scanned (an F is scanned too).
      wheres.push(`scan_grade IN ('A', 'B')`);
    }
    if (q.text) {
      wheres.push(`(name LIKE ? OR tagline LIKE ? OR tags_csv LIKE ?)`);
      const like = `%${q.text.toLowerCase()}%`;
      args.push(like, like, like);
    }
    const order =
      q.sort === "newest" ? "listed_at DESC" :
      q.sort === "name" ? "name ASC" :
      "rank_score DESC, install_count DESC";
    const sql = `SELECT * FROM marketplace_listings WHERE ${wheres.join(" AND ")} ORDER BY ${order} LIMIT ? OFFSET ?`;
    args.push(limit, offset);
    const result = await this.db.prepare(sql).bind(...args).all<RawMarketplaceRow>();
    return (result.results ?? []).map(rowToRecord);
  }

  async remove(creator: string, slug: string): Promise<void> {
    await this.db
      .prepare(`UPDATE marketplace_listings SET status = 'removed', updated_at = ? WHERE creator = ? AND slug = ?`)
      .bind(Date.now(), creator, slug)
      .run();
  }

  async recordInstall(creator: string, slug: string): Promise<void> {
    await this.db
      .prepare(`UPDATE marketplace_listings SET install_count = install_count + 1, updated_at = ? WHERE creator = ? AND slug = ?`)
      .bind(Date.now(), creator, slug)
      .run();
  }

  async setPrice(creator: string, slug: string, priceUsdCents: number): Promise<boolean> {
    const r = await this.db
      .prepare(`UPDATE marketplace_listings SET price_usd_cents = ?, updated_at = ? WHERE creator = ? AND slug = ?`)
      .bind(priceUsdCents > 0 ? Math.floor(priceUsdCents) : null, Date.now(), creator, slug)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }
  async setScanResult(
    creator: string,
    slug: string,
    grade: "A" | "B" | "C" | "D" | "F",
    reportKey: string,
    completedAt: number,
    bundleSha256Hex: string,
  ): Promise<boolean> {
    const r = await this.db
      .prepare(
        `UPDATE marketplace_listings
           SET scan_grade = ?, scan_report_key = ?, scan_completed_at = ?, updated_at = ?
         WHERE creator = ? AND slug = ? AND bundle_sha256_hex = ?`,
      )
      .bind(grade, reportKey, completedAt, Date.now(), creator, slug, bundleSha256Hex)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async listNeedingScan(staleBeforeMs: number): Promise<MarketplaceListingRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM marketplace_listings
           WHERE status = 'listed' AND taken_down_at IS NULL AND bundle_sha256_hex IS NOT NULL
             AND (scan_completed_at IS NULL OR scan_completed_at < ?)
         ORDER BY scan_completed_at ASC NULLS FIRST, listed_at ASC`,
      )
      .bind(staleBeforeMs)
      .all<RawMarketplaceRow>();
    return (result.results ?? []).map(rowToRecord);
  }

  async listByCreator(creator: string): Promise<MarketplaceListingRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM marketplace_listings
           WHERE creator = ? AND status != 'removed'
         ORDER BY listed_at DESC`,
      )
      .bind(creator.toLowerCase())
      .all<RawMarketplaceRow>();
    return (result.results ?? []).map(rowToRecord);
  }
  async setTakedown(creator: string, slug: string, at: number | null, reason: string | null): Promise<boolean> {
    const r = await this.db
      .prepare(`UPDATE marketplace_listings SET taken_down_at = ?, takedown_reason = ?, updated_at = ? WHERE creator = ? AND slug = ?`)
      .bind(at, reason, Date.now(), creator, slug)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }

  async addReport(rec: MarketplaceReportRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO marketplace_reports (report_id, creator, slug, bundle_sha256_hex, reason, note, reporter_hash, created_at)
         VALUES (?,?,?,?,?,?,?,?)`,
      )
      .bind(rec.reportId, rec.creator, rec.slug, rec.bundleSha256Hex ?? null, rec.reason, rec.note, rec.reporterHash, rec.createdAt)
      .run();
  }

  async countOpenReporters(creator: string, slug: string, bundleSha256Hex: string | null): Promise<number> {
    const row = await this.db
      .prepare(
        `SELECT COUNT(DISTINCT reporter_hash) AS n FROM marketplace_reports
           WHERE creator = ? AND slug = ? AND resolved_at IS NULL AND (bundle_sha256_hex IS ? OR bundle_sha256_hex = ?)`,
      )
      .bind(creator, slug, bundleSha256Hex, bundleSha256Hex)
      .first<{ n: number }>();
    return row?.n ?? 0;
  }

  async listReports(q: { creator?: string; slug?: string; openOnly?: boolean; limit?: number }): Promise<MarketplaceReportRecord[]> {
    const wheres: string[] = [];
    const args: unknown[] = [];
    if (q.creator) { wheres.push(`creator = ?`); args.push(q.creator); }
    if (q.slug) { wheres.push(`slug = ?`); args.push(q.slug); }
    if (q.openOnly) wheres.push(`resolved_at IS NULL`);
    const where = wheres.length ? `WHERE ${wheres.join(" AND ")}` : "";
    args.push(Math.min(q.limit ?? 100, 500));
    const result = await this.db
      .prepare(`SELECT * FROM marketplace_reports ${where} ORDER BY created_at ASC LIMIT ?`)
      .bind(...args)
      .all<RawMarketplaceReportRow>();
    return (result.results ?? []).map((r) => ({
      reportId: r.report_id,
      creator: r.creator,
      slug: r.slug,
      ...(r.bundle_sha256_hex ? { bundleSha256Hex: r.bundle_sha256_hex } : {}),
      reason: r.reason as MarketplaceReportReason,
      note: r.note,
      reporterHash: r.reporter_hash,
      createdAt: r.created_at,
      ...(r.resolved_at != null ? { resolvedAt: r.resolved_at } : {}),
      ...(r.resolution ? { resolution: r.resolution as "dismissed" | "taken-down" } : {}),
    }));
  }

  async resolveReports(creator: string, slug: string, resolution: "dismissed" | "taken-down", at: number): Promise<number> {
    const r = await this.db
      .prepare(`UPDATE marketplace_reports SET resolved_at = ?, resolution = ? WHERE creator = ? AND slug = ? AND resolved_at IS NULL`)
      .bind(at, resolution, creator, slug)
      .run();
    return r.meta?.changes ?? 0;
  }
}

interface RawMarketplaceReportRow {
  report_id: string; creator: string; slug: string; bundle_sha256_hex: string | null; reason: string; note: string;
  reporter_hash: string; created_at: number; resolved_at: number | null; resolution: string | null;
}

interface RawMarketplaceRow {
  creator: string; slug: string; name: string; tagline: string;
  description_md: string; category: string; tags_csv: string;
  canonical_url: string; manifest_hash_hex: string; manifest_json: string | null;
  screenshot_keys_json: string;
  status: string; scan_grade: string | null; scan_report_key: string | null;
  scan_completed_at: number | null; featured_until: number | null;
  rank_score: number; install_count: number; public_distribution: number;
  listed_at: number; updated_at: number; irk_signature_hex: string;
  price_usd_cents: number | null;
  bundle_sha256_hex?: string | null; bundle_tree_digest?: string | null; bundle_bytes?: number | null;
  taken_down_at?: number | null; takedown_reason?: string | null;
}

function rowToRecord(r: RawMarketplaceRow): MarketplaceListingRecord {
  return {
    creator: r.creator,
    slug: r.slug,
    name: r.name,
    tagline: r.tagline,
    descriptionMd: r.description_md,
    category: r.category,
    tagsCsv: r.tags_csv,
    canonicalUrl: r.canonical_url,
    manifestHashHex: r.manifest_hash_hex,
    manifestJson: r.manifest_json ?? "",
    screenshotKeysJson: r.screenshot_keys_json,
    status: r.status as "listed" | "private" | "removed",
    priceUsdCents: r.price_usd_cents ?? undefined,
    scanGrade: (r.scan_grade ?? undefined) as "A" | "B" | "C" | "D" | "F" | undefined,
    scanReportKey: r.scan_report_key ?? undefined,
    scanCompletedAt: r.scan_completed_at ?? undefined,
    featuredUntil: r.featured_until ?? undefined,
    rankScore: r.rank_score,
    installCount: r.install_count,
    publicDistribution: r.public_distribution !== 0,
    listedAt: r.listed_at,
    updatedAt: r.updated_at,
    irkSignatureHex: r.irk_signature_hex,
    ...(r.bundle_sha256_hex ? { bundleSha256Hex: r.bundle_sha256_hex } : {}),
    ...(r.bundle_tree_digest ? { bundleTreeDigest: r.bundle_tree_digest } : {}),
    ...(r.bundle_bytes != null ? { bundleBytes: r.bundle_bytes } : {}),
    ...(r.taken_down_at != null ? { takenDownAt: r.taken_down_at } : {}),
    ...(r.takedown_reason ? { takedownReason: r.takedown_reason } : {}),
  };
}

export class D1PushTokenStorage implements PushTokenStorage {
  constructor(private readonly db: D1Database) {}
  async put(rec: PushTokenRecord): Promise<void> {
    // v1.2 — quarantine_until is written on insert (default 0 =
    // trusted-from-birth, matching the SQL column default and the
    // post-migration pre-existing rows). ON CONFLICT does NOT
    // overwrite quarantine_until on re-put: a benign push_token
    // refresh must not silently clear a 14-day quarantine. Phase 2's
    // device-admit handler bumps quarantine_until via a dedicated
    // UPDATE. A second row for the same (account, device, platform,
    // token) under a new token_id (two registrations racing) lands on
    // the existing row instead (migration 0157's unique index).
    await this.db.prepare(
      `INSERT INTO push_tokens (token_id, username, device_id, platform, provider_token, push_x25519_pub_hex, registration_signature_hex, registered_at, last_seen_at, quarantine_until, quarantine_alerts_fired_bitmap)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)
       ON CONFLICT(token_id) DO UPDATE SET
         provider_token=excluded.provider_token,
         push_x25519_pub_hex=excluded.push_x25519_pub_hex,
         registration_signature_hex=excluded.registration_signature_hex,
         device_id=excluded.device_id,
         last_seen_at=excluded.last_seen_at
       ON CONFLICT(username, device_id, platform, provider_token) DO UPDATE SET
         push_x25519_pub_hex=excluded.push_x25519_pub_hex,
         registration_signature_hex=excluded.registration_signature_hex,
         last_seen_at=excluded.last_seen_at`,
    ).bind(
      rec.tokenId, rec.username, rec.deviceId, rec.platform, rec.providerToken,
      rec.pushX25519PubHex, rec.registrationSignatureHex,
      rec.registeredAt, rec.lastSeenAt,
      rec.quarantineUntil ?? 0,
      rec.quarantineAlertsFiredBitmap ?? 0,
    ).run();
  }
  async get(tokenId: string): Promise<PushTokenRecord | undefined> {
    const r = await this.db.prepare(`SELECT * FROM push_tokens WHERE token_id = ?`).bind(tokenId).first<RawPushRow>();
    return r ? pushRowToRecord(r) : undefined;
  }
  async listByUser(username: string): Promise<PushTokenRecord[]> {
    const r = await this.db.prepare(`SELECT * FROM push_tokens WHERE username = ?`).bind(username).all<RawPushRow>();
    return (r.results ?? []).map(pushRowToRecord);
  }
  async remove(tokenId: string): Promise<void> {
    await this.db.prepare(`DELETE FROM push_tokens WHERE token_id = ?`).bind(tokenId).run();
  }
  async touchLastSeen(tokenId: string, at: number): Promise<void> {
    await this.db.prepare(`UPDATE push_tokens SET last_seen_at = ? WHERE token_id = ?`).bind(at, tokenId).run();
  }
  async setQuarantineUntil(tokenId: string, untilMs: number): Promise<boolean> {
    // Direct UPDATE — D1 reports affected-row count via meta.changes.
    // We deliberately don't constrain on the existing value: callers
    // (re-pair completion handler, future device-add path) want
    // last-writer-wins semantics so a longer quarantine extends the
    // window, not just replaces it. If clamp-only behavior is ever
    // wanted, callers can read-modify-write at the call site.
    const r = await this.db
      .prepare(`UPDATE push_tokens SET quarantine_until = ? WHERE token_id = ?`)
      .bind(untilMs, tokenId)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async listQuarantined(now: number, limit = 100): Promise<PushTokenRecord[]> {
    const r = await this.db
      .prepare(
        `SELECT * FROM push_tokens WHERE quarantine_until > ? ORDER BY registered_at ASC LIMIT ?`,
      )
      .bind(now, Math.max(0, limit))
      .all<RawPushRow>();
    return (r.results ?? []).map(pushRowToRecord);
  }
  async orInQuarantineAlertBit(tokenId: string, bit: number): Promise<number> {
    // SQLite bitwise-OR in a single UPDATE keeps the OR atomic at the
    // database — concurrent cron ticks can't lose a bit. RETURNING
    // gives the post-write value without a second SELECT.
    const row = await this.db
      .prepare(
        `UPDATE push_tokens
         SET quarantine_alerts_fired_bitmap = quarantine_alerts_fired_bitmap | ?
         WHERE token_id = ?
         RETURNING quarantine_alerts_fired_bitmap AS bm`,
      )
      .bind(bit, tokenId)
      .first<{ bm: number }>();
    return row?.bm ?? 0;
  }
}

interface DeviceIdentityRow {
  account_id: string;
  device_id: string;
  device_pub_hex: string;
  platform_class: string | null;
  created_at: number;
  last_seen_at: number;
  revoked_at: number | null;
  key_origin?: string | null;
}

function rowToDeviceIdentity(row: DeviceIdentityRow): DeviceIdentityRecord {
  return {
    accountId: row.account_id,
    deviceId: row.device_id,
    devicePubHex: row.device_pub_hex,
    platformClass: row.platform_class,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
    revokedAt: row.revoked_at,
    ...(row.key_origin != null ? { keyOrigin: row.key_origin } : {}),
  };
}

export class D1DeviceIdentityStorage implements DeviceIdentityStorage {
  constructor(private readonly db: D1Database) {}
  async put(rec: DeviceIdentityRecord) {
    const accountId = rec.accountId.toLowerCase();
    const deviceId = rec.deviceId.toLowerCase();
    const pub = rec.devicePubHex.toLowerCase();
    const existing = await this.get(accountId, deviceId);
    if (existing) {
      return existing.devicePubHex === pub
        ? { ok: true as const }
        : { ok: false as const, reason: "deviceId already bound to another key" };
    }
    const byPub = await this.getByPub(accountId, pub);
    if (byPub) return { ok: false as const, reason: "device key already bound to another deviceId" };
    try {
      await this.db.prepare(
        `INSERT INTO device_identities
          (account_id, device_id, device_pub_hex, platform_class, created_at, last_seen_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ).bind(accountId, deviceId, pub, rec.platformClass, rec.createdAt, rec.lastSeenAt, rec.revokedAt).run();
      return { ok: true as const };
    } catch (error) {
      if (/UNIQUE/i.test(String((error as Error).message ?? error))) {
        return { ok: false as const, reason: "device identity already exists" };
      }
      throw error;
    }
  }
  async get(accountId: string, deviceId: string) {
    const row = await this.db.prepare(
      "SELECT * FROM device_identities WHERE account_id = ? AND device_id = ?",
    ).bind(accountId.toLowerCase(), deviceId.toLowerCase()).first<DeviceIdentityRow>();
    return row ? rowToDeviceIdentity(row) : undefined;
  }
  async getByPub(accountId: string, devicePubHex: string) {
    const row = await this.db.prepare(
      "SELECT * FROM device_identities WHERE account_id = ? AND device_pub_hex = ?",
    ).bind(accountId.toLowerCase(), devicePubHex.toLowerCase()).first<DeviceIdentityRow>();
    return row ? rowToDeviceIdentity(row) : undefined;
  }
  async listForAccount(accountId: string) {
    const rows = await this.db.prepare(
      "SELECT * FROM device_identities WHERE account_id = ? ORDER BY created_at, device_id",
    ).bind(accountId.toLowerCase()).all<DeviceIdentityRow>();
    return (rows.results ?? []).map(rowToDeviceIdentity);
  }
  async touch(accountId: string, deviceId: string, at: number) {
    const result = await this.db.prepare(
      "UPDATE device_identities SET last_seen_at = ? WHERE account_id = ? AND device_id = ?",
    ).bind(at, accountId.toLowerCase(), deviceId.toLowerCase()).run();
    return (result.meta.changes ?? 1) > 0;
  }
  async revoke(accountId: string, deviceId: string, at: number) {
    const result = await this.db.prepare(
      "UPDATE device_identities SET revoked_at = ? WHERE account_id = ? AND device_id = ?",
    ).bind(at, accountId.toLowerCase(), deviceId.toLowerCase()).run();
    return (result.meta.changes ?? 1) > 0;
  }
}

interface ProfileRow {
  account_id: string;
  device_id?: string;
  revision: number;
  key_version: number;
  nonce_hex: string;
  ciphertext_hex: string;
  signer_pub_hex: string;
  signature_hex: string;
  issued_at: number;
  updated_at: number;
  locked?: number;
}

function baseProfile(row: ProfileRow): AccountProfileRecord {
  return {
    accountId: row.account_id,
    revision: row.revision,
    keyVersion: row.key_version,
    nonceHex: row.nonce_hex,
    ciphertextHex: row.ciphertext_hex,
    signerPubHex: row.signer_pub_hex,
    signatureHex: row.signature_hex,
    issuedAt: row.issued_at,
    updatedAt: row.updated_at,
  };
}

function profileBinds(rec: AccountProfileRecord): unknown[] {
  return [
    rec.accountId.toLowerCase(), rec.revision, rec.keyVersion, rec.nonceHex,
    rec.ciphertextHex, rec.signerPubHex, rec.signatureHex, rec.issuedAt, rec.updatedAt,
  ];
}

export class D1AccountProfileStorage implements AccountProfileStorage {
  constructor(private readonly db: D1Database) {}
  async purgeForAccount(accountId: string): Promise<number> {
    const result = await this.db.prepare("DELETE FROM account_profiles WHERE account_id = ?")
      .bind(accountId.toLowerCase()).run();
    return result.meta.changes ?? 0;
  }
  async get(accountId: string) {
    const row = await this.db.prepare("SELECT * FROM account_profiles WHERE account_id = ?")
      .bind(accountId.toLowerCase()).first<ProfileRow>();
    return row ? baseProfile(row) : undefined;
  }
  async put(rec: AccountProfileRecord, expectedRevision: number) {
    const result = await this.db.prepare(
      `INSERT INTO account_profiles
        (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE ? = 0 OR EXISTS (SELECT 1 FROM account_profiles WHERE account_id = ? AND revision = ?)
       ON CONFLICT(account_id) DO UPDATE SET
         revision=excluded.revision, key_version=excluded.key_version, nonce_hex=excluded.nonce_hex,
         ciphertext_hex=excluded.ciphertext_hex, signer_pub_hex=excluded.signer_pub_hex,
         signature_hex=excluded.signature_hex, issued_at=excluded.issued_at, updated_at=excluded.updated_at
       WHERE account_profiles.revision = ? AND excluded.revision = ? + 1`,
    ).bind(...profileBinds(rec), expectedRevision, rec.accountId.toLowerCase(), expectedRevision, expectedRevision, expectedRevision).run();
    if ((result.meta.changes ?? 0) === 0 || rec.revision !== expectedRevision + 1) {
      return { ok: false as const, reason: "revision-conflict" as const };
    }
    return { ok: true as const, record: (await this.get(rec.accountId))! };
  }
}

abstract class D1DeviceProfileStorage<T extends DeviceSelfProfileRecord> {
  constructor(protected readonly db: D1Database, protected readonly table: "device_self_profiles" | "device_managed_profiles") {}
  async purgeForAccount(accountId: string): Promise<number> {
    const result = await this.db.prepare(`DELETE FROM ${this.table} WHERE account_id = ?`)
      .bind(accountId.toLowerCase()).run();
    return result.meta.changes ?? 0;
  }
  protected fromRow(row: ProfileRow): T {
    return { ...baseProfile(row), deviceId: row.device_id! } as T;
  }
  async get(accountId: string, deviceId: string) {
    const row = await this.db.prepare(`SELECT * FROM ${this.table} WHERE account_id = ? AND device_id = ?`)
      .bind(accountId.toLowerCase(), deviceId.toLowerCase()).first<ProfileRow>();
    return row ? this.fromRow(row) : undefined;
  }
  async listForAccount(accountId: string) {
    const rows = await this.db.prepare(`SELECT * FROM ${this.table} WHERE account_id = ? ORDER BY device_id`)
      .bind(accountId.toLowerCase()).all<ProfileRow>();
    return (rows.results ?? []).map((row) => this.fromRow(row));
  }
  protected async putRecord(rec: T, expectedRevision: number, locked?: boolean) {
    const managed = this.table === "device_managed_profiles";
    const columns = managed
      ? "account_id, device_id, revision, key_version, nonce_hex, ciphertext_hex, locked, signer_pub_hex, signature_hex, issued_at, updated_at"
      : "account_id, device_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at";
    const placeholders = managed ? "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?" : "?, ?, ?, ?, ?, ?, ?, ?, ?, ?";
    const values: unknown[] = [rec.accountId.toLowerCase(), rec.deviceId.toLowerCase(), rec.revision, rec.keyVersion, rec.nonceHex, rec.ciphertextHex];
    if (managed) values.push(locked ? 1 : 0);
    values.push(rec.signerPubHex, rec.signatureHex, rec.issuedAt, rec.updatedAt);
    const lockedUpdate = managed ? ", locked=excluded.locked" : "";
    const result = await this.db.prepare(
      `INSERT INTO ${this.table} (${columns})
       SELECT ${placeholders}
       WHERE ? = 0 OR EXISTS (SELECT 1 FROM ${this.table} WHERE account_id = ? AND device_id = ? AND revision = ?)
       ON CONFLICT(account_id, device_id) DO UPDATE SET
         revision=excluded.revision, key_version=excluded.key_version, nonce_hex=excluded.nonce_hex,
         ciphertext_hex=excluded.ciphertext_hex${lockedUpdate}, signer_pub_hex=excluded.signer_pub_hex,
         signature_hex=excluded.signature_hex, issued_at=excluded.issued_at, updated_at=excluded.updated_at
       WHERE ${this.table}.revision = ? AND excluded.revision = ? + 1`,
    ).bind(...values, expectedRevision, rec.accountId.toLowerCase(), rec.deviceId.toLowerCase(), expectedRevision, expectedRevision, expectedRevision).run();
    if ((result.meta.changes ?? 0) === 0 || rec.revision !== expectedRevision + 1) {
      return { ok: false as const, reason: "revision-conflict" as const };
    }
    return { ok: true as const, record: (await this.get(rec.accountId, rec.deviceId))! };
  }
}

export class D1DeviceSelfProfileStorage
  extends D1DeviceProfileStorage<DeviceSelfProfileRecord>
  implements DeviceSelfProfileStorage {
  constructor(db: D1Database) { super(db, "device_self_profiles"); }
  async put(rec: DeviceSelfProfileRecord, expectedRevision: number) { return this.putRecord(rec, expectedRevision); }
}

export class D1DeviceManagedProfileStorage
  extends D1DeviceProfileStorage<DeviceManagedProfileRecord>
  implements DeviceManagedProfileStorage {
  constructor(db: D1Database) { super(db, "device_managed_profiles"); }
  protected override fromRow(row: ProfileRow): DeviceManagedProfileRecord {
    return { ...baseProfile(row), deviceId: row.device_id!, locked: row.locked === 1 };
  }
  async put(rec: DeviceManagedProfileRecord, expectedRevision: number) { return this.putRecord(rec, expectedRevision, rec.locked); }
  async delete(accountId: string, deviceId: string, expectedRevision: number) {
    const result = await this.db.prepare(
      "DELETE FROM device_managed_profiles WHERE account_id = ? AND device_id = ? AND revision = ?",
    ).bind(accountId.toLowerCase(), deviceId.toLowerCase(), expectedRevision).run();
    return (result.meta.changes ?? 0) > 0;
  }
}

interface DirectoryKeyGrantRow {
  grant_id: string;
  account_id: string;
  recipient_device_id: string;
  key_kind: "account-profile" | "device-directory";
  sealed_key_hex: string;
  signer_pub_hex: string;
  signature_hex: string;
  issued_at: number;
  expires_at: number;
  revoked_at: number | null;
}

function rowToDirectoryKeyGrant(row: DirectoryKeyGrantRow): AccountDirectoryKeyGrantRecord {
  return {
    grantId: row.grant_id,
    accountId: row.account_id,
    recipientDeviceId: row.recipient_device_id,
    keyKind: row.key_kind,
    sealedKeyHex: row.sealed_key_hex,
    signerPubHex: row.signer_pub_hex,
    signatureHex: row.signature_hex,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export class D1AccountDirectoryKeyGrantStorage implements AccountDirectoryKeyGrantStorage {
  async purgeForAccount(accountId: string): Promise<number> {
    const result = await this.db.prepare("DELETE FROM account_directory_key_grants WHERE account_id = ?")
      .bind(accountId.toLowerCase()).run();
    return result.meta.changes ?? 0;
  }
  constructor(private readonly db: D1Database) {}
  async put(rec: AccountDirectoryKeyGrantRecord) {
    try {
      await this.db.prepare(
        `INSERT INTO account_directory_key_grants
          (grant_id, account_id, recipient_device_id, key_kind, sealed_key_hex, signer_pub_hex, signature_hex, issued_at, expires_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        rec.grantId, rec.accountId.toLowerCase(), rec.recipientDeviceId.toLowerCase(), rec.keyKind,
        rec.sealedKeyHex, rec.signerPubHex, rec.signatureHex, rec.issuedAt, rec.expiresAt, rec.revokedAt,
      ).run();
      return { ok: true as const };
    } catch (error) {
      if (/UNIQUE/i.test(String((error as Error).message ?? error))) {
        return { ok: false as const, reason: "duplicate grant id" };
      }
      throw error;
    }
  }
  async get(grantId: string) {
    const row = await this.db.prepare("SELECT * FROM account_directory_key_grants WHERE grant_id = ?")
      .bind(grantId).first<DirectoryKeyGrantRow>();
    return row ? rowToDirectoryKeyGrant(row) : undefined;
  }
  async listActiveForDevice(accountId: string, deviceId: string, now: number) {
    const rows = await this.db.prepare(
      `SELECT * FROM account_directory_key_grants
       WHERE account_id = ? AND recipient_device_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY issued_at DESC`,
    ).bind(accountId.toLowerCase(), deviceId.toLowerCase(), now).all<DirectoryKeyGrantRow>();
    return (rows.results ?? []).map(rowToDirectoryKeyGrant);
  }
  async revoke(grantId: string, at: number) {
    const result = await this.db.prepare(
      "UPDATE account_directory_key_grants SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL",
    ).bind(at, grantId).run();
    return (result.meta.changes ?? 0) > 0;
  }
}

interface RawPushRow {
  token_id: string; username: string; device_id: string; platform: string; provider_token: string;
  push_x25519_pub_hex: string; registration_signature_hex: string;
  registered_at: number; last_seen_at: number;
  // v1.2 — nullable so a SELECT against a pre-migration database
  // decodes safely; rowToRecord defaults absence to 0.
  quarantine_until?: number | null;
  // Phase 3b — nullable for the same pre-migration safety.
  quarantine_alerts_fired_bitmap?: number | null;
}
function pushRowToRecord(r: RawPushRow): PushTokenRecord {
  return {
    tokenId: r.token_id,
    username: r.username,
    deviceId: r.device_id,
    platform: r.platform as "apns" | "fcm" | "webpush" | "unifiedpush",
    providerToken: r.provider_token,
    pushX25519PubHex: r.push_x25519_pub_hex,
    registrationSignatureHex: r.registration_signature_hex,
    registeredAt: r.registered_at,
    lastSeenAt: r.last_seen_at,
    quarantineUntil: r.quarantine_until ?? 0,
    quarantineAlertsFiredBitmap: r.quarantine_alerts_fired_bitmap ?? 0,
  };
}

export class D1LlmPromoStorage implements LlmPromoStorage {
  constructor(private readonly db: D1Database) {}
  async getDaily(u: string, d: number): Promise<LlmPromoUsageRecord | undefined> {
    const r = await this.db.prepare(`SELECT * FROM llm_promo_usage WHERE username = ? AND day = ?`).bind(u, d).first<{
      username: string; day: number; daily_count: number; daily_input_tokens: number; daily_output_tokens: number;
    }>();
    return r ? { username: r.username, day: r.day, dailyCount: r.daily_count, dailyInputTokens: r.daily_input_tokens, dailyOutputTokens: r.daily_output_tokens } : undefined;
  }
  async bumpDaily(u: string, d: number, i: number, o: number): Promise<LlmPromoUsageRecord> {
    await this.db.prepare(
      `INSERT INTO llm_promo_usage (username, day, daily_count, daily_input_tokens, daily_output_tokens)
       VALUES (?,?,1,?,?)
       ON CONFLICT(username, day) DO UPDATE SET
         daily_count = daily_count + 1,
         daily_input_tokens = daily_input_tokens + excluded.daily_input_tokens,
         daily_output_tokens = daily_output_tokens + excluded.daily_output_tokens`,
    ).bind(u, d, i, o).run();
    return (await this.getDaily(u, d))!;
  }
  async getLifetime(u: string): Promise<LlmPromoLifetimeRecord | undefined> {
    const r = await this.db.prepare(`SELECT * FROM llm_promo_lifetime WHERE username = ?`).bind(u).first<{
      username: string; lifetime_count: number; lifetime_input_tokens: number; lifetime_output_tokens: number; override_json: string | null; updated_at: number;
    }>();
    return r ? {
      username: r.username,
      lifetimeCount: r.lifetime_count,
      lifetimeInputTokens: r.lifetime_input_tokens,
      lifetimeOutputTokens: r.lifetime_output_tokens,
      overrideJson: r.override_json ?? undefined,
      updatedAt: r.updated_at,
    } : undefined;
  }
  async bumpLifetime(u: string, i: number, o: number, now: number): Promise<LlmPromoLifetimeRecord> {
    await this.db.prepare(
      `INSERT INTO llm_promo_lifetime (username, lifetime_count, lifetime_input_tokens, lifetime_output_tokens, updated_at)
       VALUES (?,1,?,?,?)
       ON CONFLICT(username) DO UPDATE SET
         lifetime_count = lifetime_count + 1,
         lifetime_input_tokens = lifetime_input_tokens + excluded.lifetime_input_tokens,
         lifetime_output_tokens = lifetime_output_tokens + excluded.lifetime_output_tokens,
         updated_at = excluded.updated_at`,
    ).bind(u, i, o, now).run();
    return (await this.getLifetime(u))!;
  }
  async recordMeteredUsage(u: string, d: number, i: number, o: number, now: number): Promise<void> {
    // Add TRUE token usage to daily + lifetime WITHOUT bumping call counts.
    await this.db.batch([
      this.db.prepare(
        `INSERT INTO llm_promo_usage (username, day, daily_count, daily_input_tokens, daily_output_tokens)
         VALUES (?,?,0,?,?)
         ON CONFLICT(username, day) DO UPDATE SET
           daily_input_tokens = daily_input_tokens + excluded.daily_input_tokens,
           daily_output_tokens = daily_output_tokens + excluded.daily_output_tokens`,
      ).bind(u, d, i, o),
      this.db.prepare(
        `INSERT INTO llm_promo_lifetime (username, lifetime_count, lifetime_input_tokens, lifetime_output_tokens, updated_at)
         VALUES (?,0,?,?,?)
         ON CONFLICT(username) DO UPDATE SET
           lifetime_input_tokens = lifetime_input_tokens + excluded.lifetime_input_tokens,
           lifetime_output_tokens = lifetime_output_tokens + excluded.lifetime_output_tokens,
           updated_at = excluded.updated_at`,
      ).bind(u, i, o, now),
    ]);
  }
}

interface TierRow {
  username: string; tier: string; stripe_customer_id: string | null; stripe_subscription_id: string | null;
  current_period_end: number | null; irk_receipt_hex: string | null; irk_signature_hex: string | null;
  updated_at: number;
}

function tierFromRow(r: TierRow): TierSubscriptionRecord {
  return {
    username: r.username,
    tier: r.tier as "free" | "hobby" | "maker",
    stripeCustomerId: r.stripe_customer_id ?? undefined,
    stripeSubscriptionId: r.stripe_subscription_id ?? undefined,
    currentPeriodEnd: r.current_period_end ?? undefined,
    irkReceiptHex: r.irk_receipt_hex ?? undefined,
    irkSignatureHex: r.irk_signature_hex ?? undefined,
    updatedAt: r.updated_at,
  };
}

/** D1 refuses a query with more than 100 bound parameters. */
const D1_MAX_PARAMS = 100;

export class D1TierStorage implements TierStorage {
  constructor(private readonly db: D1Database) {}
  async get(u: string): Promise<TierSubscriptionRecord | undefined> {
    const r = await this.db.prepare(`SELECT * FROM tier_subscriptions WHERE username = ?`).bind(u).first<TierRow>();
    return r ? tierFromRow(r) : undefined;
  }
  async getMany(us: string[]): Promise<Map<string, TierSubscriptionRecord>> {
    const out = new Map<string, TierSubscriptionRecord>();
    const unique = [...new Set(us)];
    for (let i = 0; i < unique.length; i += D1_MAX_PARAMS) {
      const chunk = unique.slice(i, i + D1_MAX_PARAMS);
      const { results } = await this.db
        .prepare(`SELECT * FROM tier_subscriptions WHERE username IN (${chunk.map(() => "?").join(",")})`)
        .bind(...chunk)
        .all<TierRow>();
      for (const r of results) out.set(r.username, tierFromRow(r));
    }
    return out;
  }
  async put(rec: TierSubscriptionRecord): Promise<void> {
    await this.db.prepare(
      `INSERT INTO tier_subscriptions (username, tier, stripe_customer_id, stripe_subscription_id, current_period_end, irk_receipt_hex, irk_signature_hex, updated_at)
       VALUES (?,?,?,?,?,?,?,?)
       ON CONFLICT(username) DO UPDATE SET
         tier = excluded.tier,
         stripe_customer_id = excluded.stripe_customer_id,
         stripe_subscription_id = excluded.stripe_subscription_id,
         current_period_end = excluded.current_period_end,
         irk_receipt_hex = excluded.irk_receipt_hex,
         irk_signature_hex = excluded.irk_signature_hex,
         updated_at = excluded.updated_at`,
    ).bind(
      rec.username, rec.tier, rec.stripeCustomerId ?? null, rec.stripeSubscriptionId ?? null,
      rec.currentPeriodEnd ?? null, rec.irkReceiptHex ?? null, rec.irkSignatureHex ?? null,
      rec.updatedAt,
    ).run();
  }
}

/** Metering counters (migration 0069) and batch ids (0070): the billing
 *  repo's D1 store, `@ibisllc/billing-store-d1`, on its default tables
 *  (`meter_counters`, `meter_batches`). Standalone — constructed on demand
 *  (like D1NonceStore), not part of the D1Storage aggregate. */
export { D1MeterStore as D1MeterStorage } from "@ibisllc/billing-store-d1";

/** Prepaid Pro vouchers (migration 0052). Standalone — constructed on demand,
 *  not part of the D1Storage aggregate. */
export class D1VoucherStorage implements VoucherStorage {
  constructor(private readonly db: D1Database) {}

  async create(rec: VoucherRecord): Promise<{ ok: true } | { ok: false; reason: string }> {
    try {
      await this.db
        .prepare(
          `INSERT INTO vouchers (code_hash, tier, duration_days, created_at, kind) VALUES (?,?,?,?,?)`,
        )
        .bind(rec.codeHash, rec.tier, rec.durationDays, rec.createdAt, rec.kind ?? "tier")
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (/unique constraint|constraint failed/i.test(msg)) {
        return { ok: false as const, reason: "voucher code already exists" };
      }
      throw e;
    }
  }

  async get(codeHash: string): Promise<VoucherRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT * FROM vouchers WHERE code_hash = ?`)
      .bind(codeHash)
      .first<{
        code_hash: string;
        tier: string;
        duration_days: number;
        created_at: number;
        redeemed_at: number | null;
        redeemed_by: string | null;
        kind: string | null;
      }>();
    return r
      ? {
          codeHash: r.code_hash,
          kind:
            r.kind === "name-change" || r.kind === "dibs-claim" || r.kind === "name-grant" || r.kind === "name-grant-paid"
              ? r.kind
              : "tier",
          tier: r.tier as VoucherRecord["tier"],
          durationDays: r.duration_days,
          createdAt: r.created_at,
          redeemedAt: r.redeemed_at ?? undefined,
          redeemedBy: r.redeemed_by ?? undefined,
        }
      : undefined;
  }

  async redeem(codeHash: string, username: string, now: number): Promise<boolean> {
    // Atomic single-use: the WHERE redeemed_at IS NULL means only the first
    // concurrent redemption changes a row.
    const r = await this.db
      .prepare(
        `UPDATE vouchers SET redeemed_at = ?, redeemed_by = ? WHERE code_hash = ? AND redeemed_at IS NULL`,
      )
      .bind(now, username, codeHash)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }

  async release(codeHash: string, username: string): Promise<boolean> {
    const r = await this.db
      .prepare(
        `UPDATE vouchers SET redeemed_at = NULL, redeemed_by = NULL WHERE code_hash = ? AND redeemed_by = ?`,
      )
      .bind(codeHash, username)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }

  async delete(codeHash: string): Promise<boolean> {
    const r = await this.db.prepare(`DELETE FROM vouchers WHERE code_hash = ?`).bind(codeHash).run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }
}

export class D1StripeEventStore implements StripeEventStore {
  constructor(private readonly db: D1Database) {}

  async claim(eventId: string, eventType: string, now: number): Promise<boolean> {
    // INSERT OR IGNORE: a redelivery of an already-claimed event id changes 0
    // rows, so only the first delivery returns true and proceeds to grant.
    const r = await this.db
      .prepare(
        `INSERT OR IGNORE INTO stripe_events (event_id, event_type, processed_at) VALUES (?,?,?)`,
      )
      .bind(eventId, eventType, now)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }
}

export class D1AppPurchaseStorage implements AppPurchaseStorage {
  constructor(private readonly db: D1Database) {}

  async grant(rec: AppPurchaseRecord): Promise<boolean> {
    // INSERT OR IGNORE: re-granting an owned (user, app) changes 0 rows, so a
    // Stripe redelivery / double-purchase never duplicates the entitlement.
    const r = await this.db
      .prepare(
        `INSERT OR IGNORE INTO app_purchases (username, creator, slug, purchased_at, source, ref)
         VALUES (?,?,?,?,?,?)`,
      )
      .bind(rec.username, rec.creator, rec.slug, rec.purchasedAt, rec.source, rec.ref ?? null)
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }

  async has(username: string, creator: string, slug: string): Promise<boolean> {
    const row = await this.db
      .prepare(`SELECT 1 AS one FROM app_purchases WHERE username = ? AND creator = ? AND slug = ?`)
      .bind(username, creator, slug)
      .first<{ one: number }>();
    return row != null;
  }

  async listForUser(username: string): Promise<AppPurchaseRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT username, creator, slug, purchased_at, source, ref
           FROM app_purchases WHERE username = ? ORDER BY purchased_at DESC`,
      )
      .bind(username)
      .all<{ username: string; creator: string; slug: string; purchased_at: number; source: string; ref: string | null }>();
    return (result.results ?? []).map((r) => ({
      username: r.username,
      creator: r.creator,
      slug: r.slug,
      purchasedAt: r.purchased_at,
      source: r.source,
      ref: r.ref ?? undefined,
    }));
  }
}

interface RawAppSaleRow {
  sale_key: string;
  listing_id: string;
  creator_account: string;
  buyer_account: string;
  gross_cents: number;
  cut_cents: number;
  net_cents: number;
  currency: string;
  stripe_event_id: string | null;
  at: number;
}

function saleRowToRecord(r: RawAppSaleRow): AppSaleRecord {
  return {
    saleKey: r.sale_key,
    listingId: r.listing_id,
    creatorAccount: r.creator_account,
    buyerAccount: r.buyer_account,
    grossCents: r.gross_cents,
    cutCents: r.cut_cents,
    netCents: r.net_cents,
    currency: r.currency,
    ...(r.stripe_event_id ? { stripeEventId: r.stripe_event_id } : {}),
    at: r.at,
  };
}

export class D1AppSalesStorage implements AppSalesStorage {
  constructor(private readonly db: D1Database) {}

  async record(rec: AppSaleRecord): Promise<boolean> {
    // INSERT OR IGNORE on the sale_key: a redelivered stripe event / re-grant
    // changes 0 rows, so a sale is recorded exactly once.
    const r = await this.db
      .prepare(
        `INSERT OR IGNORE INTO app_sales
           (sale_key, listing_id, creator_account, buyer_account,
            gross_cents, cut_cents, net_cents, currency, stripe_event_id, at)
         VALUES (?,?,?,?,?,?,?,?,?,?)`,
      )
      .bind(
        rec.saleKey, rec.listingId, rec.creatorAccount, rec.buyerAccount,
        rec.grossCents, rec.cutCents, rec.netCents, rec.currency,
        rec.stripeEventId ?? null, rec.at,
      )
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }

  async listForCreator(creatorAccount: string): Promise<AppSaleRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT sale_key, listing_id, creator_account, buyer_account,
                gross_cents, cut_cents, net_cents, currency, stripe_event_id, at
           FROM app_sales WHERE creator_account = ? ORDER BY at DESC`,
      )
      .bind(creatorAccount)
      .all<RawAppSaleRow>();
    return (result.results ?? []).map(saleRowToRecord);
  }

  async totalsForCreator(creatorAccount: string): Promise<AppSalesTotals> {
    const row = await this.db
      .prepare(
        `SELECT COALESCE(SUM(gross_cents),0) AS g,
                COALESCE(SUM(cut_cents),0)   AS c,
                COALESCE(SUM(net_cents),0)   AS n,
                COUNT(*)                     AS k
           FROM app_sales WHERE creator_account = ?`,
      )
      .bind(creatorAccount)
      .first<{ g: number; c: number; n: number; k: number }>();
    return {
      grossCents: row?.g ?? 0,
      cutCents: row?.c ?? 0,
      netCents: row?.n ?? 0,
      saleCount: row?.k ?? 0,
    };
  }
}

export class D1EntitlementRevocationStorage implements EntitlementRevocationStorage {
  constructor(private readonly db: D1Database) {}
  async putIfNewer(rec: EntitlementRevocationListRecord) {
    const existing = await this.get(rec.username);
    if (existing && rec.issuedAt <= existing.issuedAt) {
      return { stored: existing, accepted: false };
    }
    await this.db
      .prepare(
        `INSERT INTO entitlement_revocation_lists
            (username, cert_ids_json, irk_signature_hex, issued_at, updated_at)
         VALUES (?,?,?,?,?)
         ON CONFLICT(username) DO UPDATE SET
           cert_ids_json     = excluded.cert_ids_json,
           irk_signature_hex = excluded.irk_signature_hex,
           issued_at         = excluded.issued_at,
           updated_at        = excluded.updated_at`,
      )
      .bind(rec.username, rec.certIdsJson, rec.irkSignatureHex, rec.issuedAt, rec.updatedAt)
      .run();
    return { stored: { ...rec }, accepted: true };
  }
  async get(username: string) {
    const r = await this.db
      .prepare(
        `SELECT username, cert_ids_json, irk_signature_hex, issued_at, updated_at
           FROM entitlement_revocation_lists
          WHERE username = ?`,
      )
      .bind(username)
      .first<{
        username: string;
        cert_ids_json: string;
        irk_signature_hex: string;
        issued_at: number;
        updated_at: number;
      }>();
    if (!r) return undefined;
    return {
      username: r.username,
      certIdsJson: r.cert_ids_json,
      irkSignatureHex: r.irk_signature_hex,
      issuedAt: r.issued_at,
      updatedAt: r.updated_at,
    };
  }
}

export class D1ServerHealthStorage implements ServerHealthStorage {
  constructor(private db: D1Database) {}
  async put(rec: ServerHealthRecord) {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO server_health (server_domain, report_json, reported_at, received_at)
         VALUES (?1, ?2, ?3, ?4)`,
      )
      .bind(rec.serverDomain.toLowerCase(), rec.reportJson, rec.reportedAt, rec.receivedAt)
      .run();
  }
  async get(serverDomain: string) {
    const r = await this.db
      .prepare(`SELECT * FROM server_health WHERE server_domain = ?1`)
      .bind(serverDomain.toLowerCase())
      .first<{ server_domain: string; report_json: string; reported_at: number; received_at: number }>();
    if (!r) return undefined;
    return { serverDomain: r.server_domain, reportJson: r.report_json, reportedAt: r.reported_at, receivedAt: r.received_at };
  }
  async delete(serverDomain: string) {
    await this.db
      .prepare(`DELETE FROM server_health WHERE server_domain = ?1`)
      .bind(serverDomain.toLowerCase())
      .run();
  }
}

export class D1DaemonStatusStorage implements DaemonStatusStorage {
  constructor(private db: D1Database) {}
  async put(rec: DaemonStatusRecord) {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO daemon_status
         (server_domain, cert_sha256, cert_valid_until, cert_issuer,
          services_served_json, last_reported, report_json, signature_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      )
      .bind(
        rec.serverDomain.toLowerCase(),
        rec.certSha256,
        rec.certValidUntil,
        rec.certIssuer,
        rec.servicesServedJson,
        rec.lastReported,
        rec.reportJson ?? null,
        rec.signatureHex ?? null,
      )
      .run();
  }
  async get(serverDomain: string) {
    const r = await this.db
      .prepare(`SELECT * FROM daemon_status WHERE server_domain = ?1`)
      .bind(serverDomain.toLowerCase())
      .first<{
        server_domain: string;
        cert_sha256: string | null;
        cert_valid_until: number | null;
        cert_issuer: string | null;
        services_served_json: string;
        last_reported: number;
        report_json: string | null;
        signature_hex: string | null;
      }>();
    if (!r) return undefined;
    return {
      serverDomain: r.server_domain,
      certSha256: r.cert_sha256,
      certValidUntil: r.cert_valid_until,
      certIssuer: r.cert_issuer,
      servicesServedJson: r.services_served_json,
      lastReported: r.last_reported,
      reportJson: r.report_json ?? null,
      signatureHex: r.signature_hex ?? null,
    };
  }
  async listForUser(username: string) {
    // server_domain shape: "<server>.<username>.<services apex>", and the apex
    // differs per env (the gym's is gym.flagship.services), so match the
    // username label and confirm it is the second label.
    const user = username.toLowerCase();
    const pattern = `%.${user}.%`;
    const r = await this.db
      .prepare(`SELECT * FROM daemon_status WHERE server_domain LIKE ?1`)
      .bind(pattern)
      .all<{
        server_domain: string;
        cert_sha256: string | null;
        cert_valid_until: number | null;
        cert_issuer: string | null;
        services_served_json: string;
        last_reported: number;
        report_json: string | null;
        signature_hex: string | null;
      }>();
    return (r.results ?? [])
      .filter((row) => row.server_domain.toLowerCase().split(".")[1] === user)
      .map((row) => ({
        serverDomain: row.server_domain,
        certSha256: row.cert_sha256,
        certValidUntil: row.cert_valid_until,
        certIssuer: row.cert_issuer,
        servicesServedJson: row.services_served_json,
        lastReported: row.last_reported,
        reportJson: row.report_json ?? null,
        signatureHex: row.signature_hex ?? null,
      }));
  }
}

interface CustomDomainOrderRow {
  service_id: string;
  user_id: string;
  fqdn: string;
  status: string;
  pod_canonical?: string | null;
  last_changed: number;
  fail_count: number;
  created_at: number;
  updated_at: number;
  lapsed_at?: number | null;
}
function rowToCustomDomainOrder(r: CustomDomainOrderRow): CustomDomainOrderRecord {
  return {
    serviceId: r.service_id,
    userId: r.user_id,
    fqdn: r.fqdn,
    status: r.status as CustomDomainOrderRecord["status"],
    podCanonical: r.pod_canonical ?? undefined,
    lastChanged: r.last_changed,
    failCount: r.fail_count,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    ...(r.lapsed_at !== null && r.lapsed_at !== undefined ? { lapsedAt: r.lapsed_at } : {}),
  };
}

export class D1CustomDomainOrderStorage implements CustomDomainOrderStorage {
  constructor(private db: D1Database) {}
  async get(userId: string, serviceId: string) {
    const r = await this.db
      .prepare("SELECT * FROM custom_domain_orders WHERE user_id = ? AND service_id = ?")
      .bind(userId.toLowerCase(), serviceId)
      .first<CustomDomainOrderRow>();
    return r ? rowToCustomDomainOrder(r) : undefined;
  }
  async upsert(rec: CustomDomainOrderRecord) {
    const uid = rec.userId.toLowerCase();
    // Destructive replace: ON CONFLICT overwrites every field — a new
    // request irreversibly supersedes any prior order for the pair.
    await this.db
      .prepare(
        "INSERT INTO custom_domain_orders " +
          "(service_id, user_id, fqdn, status, pod_canonical, last_changed, fail_count, created_at, updated_at, lapsed_at) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
          "ON CONFLICT(service_id, user_id) DO UPDATE SET " +
          "fqdn=excluded.fqdn, status=excluded.status, " +
          "pod_canonical=excluded.pod_canonical, " +
          "last_changed=excluded.last_changed, fail_count=excluded.fail_count, " +
          "updated_at=excluded.updated_at, lapsed_at=excluded.lapsed_at",
      )
      .bind(
        rec.serviceId, uid, rec.fqdn, rec.status, rec.podCanonical ?? null,
        rec.lastChanged, rec.failCount, rec.createdAt, rec.updatedAt, rec.lapsedAt ?? null,
      )
      .run();
    return { ...rec, userId: uid };
  }
  async setStatus(
    userId: string,
    serviceId: string,
    fqdn: string,
    status: CustomDomainOrderRecord["status"],
    at: number,
  ) {
    // CAS on fqdn so a status write from a stale verifier can't clobber
    // a row a newer request already replaced.
    const failBump = status === "failed" ? 1 : 0;
    const r = await this.db
      .prepare(
        "UPDATE custom_domain_orders SET status = ?, updated_at = ?, " +
          "fail_count = fail_count + ? " +
          "WHERE user_id = ? AND service_id = ? AND fqdn = ?",
      )
      .bind(status, at, failBump, userId.toLowerCase(), serviceId, fqdn)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async listActive() {
    return this.listByStatus("active");
  }
  async listByStatus(status: CustomDomainOrderRecord["status"]) {
    const r = await this.db
      .prepare("SELECT * FROM custom_domain_orders WHERE status = ?")
      .bind(status)
      .all<CustomDomainOrderRow>();
    return r.results.map(rowToCustomDomainOrder);
  }
}

export class D1DemoLlmLedgerStorage implements DemoLlmLedgerStorage {
  constructor(private db: D1Database) {}
  async append(username: string, grantedAt: number, tokens: number, pruneBefore: number) {
    await this.db
      .prepare("INSERT INTO demo_llm_ledger (username, granted_at, tokens) VALUES (?, ?, ?)")
      .bind(username, grantedAt, tokens)
      .run();
    await this.db
      .prepare("DELETE FROM demo_llm_ledger WHERE username = ? AND granted_at < ?")
      .bind(username, pruneBefore)
      .run();
  }
  async sumSince(username: string, sinceMs: number) {
    const r = await this.db
      .prepare("SELECT COALESCE(SUM(tokens), 0) AS total FROM demo_llm_ledger WHERE username = ? AND granted_at >= ?")
      .bind(username, sinceMs)
      .first<{ total: number }>();
    return r?.total ?? 0;
  }
}

interface InstallPolicyFanoutRow {
  server_domain: string;
  username: string;
  registered_at: number;
  fanout_count: number;
  notified_at: number;
}

export class D1InstallPolicyFanoutStorage
  implements InstallPolicyFanoutStorage
{
  constructor(private db: D1Database) {}
  async recordOnce(rec: InstallPolicyFanoutRecord) {
    // INSERT OR IGNORE on the server_domain PK: a retry of a one-shot
    // registration is a no-op insert ⇒ meta.changes === 0 ⇒ the
    // caller must NOT re-notify the device family.
    const r = await this.db
      .prepare(
        "INSERT OR IGNORE INTO install_policy_fanout " +
          "(server_domain, username, registered_at, fanout_count, notified_at) " +
          "VALUES (?, ?, ?, ?, ?)",
      )
      .bind(
        rec.serverDomain,
        rec.username,
        rec.registeredAt,
        rec.fanoutCount,
        rec.notifiedAt,
      )
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return meta?.changes === undefined ? true : meta.changes > 0;
  }
  async get(serverDomain: string) {
    const r = await this.db
      .prepare("SELECT * FROM install_policy_fanout WHERE server_domain = ?")
      .bind(serverDomain)
      .first<InstallPolicyFanoutRow>();
    return r
      ? {
          serverDomain: r.server_domain,
          username: r.username,
          registeredAt: r.registered_at,
          fanoutCount: r.fanout_count,
          notifiedAt: r.notified_at,
        }
      : undefined;
  }
}

interface DemoUserRow {
  username: string;
  idempotency_key: string;
  snapshot_id: string | null;
  iso_r2_key: string | null;
  ttl_idle_minutes: number;
  region: string;
  size: string;
  active_server_id: string | null;
  active_server_ip: string | null;
  image: string | null;
  active_server_fqdn: string | null;
  last_activity_at: number;
  state: string;
  created_at: number;
  provision_phase: string | null;
  provision_phase_at: number | null;
  provision_last_error: string | null;
}

function rowToDemoUser(r: DemoUserRow): DemoUserRecord {
  return {
    username: r.username,
    idempotencyKey: r.idempotency_key,
    snapshotId: r.snapshot_id,
    isoR2Key: r.iso_r2_key,
    ttlIdleMinutes: r.ttl_idle_minutes,
    region: r.region,
    size: r.size,
    activeServerId: r.active_server_id,
    activeServerIp: r.active_server_ip ?? null,
    image: r.image ?? null,
    activeServerFqdn: r.active_server_fqdn,
    lastActivityAt: r.last_activity_at,
    state: r.state as DemoUserState,
    createdAt: r.created_at,
    // Pre-0035 rows (or rows queried before the migration applied) read
    // these columns as undefined; coalesce to null so the record shape
    // is stable regardless of when the migration landed.
    provisionPhase: r.provision_phase ?? null,
    provisionPhaseAt: r.provision_phase_at ?? null,
    provisionLastError: r.provision_last_error ?? null,
  };
}

export class D1DemoUsersStorage implements DemoUsersStorage {
  constructor(private db: D1Database) {}
  async insert(rec: DemoUserRecord) {
    const u = rec.username.toLowerCase();
    try {
      await this.db
        .prepare(
          "INSERT INTO demo_users " +
            "(username, idempotency_key, snapshot_id, iso_r2_key, ttl_idle_minutes, " +
            "region, size, active_server_id, active_server_ip, image, " +
            "active_server_fqdn, " +
            "last_activity_at, state, created_at, " +
            "provision_phase, provision_phase_at, provision_last_error) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(
          u,
          rec.idempotencyKey,
          rec.snapshotId,
          rec.isoR2Key,
          rec.ttlIdleMinutes,
          rec.region,
          rec.size,
          rec.activeServerId,
          rec.activeServerIp ?? null,
          rec.image ?? null,
          rec.activeServerFqdn,
          rec.lastActivityAt,
          rec.state,
          rec.createdAt,
          rec.provisionPhase ?? null,
          rec.provisionPhaseAt ?? null,
          rec.provisionLastError ?? null,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // PK collision = clean idempotency signal. The handler decides
      // whether to surface 409 or treat it as a re-insert.
      return { ok: false as const, reason: msg };
    }
  }
  async get(username: string) {
    const r = await this.db
      .prepare("SELECT * FROM demo_users WHERE username = ?")
      .bind(username.toLowerCase())
      .first<DemoUserRow>();
    return r ? rowToDemoUser(r) : undefined;
  }
  async list() {
    const r = await this.db
      .prepare("SELECT * FROM demo_users ORDER BY created_at DESC")
      .all<DemoUserRow>();
    return (r.results ?? []).map(rowToDemoUser);
  }
  async update(username: string, patch: Partial<DemoUserRecord>) {
    const setClauses: string[] = [];
    const binds: unknown[] = [];
    const map: Record<string, string> = {
      idempotencyKey: "idempotency_key",
      snapshotId: "snapshot_id",
      isoR2Key: "iso_r2_key",
      ttlIdleMinutes: "ttl_idle_minutes",
      region: "region",
      size: "size",
      activeServerId: "active_server_id",
      activeServerIp: "active_server_ip",
      image: "image",
      activeServerFqdn: "active_server_fqdn",
      lastActivityAt: "last_activity_at",
      state: "state",
      provisionPhase: "provision_phase",
      provisionPhaseAt: "provision_phase_at",
      provisionLastError: "provision_last_error",
    };
    for (const [k, v] of Object.entries(patch)) {
      if (k === "username" || k === "createdAt") continue;
      const col = map[k];
      if (!col) continue;
      setClauses.push(`${col} = ?`);
      binds.push(v as unknown);
    }
    if (setClauses.length === 0) return;
    binds.push(username.toLowerCase());
    await this.db
      .prepare(`UPDATE demo_users SET ${setClauses.join(", ")} WHERE username = ?`)
      .bind(...binds)
      .run();
  }
  async delete(username: string) {
    await this.db
      .prepare("DELETE FROM demo_users WHERE username = ?")
      .bind(username.toLowerCase())
      .run();
  }
  async transition(
    username: string,
    from: DemoUserState,
    to: DemoUserState,
    patch?: Partial<DemoUserRecord>,
  ) {
    // CAS in one UPDATE so two concurrent /connect handlers can't both
    // win the none→provisioning race (docs/sample-users.md §4.4).
    const map: Record<string, string> = {
      idempotencyKey: "idempotency_key",
      snapshotId: "snapshot_id",
      isoR2Key: "iso_r2_key",
      ttlIdleMinutes: "ttl_idle_minutes",
      region: "region",
      size: "size",
      activeServerId: "active_server_id",
      activeServerIp: "active_server_ip",
      image: "image",
      activeServerFqdn: "active_server_fqdn",
      lastActivityAt: "last_activity_at",
      provisionPhase: "provision_phase",
      provisionPhaseAt: "provision_phase_at",
      provisionLastError: "provision_last_error",
    };
    const setClauses: string[] = ["state = ?"];
    const binds: unknown[] = [to];
    if (patch) {
      for (const [k, v] of Object.entries(patch)) {
        if (k === "username" || k === "createdAt" || k === "state") continue;
        const col = map[k];
        if (!col) continue;
        setClauses.push(`${col} = ?`);
        binds.push(v as unknown);
      }
    }
    const u = username.toLowerCase();
    binds.push(u, from);
    const res = await this.db
      .prepare(
        `UPDATE demo_users SET ${setClauses.join(", ")} ` +
          "WHERE username = ? AND state = ?",
      )
      .bind(...binds)
      .run();
    const meta = (res as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return null;
    // Re-read the row so the caller sees the merged record.
    const after = await this.get(u);
    return after ?? null;
  }
  async findIdle(cutoffMs: number) {
    const r = await this.db
      .prepare(
        "SELECT * FROM demo_users " +
          "WHERE state IN ('ready', 'provisioning', 'idle-pending-teardown') " +
          "AND last_activity_at < ? " +
          "ORDER BY last_activity_at ASC LIMIT 50",
      )
      .bind(cutoffMs)
      .all<DemoUserRow>();
    return (r.results ?? []).map(rowToDemoUser);
  }
  async countActive() {
    const r = await this.db
      .prepare(
        "SELECT COUNT(*) AS n FROM demo_users " +
          "WHERE state IN ('provisioning', 'ready', 'idle-pending-teardown')",
      )
      .first<{ n: number }>();
    return r?.n ?? 0;
  }
  async setProvisionPhase(
    username: string,
    phase: string,
    error: string | null,
    at: number,
  ) {
    const u = username.toLowerCase();
    const res = await this.db
      .prepare(
        "UPDATE demo_users SET provision_phase = ?, provision_phase_at = ?, " +
          "provision_last_error = ? WHERE username = ?",
      )
      .bind(phase, at, error, u)
      .run();
    const meta = (res as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) return null;
    const after = await this.get(u);
    return after ?? null;
  }
}

export class D1AccountProvisioningStorage implements AccountProvisioningStorage {
  constructor(private readonly db: D1Database) {}

  async initialize(input: AccountInitialization): Promise<AccountInitializationResult> {
    const u = input.username.username.toLowerCase();
    const existing = await this.db.prepare(
      `SELECT u.irk_pub_hex, u.admin_root_pub_hex, d.device_pub_hex
         FROM usernames u
         LEFT JOIN device_identities d ON d.account_id = u.username AND d.device_id = ?
        WHERE u.username = ?`,
    ).bind(input.primaryDevice.deviceId, u).first<{
      irk_pub_hex: string;
      admin_root_pub_hex: string | null;
      device_pub_hex: string | null;
    }>();
    if (existing) {
      // Matching IRK + admin root IS the proof of ownership — the same proof
      // every other account operation rests on. Anyone else presenting this
      // name fails here and gets the generic "unavailable".
      const authorized = existing.irk_pub_hex.toLowerCase() === input.username.irkPubHex.toLowerCase() &&
        existing.admin_root_pub_hex?.toLowerCase() === input.username.adminRootPubHex?.toLowerCase();
      if (!authorized) return { ok: false, reason: "username-unavailable" };
      if (existing.device_pub_hex !== null) {
        if (existing.device_pub_hex.toLowerCase() !== input.primaryDevice.devicePubHex.toLowerCase()) {
          return { ok: false, reason: "username-unavailable" };
        }
        const [grant, account, profile] = await Promise.all([
          this.db.prepare("SELECT 1 AS hit FROM device_capability_grants WHERE grant_id = ? AND username = ? AND device_id = ?")
            .bind(input.primaryGrant.grantId, u, input.primaryDevice.deviceId).first<{ hit: number }>(),
          this.db.prepare("SELECT 1 AS hit FROM account_profiles WHERE account_id = ?")
            .bind(u).first<{ hit: number }>(),
          this.db.prepare("SELECT 1 AS hit FROM device_self_profiles WHERE account_id = ? AND device_id = ?")
            .bind(u, input.primaryDevice.deviceId).first<{ hit: number }>(),
        ]);
        return grant && account && profile
          ? { ok: true, created: false }
          : { ok: false, reason: "initialization-conflict" };
      }
      // The account exists but has no device layer — the state a clean-schema
      // cutover leaves behind. Re-establish it rather than stranding the owner
      // with a name they can never use again. INSERT OR IGNORE so a surviving
      // profile is never clobbered.
      const d = input.primaryDevice;
      const g = input.primaryGrant;
      const ap = input.accountProfile;
      const dp = input.primaryDeviceProfile;
      try {
        await this.db.batch([
          this.db.prepare(
            `INSERT INTO device_identities
              (account_id, device_id, device_pub_hex, platform_class, created_at, last_seen_at, revoked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ).bind(u, d.deviceId, d.devicePubHex, d.platformClass, d.createdAt, d.lastSeenAt, d.revokedAt),
          this.db.prepare(
            `INSERT OR IGNORE INTO device_capability_grants
              (grant_id, username, device_id, device_pub_hex, scopes_json, issued_at, expires_at, signature_hex, revoked_at, signer_root, pq_signature_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(
            g.grantId, u, g.deviceId, g.devicePubHex, g.scopesJson,
            g.issuedAt, g.expiresAt, g.signatureHex, g.revokedAt, g.signerRoot, g.pqSignatureJson ?? null,
          ),
          this.db.prepare(
            `INSERT OR IGNORE INTO account_profiles
              (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(
            u, ap.revision, ap.keyVersion, ap.nonceHex, ap.ciphertextHex,
            ap.signerPubHex, ap.signatureHex, ap.issuedAt, ap.updatedAt,
          ),
          this.db.prepare(
            `INSERT OR IGNORE INTO device_self_profiles
              (account_id, device_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(
            u, dp.deviceId, dp.revision, dp.keyVersion, dp.nonceHex, dp.ciphertextHex,
            dp.signerPubHex, dp.signatureHex, dp.issuedAt, dp.updatedAt,
          ),
        ]);
        return { ok: true, created: true };
      } catch {
        return { ok: false, reason: "initialization-conflict" };
      }
    }

    const username = input.username;
    const device = input.primaryDevice;
    const grant = input.primaryGrant;
    const account = input.accountProfile;
    const profile = input.primaryDeviceProfile;
    try {
      await this.db.batch([
        claimUsernameStatement(this.db, u, username.claimedAt),
        this.db.prepare(
          `INSERT INTO usernames
            (username, irk_pub_hex, claimed_at, is_demo, account_type, recovery_wipe_policy, aid_pub_hex, last_active, admin_root_pub_hex)
           VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)`,
        ).bind(
          u, username.irkPubHex, username.claimedAt, username.accountType ?? "single",
          username.recoveryWipePolicy ?? "graceful", username.aidPubHex ?? null,
          username.lastActive ?? username.claimedAt, username.adminRootPubHex ?? null,
        ),
        this.db.prepare(
          `INSERT INTO device_identities
            (account_id, device_id, device_pub_hex, platform_class, created_at, last_seen_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).bind(u, device.deviceId, device.devicePubHex, device.platformClass, device.createdAt, device.lastSeenAt, device.revokedAt),
        this.db.prepare(
          `INSERT INTO device_capability_grants
            (grant_id, username, device_id, device_pub_hex, scopes_json, issued_at, expires_at, signature_hex, revoked_at, signer_root, pq_signature_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          grant.grantId, u, grant.deviceId, grant.devicePubHex, grant.scopesJson,
          grant.issuedAt, grant.expiresAt, grant.signatureHex, grant.revokedAt, grant.signerRoot, grant.pqSignatureJson ?? null,
        ),
        this.db.prepare(
          `INSERT INTO account_profiles
            (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          u, account.revision, account.keyVersion, account.nonceHex, account.ciphertextHex,
          account.signerPubHex, account.signatureHex, account.issuedAt, account.updatedAt,
        ),
        this.db.prepare(
          `INSERT INTO device_self_profiles
            (account_id, device_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          u, profile.deviceId, profile.revision, profile.keyVersion, profile.nonceHex, profile.ciphertextHex,
          profile.signerPubHex, profile.signatureHex, profile.issuedAt, profile.updatedAt,
        ),
      ]);
      return { ok: true, created: true };
    } catch {
      const after = await this.db.prepare("SELECT irk_pub_hex FROM usernames WHERE username = ?")
        .bind(u).first<{ irk_pub_hex: string }>();
      return { ok: false, reason: after ? "username-unavailable" : "initialization-conflict" };
    }
  }
}

export class D1DemoAccountProvisioningStorage implements DemoAccountProvisioningStorage {
  constructor(private readonly db: D1Database) {}
  async initialize(input: DemoAccountInitialization): Promise<DemoAccountInitializationResult> {
    const u = input.username.username.toLowerCase();
    const existing = await this.db.prepare("SELECT * FROM demo_users WHERE username = ? OR idempotency_key = ?")
      .bind(u, input.demo.idempotencyKey).first<DemoUserRow>();
    if (existing) {
      if (existing.username === u && existing.idempotency_key === input.demo.idempotencyKey) {
        return { ok: true, created: false, record: rowToDemoUser(existing) };
      }
      return { ok: false, reason: "idempotency-conflict" };
    }
    const username = input.username;
    const device = input.primaryDevice;
    const grant = input.primaryGrant;
    const account = input.accountProfile;
    const profile = input.primaryDeviceProfile;
    const authCode = input.authCode;
    const demo = input.demo;
    try {
      await this.db.batch([
        claimUsernameStatement(this.db, u, username.claimedAt),
        this.db.prepare(
          `INSERT INTO usernames
            (username, irk_pub_hex, claimed_at, is_demo, account_type, recovery_wipe_policy, aid_pub_hex, last_active, admin_root_pub_hex)
           VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`,
        ).bind(
          u, username.irkPubHex, username.claimedAt, username.accountType ?? "demo",
          username.recoveryWipePolicy ?? "graceful", username.aidPubHex ?? null,
          username.lastActive ?? username.claimedAt, username.adminRootPubHex ?? null,
        ),
        this.db.prepare(
          `INSERT INTO device_identities
            (account_id, device_id, device_pub_hex, platform_class, created_at, last_seen_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).bind(u, device.deviceId, device.devicePubHex, device.platformClass, device.createdAt, device.lastSeenAt, device.revokedAt),
        this.db.prepare(
          `INSERT INTO device_capability_grants
            (grant_id, username, device_id, device_pub_hex, scopes_json, issued_at, expires_at, signature_hex, revoked_at, signer_root, pq_signature_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          grant.grantId, u, grant.deviceId, grant.devicePubHex, grant.scopesJson,
          grant.issuedAt, grant.expiresAt, grant.signatureHex, grant.revokedAt, grant.signerRoot, grant.pqSignatureJson ?? null,
        ),
        this.db.prepare(
          `INSERT INTO account_profiles
            (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          u, account.revision, account.keyVersion, account.nonceHex, account.ciphertextHex,
          account.signerPubHex, account.signatureHex, account.issuedAt, account.updatedAt,
        ),
        this.db.prepare(
          `INSERT INTO device_self_profiles
            (account_id, device_id, revision, key_version, nonce_hex, ciphertext_hex, signer_pub_hex, signature_hex, issued_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          u, profile.deviceId, profile.revision, profile.keyVersion, profile.nonceHex, profile.ciphertextHex,
          profile.signerPubHex, profile.signatureHex, profile.issuedAt, profile.updatedAt,
        ),
        this.db.prepare(
          `INSERT INTO auth_codes
            (serial, username, server_name, server_domain, delegated_pubkey_hex, user_pubkey_hex, user_signature_hex,
             issued_at, expires_at, status, recorded_at, admin_root_pub_key_hex)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          authCode.serial, u, authCode.serverName, authCode.serverDomain, authCode.delegatedPubKeyHex,
          authCode.userPubKeyHex, authCode.userSignatureHex, authCode.issuedAt, authCode.expiresAt,
          authCode.status, authCode.recordedAt, authCode.adminRootPubKeyHex ?? null,
        ),
        this.db.prepare(
          `INSERT INTO demo_users
            (username, idempotency_key, snapshot_id, iso_r2_key, ttl_idle_minutes, region, size,
             active_server_id, active_server_ip, image, active_server_fqdn, last_activity_at, state, created_at,
             provision_phase, provision_phase_at, provision_last_error)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          u, demo.idempotencyKey, demo.snapshotId, demo.isoR2Key, demo.ttlIdleMinutes, demo.region, demo.size,
          demo.activeServerId, demo.activeServerIp, demo.image, demo.activeServerFqdn, demo.lastActivityAt,
          demo.state, demo.createdAt, demo.provisionPhase, demo.provisionPhaseAt, demo.provisionLastError,
        ),
      ]);
      return { ok: true, created: true, record: { ...demo, username: u } };
    } catch (error) {
      const after = await this.db.prepare("SELECT * FROM demo_users WHERE username = ? OR idempotency_key = ?")
        .bind(u, demo.idempotencyKey).first<DemoUserRow>();
      if (after && after.username === u && after.idempotency_key === demo.idempotencyKey) {
        return { ok: true, created: false, record: rowToDemoUser(after) };
      }
      const usernameTaken = await this.db.prepare("SELECT 1 AS hit FROM usernames WHERE username = ?")
        .bind(u).first<{ hit: number }>();
      return { ok: false, reason: usernameTaken ? "username-unavailable" : "initialization-conflict" };
    }
  }
  async cleanup(username: string, idempotencyKey: string) {
    const u = username.toLowerCase();
    const exact = await this.db.prepare(
      "SELECT 1 AS hit FROM demo_users WHERE username = ? AND idempotency_key = ?",
    ).bind(u, idempotencyKey).first<{ hit: number }>();
    if (!exact) return false;
    await this.db.batch([
      this.db.prepare("DELETE FROM auth_codes WHERE username = ?").bind(u),
      this.db.prepare("DELETE FROM demo_users WHERE username = ? AND idempotency_key = ?").bind(u, idempotencyKey),
      // An operator teardown, not a person giving a name up: the name is free again at once.
      ...demoGoneStatements(this.db, u, Date.now()),
      this.db.prepare("DELETE FROM usernames WHERE username = ?").bind(u),
    ]);
    return true;
  }
}

interface DeviceCapabilityGrantRow {
  grant_id: string;
  username: string;
  device_id: string;
  device_pub_hex: string;
  scopes_json: string;
  issued_at: number;
  expires_at: number;
  signature_hex: string;
  revoked_at: number | null;
  // Slice D (migration 0064). 'membership' | 'admin-root'. Nullable so a
  // SELECT against a DB that hasn't applied 0064 decodes safely; the helper
  // narrows to 'membership' on absence (matching the column DEFAULT).
  signer_root?: string | null;
  pq_signature_json?: string | null;
}
function rowToDeviceCapabilityGrant(
  r: DeviceCapabilityGrantRow,
): DeviceCapabilityGrantRecord {
  return {
    grantId: r.grant_id,
    username: r.username,
    deviceId: r.device_id,
    devicePubHex: r.device_pub_hex,
    scopesJson: r.scopes_json,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    signatureHex: r.signature_hex,
    revokedAt: r.revoked_at,
    signerRoot: r.signer_root === "admin-root" ? "admin-root" : "membership",
    ...(r.pq_signature_json ? { pqSignatureJson: r.pq_signature_json } : {}),
  };
}

export class D1DeviceCapabilityGrantStorage
  implements DeviceCapabilityGrantStorage
{
  constructor(private readonly db: D1Database) {}
  async put(rec: DeviceCapabilityGrantRecord) {
    // The unique partial index `idx_dcg_username_device_active`
    // enforces "at most one ACTIVE grant per (username, device_id)"
    // at the DB level — re-issuance MUST revoke the old row first.
    // We catch the surfaced UNIQUE-constraint message rather than
    // pre-checking, both to avoid the read-then-write race and to keep
    // the InMemory / D1 reason strings byte-identical.
    try {
      await this.db
        .prepare(
          `INSERT INTO device_capability_grants
            (grant_id, username, device_id, device_pub_hex,
             scopes_json, issued_at, expires_at, signature_hex, revoked_at,
             signer_root, pq_signature_json)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
        )
        .bind(
          rec.grantId,
          rec.username.toLowerCase(),
          rec.deviceId.toLowerCase(),
          rec.devicePubHex.toLowerCase(),
          rec.scopesJson,
          rec.issuedAt,
          rec.expiresAt,
          rec.signatureHex,
          rec.revokedAt,
          rec.signerRoot ?? "membership",
          rec.pqSignatureJson ?? null,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE/i.test(msg)) {
        return {
          ok: false as const,
          reason: "duplicate active grant for (username, device_id)",
        };
      }
      throw e;
    }
  }
  async get(grantId: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM device_capability_grants WHERE grant_id = ?1`,
      )
      .bind(grantId)
      .first<DeviceCapabilityGrantRow>();
    return r ? rowToDeviceCapabilityGrant(r) : undefined;
  }
  async listForUser(username: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM device_capability_grants
         WHERE username = ?1
         ORDER BY issued_at DESC`,
      )
      .bind(username.toLowerCase())
      .all<DeviceCapabilityGrantRow>();
    return (r.results ?? []).map(rowToDeviceCapabilityGrant);
  }
  async getActiveForUserDevice(username: string, deviceId: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM device_capability_grants
         WHERE username = ?1 AND device_id = ?2 AND revoked_at IS NULL`,
      )
      .bind(username.toLowerCase(), deviceId.toLowerCase())
      .all<DeviceCapabilityGrantRow>();
    const rows = r.results ?? [];
    if (rows.length > 1) {
      // Defensive — the unique partial index should make this
      // unreachable. Fail loudly so a misconfigured DB is impossible
      // to silently keep using.
      throw new Error(
        `getActiveForUserDevice: more than one active grant for ` +
          `${username}/${deviceId}`,
      );
    }
    return rows[0] ? rowToDeviceCapabilityGrant(rows[0]) : undefined;
  }
  async getByDevicePub(devicePubHex: string) {
    // Most-recent ACTIVE row for the pubkey. ORDER BY issued_at DESC
    // + LIMIT 1 picks the right one when a device has been re-labeled
    // and the old grant tombstoned; the partial-active filter excludes
    // tombstones outright.
    const r = await this.db
      .prepare(
        `SELECT * FROM device_capability_grants
         WHERE device_pub_hex = ?1 AND revoked_at IS NULL
         ORDER BY issued_at DESC
         LIMIT 1`,
      )
      .bind(devicePubHex.toLowerCase())
      .first<DeviceCapabilityGrantRow>();
    return r ? rowToDeviceCapabilityGrant(r) : undefined;
  }
  async setPqSignature(grantId: string, pqSignatureJson: string) {
    const r = await this.db
      .prepare(`UPDATE device_capability_grants SET pq_signature_json = ?1 WHERE grant_id = ?2 AND pq_signature_json IS NULL`)
      .bind(pqSignatureJson, grantId)
      .run();
    return (r.meta.changes ?? 0) > 0;
  }
  async revoke(grantId: string, revokedAt: number) {
    const r = await this.db
      .prepare(
        `UPDATE device_capability_grants SET revoked_at = ?1 WHERE grant_id = ?2`,
      )
      .bind(revokedAt, grantId)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    if (meta?.changes !== undefined && meta.changes === 0) {
      throw new Error("unknown grantId");
    }
  }
}

export class D1Storage implements Storage {
  names: D1NameRegistryStorage;
  usernames: UsernameStorage;
  schemaVersion: SchemaVersionStorage;
  suggestionQueue: SuggestionQueueStorage;
  suggestThrottle: SuggestThrottleStorage;
  usernameOffers: UsernameOfferStorage;
  nameDibsClaims: NameDibsClaimStorage;
  nameChanges: NameChangeStorage;
  usernameAliases: UsernameAliasStorage;
  daemonStatus: DaemonStatusStorage;
  serverHealth: ServerHealthStorage;
  authCodes: AuthCodeStorage;
  servers: ServerStorage;
  routing: RoutingStorage;
  installEvents: InstallEventStorage;
  provisionStatus: ProvisionStatusStorage;
  auditEvents: AuditEventStorage;
  luksKeys: LuksKeyStorage;
  autoUnlockLeases: AutoUnlockLeaseStorage;
  secretMailbox: SecretMailboxStorage;
  serverTransfers: ServerTransferStorage;
  serverEvictions: ServerEvictionStorage;
  serverMigrations: ServerMigrationStorage;
  adminRootRotations: AdminRootRotationStorage;
  accountKeyRotations: AccountKeyRotationStorage;
  boxSealedLeases: BoxSealedLeaseStorage;
  watchBootKeys: WatchBootKeyStorage;
  bootSuspensions: BootSuspensionStorage;
  pendingRePairs: PendingRePairStorage;
  webauthnRecovery: WebauthnRecoveryStorage;
  marketplace: MarketplaceStorage;
  pushTokens: PushTokenStorage;
  deviceIdentities: DeviceIdentityStorage;
  accountProfiles: AccountProfileStorage;
  deviceSelfProfiles: DeviceSelfProfileStorage;
  deviceManagedProfiles: DeviceManagedProfileStorage;
  accountDirectoryKeyGrants: AccountDirectoryKeyGrantStorage;
  llmPromo: LlmPromoStorage;
  tiers: TierStorage;
  entitlementRevocations: EntitlementRevocationStorage;
  userServiceAliases: UserServiceAliasStorage;
  voiciLinks: VoiciLinkStorage;
  voiciNames: VoiciNameStorage;
  customDomainOrders: CustomDomainOrderStorage;
  demoLlmLedger: DemoLlmLedgerStorage;
  installPolicyFanout: InstallPolicyFanoutStorage;
  demoUsers: DemoUsersStorage;
  accountProvisioning: AccountProvisioningStorage;
  demoAccountProvisioning: DemoAccountProvisioningStorage;
  deviceCapabilityGrants: DeviceCapabilityGrantStorage;
  watchDelegates: WatchDelegateStorage;
  mintReservations: MintReservationStorage;
  acmeAccountKeyGrants: AcmeAccountKeyGrantStorage;
  acmeAccountKeyDelivery: AcmeAccountKeyDeliveryStorage;
  ctAlerts: CtAlertStorage;
  trustExceptions: TrustExceptionStorage;
  serviceInvites: ServiceInviteStorage;
  namespace: NamespaceStorage;
  peerBackupManifests: PeerBackupManifestStorage;
  serverShares: ServerShareStorage;
  adminRootRecoveries: AdminRootRecoveryStorage;
  recoveryTotp: RecoveryTotpStorage;
  serverOrders: ServerOrderStorage;
  serverBootKeys: ServerBootKeyStorage;
  pqTrust: PqTrustStorage;
  voici: VoiciStorage;
  /** voi.ci calls (migration 0146). */
  voiciCalls: VoiciCallStorage;
  voiciComments: VoiciCommentsStorage;
  relayHealth: RelayHealthStorage;
  syncCrowns: SyncCrownStorage;
  boxProxyLane: BoxProxyLaneStorage;
  /** Flagship Vault (migration 0171). */
  vault: VaultStorage;
  directAccess: DirectAccessStorage;
  /** Retail box claims (migration 0134). */
  boxClaims: BoxClaimStorage;
  /** Enterprise orgs (migration 0141). */
  orgs: OrgStorage;
  constructor(db: D1Database) {
    this.names = new D1NameRegistryStorage(db);
    this.usernames = new D1UsernameStorage(db);
    this.schemaVersion = new D1SchemaVersionStorage(db);
    this.suggestionQueue = new D1SuggestionQueueStorage(db);
    this.suggestThrottle = new D1SuggestThrottleStorage(db);
    this.usernameOffers = new D1UsernameOfferStorage(db);
    this.nameDibsClaims = new D1NameDibsClaimStorage(db);
    this.nameChanges = new D1NameChangeStorage(db);
    this.usernameAliases = new D1UsernameAliasStorage(db);
    this.daemonStatus = new D1DaemonStatusStorage(db);
    this.serverHealth = new D1ServerHealthStorage(db);
    this.authCodes = new D1AuthCodeStorage(db);
    this.servers = new D1ServerStorage(db);
    this.routing = new D1RoutingStorage(db);
    this.installEvents = new D1InstallEventStorage(db);
    this.provisionStatus = new D1ProvisionStatusStorage(db);
    this.auditEvents = new D1AuditEventStorage(db);
    this.luksKeys = new D1LuksKeyStorage(db);
    this.autoUnlockLeases = new D1AutoUnlockLeaseStorage(db);
    this.secretMailbox = new D1SecretMailboxStorage(db);
    this.serverTransfers = new D1ServerTransferStorage(db);
    this.serverEvictions = new D1ServerEvictionStorage(db);
    this.serverMigrations = new D1ServerMigrationStorage(db);
    this.adminRootRotations = new D1AdminRootRotationStorage(db);
    this.accountKeyRotations = new D1AccountKeyRotationStorage(db);
    this.boxSealedLeases = new D1BoxSealedLeaseStorage(db);
    this.watchBootKeys = new D1WatchBootKeyStorage(db);
    this.bootSuspensions = new D1BootSuspensionStorage(db);
    this.pendingRePairs = new D1PendingRePairStorage(db);
    this.webauthnRecovery = new D1WebauthnRecoveryStorage(db);
    this.marketplace = new D1MarketplaceStorage(db);
    this.pushTokens = new D1PushTokenStorage(db);
    this.deviceIdentities = new D1DeviceIdentityStorage(db);
    this.accountProfiles = new D1AccountProfileStorage(db);
    this.deviceSelfProfiles = new D1DeviceSelfProfileStorage(db);
    this.deviceManagedProfiles = new D1DeviceManagedProfileStorage(db);
    this.accountDirectoryKeyGrants = new D1AccountDirectoryKeyGrantStorage(db);
    this.llmPromo = new D1LlmPromoStorage(db);
    this.tiers = new D1TierStorage(db);
    this.entitlementRevocations = new D1EntitlementRevocationStorage(db);
    this.userServiceAliases = new D1UserServiceAliasStorage(db);
    this.voiciLinks = new D1VoiciLinkStorage(db);
    this.voiciNames = new D1VoiciNameStorage(db);
    this.customDomainOrders = new D1CustomDomainOrderStorage(db);
    this.demoLlmLedger = new D1DemoLlmLedgerStorage(db);
    this.installPolicyFanout = new D1InstallPolicyFanoutStorage(db);
    this.demoUsers = new D1DemoUsersStorage(db);
    this.accountProvisioning = new D1AccountProvisioningStorage(db);
    this.demoAccountProvisioning = new D1DemoAccountProvisioningStorage(db);
    this.deviceCapabilityGrants = new D1DeviceCapabilityGrantStorage(db);
    this.watchDelegates = new D1WatchDelegateStorage(db);
    this.mintReservations = new D1MintReservationStorage(db);
    this.acmeAccountKeyGrants = new D1AcmeAccountKeyGrantStorage(db);
    this.acmeAccountKeyDelivery = new D1AcmeAccountKeyDeliveryStorage(db);
    this.ctAlerts = new D1CtAlertStorage(db);
    this.trustExceptions = new D1TrustExceptionStorage(db);
    this.serviceInvites = new D1ServiceInviteStorage(db);
    this.namespace = new D1NamespaceStorage(db);
    this.peerBackupManifests = new D1PeerBackupManifestStorage(db);
    this.serverShares = new D1ServerShareStorage(db);
    this.adminRootRecoveries = new D1AdminRootRecoveryStorage(db);
    this.recoveryTotp = new D1RecoveryTotpStorage(db);
    this.serverOrders = new D1ServerOrderStorage(db);
    this.serverBootKeys = new D1ServerBootKeyStorage(db);
    this.pqTrust = new D1PqTrustStorage(db);
    this.voici = new D1VoiciStorage(db);
    this.voiciCalls = new D1VoiciCallStorage(db);
    this.voiciComments = new D1VoiciCommentsStorage(db);
    this.relayHealth = new D1RelayHealthStorage(db);
    this.syncCrowns = new D1SyncCrownStorage(db);
    this.boxProxyLane = new D1BoxProxyLaneStorage(db);
    this.vault = new D1VaultStorage(db);
    this.directAccess = new D1DirectAccessStorage(db);
    this.boxClaims = new D1BoxClaimStorage(db);
    this.orgs = new D1OrgStorage(db);
  }
}

/** D1 SchemaVersionStorage (OPS-2) — the migration ledger (migration
 *  0049). `record` INSERTs and treats a PRIMARY-KEY collision as
 *  "already recorded" (returns false, original appliedAt preserved). */
export class D1SchemaVersionStorage implements SchemaVersionStorage {
  constructor(private readonly db: D1Database) {}
  async record(version: string, at: number): Promise<boolean> {
    try {
      await this.db
        .prepare(
          `INSERT INTO schema_version (version, applied_at) VALUES (?1, ?2)`,
        )
        .bind(version, at)
        .run();
      return true;
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(msg)) return false;
      throw e;
    }
  }
  async list(): Promise<SchemaVersionRecord[]> {
    const r = await this.db
      .prepare(
        `SELECT version, applied_at FROM schema_version ORDER BY version ASC`,
      )
      .all<{ version: string; applied_at: number }>();
    return (r.results ?? []).map((row) => ({
      version: row.version,
      appliedAt: row.applied_at,
    }));
  }
  async has(version: string): Promise<boolean> {
    const r = await this.db
      .prepare(`SELECT 1 FROM schema_version WHERE version = ?1 LIMIT 1`)
      .bind(version)
      .first();
    return !!r;
  }
}

/** D1 username suggestion queue (migration 0061). Pop order matches the
 *  (enqueued_at, name) index, so D1 ↔ InMemory agree exactly. */
export class D1SuggestionQueueStorage implements SuggestionQueueStorage {
  constructor(private readonly db: D1Database) {}
  async enqueue(names: string[], at: number): Promise<number> {
    let added = 0;
    for (const raw of names) {
      const name = raw.toLowerCase();
      const r = await this.db
        .prepare(
          `INSERT OR IGNORE INTO username_suggestion_queue (name, enqueued_at) VALUES (?1, ?2)`,
        )
        .bind(name, at)
        .run();
      // D1 surfaces affected-row count via meta.changes (1 = inserted, 0 = dup).
      if ((r.meta?.changes ?? 0) > 0) added += 1;
    }
    return added;
  }
  async popOldest(): Promise<string | null> {
    const row = await this.db
      .prepare(
        `SELECT name FROM username_suggestion_queue ORDER BY enqueued_at ASC, name ASC LIMIT 1`,
      )
      .first<{ name: string }>();
    if (!row) return null;
    await this.db
      .prepare(`DELETE FROM username_suggestion_queue WHERE name = ?1`)
      .bind(row.name)
      .run();
    return row.name;
  }
  async count(): Promise<number> {
    const r = await this.db
      .prepare(`SELECT COUNT(*) AS n FROM username_suggestion_queue`)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }
  async list(): Promise<string[]> {
    const r = await this.db
      .prepare(
        `SELECT name FROM username_suggestion_queue ORDER BY enqueued_at ASC, name ASC`,
      )
      .all<{ name: string }>();
    return (r.results ?? []).map((row) => row.name);
  }
}

/** D1 per-device regenerate throttle (migration 0061). */
export class D1SuggestThrottleStorage implements SuggestThrottleStorage {
  constructor(private readonly db: D1Database) {}
  async get(deviceKey: string): Promise<SuggestThrottleRecord | undefined> {
    const r = await this.db
      .prepare(
        `SELECT device_key, count, window_start, last_at, next_allowed_at
           FROM username_suggest_throttle WHERE device_key = ?1`,
      )
      .bind(deviceKey)
      .first<{
        device_key: string;
        count: number;
        window_start: number;
        last_at: number;
        next_allowed_at: number;
      }>();
    if (!r) return undefined;
    return {
      deviceKey: r.device_key,
      count: r.count,
      windowStart: r.window_start,
      lastAt: r.last_at,
      nextAllowedAt: r.next_allowed_at,
    };
  }
  async upsert(rec: SuggestThrottleRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO username_suggest_throttle
           (device_key, count, window_start, last_at, next_allowed_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(device_key) DO UPDATE SET
           count = excluded.count,
           window_start = excluded.window_start,
           last_at = excluded.last_at,
           next_allowed_at = excluded.next_allowed_at`,
      )
      .bind(rec.deviceKey, rec.count, rec.windowStart, rec.lastAt, rec.nextAllowedAt)
      .run();
  }
  async prune(olderThan: number): Promise<number> {
    const r = await this.db
      .prepare(`DELETE FROM username_suggest_throttle WHERE last_at < ?1`)
      .bind(olderThan)
      .run();
    return r.meta?.changes ?? 0;
  }
}

/** D1 recently-offered-handles roster (migration 0062) — the claim gate. */
/**
 * Paid name change (migration 0094). One D1 batch — D1 runs it as a single
 * transaction — so a rename either moves every account row or none:
 *   1. defer foreign-key checks to commit (device_identities and friends
 *      reference usernames(username); the parent and children move together);
 *   2. clear rows still keyed by the NEW name — leftovers of a deleted account
 *      that once held it, which must not surface under this account;
 *   3. copy the usernames row (every column, read from the live schema) under
 *      the new name — a concurrent signup on the name makes this fail and
 *      roll the whole batch back;
 *   4. rewrite each RENAMED_ACCOUNT_COLUMNS column, old → new;
 *   5. delete the old usernames row, and append to the history.
 */
interface NameChangeRow {
  aid_pub_hex: string;
  old_username: string;
  new_username: string;
  changed_at: number;
  request_json?: string | null;
  signature_hex?: string | null;
}

function nameChangeFromRow(x: NameChangeRow): NameChangeRecord {
  return {
    aidPubHex: x.aid_pub_hex,
    oldUsername: x.old_username,
    newUsername: x.new_username,
    at: x.changed_at,
    ...(x.request_json ? { requestJson: x.request_json } : {}),
    ...(x.signature_hex ? { signatureHex: x.signature_hex } : {}),
  };
}

/** SQL: `col` is `<one label>` + the bound suffix (`.<account>.<apex>`), so only the account's server names match. */
function serverNameMatch(col: string, suffix: string): string {
  return `(length(${col}) > length(${suffix}) AND lower(substr(${col}, -length(${suffix}))) = ${suffix} AND instr(substr(${col}, 1, length(${col}) - length(${suffix})), '.') = 0)`;
}

/** SQL: `col` with its suffix `from` replaced by `to`. */
function serverNameRewrite(col: string, from: string, to: string): string {
  return `(lower(substr(${col}, 1, length(${col}) - length(${from}))) || ${to})`;
}

export class D1NameChangeStorage implements NameChangeStorage {
  readonly paymentInBatch = true;
  constructor(private readonly db: D1Database) {}

  async renameAccount(
    rec: NameChangeRecord,
    payment?: RenamePayment,
  ): Promise<{ ok: true } | { ok: false; reason: string; payment?: RenamePaymentFailure; spent?: string[] }> {
    const oldName = rec.oldUsername.toLowerCase();
    const newName = rec.newUsername.toLowerCase();
    const prev = await this.db.prepare("SELECT 1 AS hit FROM usernames WHERE username = ?1").bind(oldName).first();
    if (!prev) return { ok: false, reason: "account not found" };

    const tables = new Set(
      ((await this.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all<{ name: string }>()).results ?? [])
        .map((r) => r.name),
    );
    const cols = ((await this.db.prepare("PRAGMA table_info(usernames)").all<{ name: string }>()).results ?? [])
      .map((r) => r.name);
    if (!cols.includes("username")) return { ok: false, reason: "usernames schema unreadable" };
    // Quantum-safe trust signs the account name in (the account-irk and admin-root bindings, every policy change):
    // those rows stay as signed. The chains move with each server's scope below and are carried to the new name by
    // the renaming device (assurancePolicyCarry.ts); the account's devices bind their keys again under it.
    const pqHeld = async (sql: string): Promise<boolean> =>
      !!(await this.db.prepare(sql).bind(oldName).first<{ hit: number }>());
    // The voi.ci page, its pieces and the sealed Messages state move with the account; the renaming device signs the
    // page's index and seals the state again under the new name. A draft post another device sent for the page is
    // signed and sealed for the old name by that device, so a rename waits until the page's drafts are published.
    if (tables.has("voici_drafts") && (await pqHeld("SELECT 1 AS hit FROM voici_drafts WHERE username = ?1 LIMIT 1"))) {
      return { ok: false, reason: "drafts-pending: publish or discard the posts waiting for your voi.ci page first" };
    }
    const others = cols.filter((c) => c !== "username");
    const present = RENAMED_ACCOUNT_COLUMNS.filter(([t]) => tables.has(t));
    if (payment) {
      const need = [
        ...(payment.nullifiers ? ["voucher_nullifiers", "voucher_key_supply", "voucher_spend_guards"] : []),
        ...(payment.grantCodeHash || payment.code ? ["vouchers", "voucher_spend_guards"] : []),
        ...(payment.op ? ["voucher_spend_ops"] : []),
      ];
      if (need.some((t) => !tables.has(t))) return { ok: false, reason: "payment-unavailable", payment: "payment-unavailable" };
    }
    const apex = (rec.serverApex ?? "flagship.services").trim().toLowerCase().replace(/^\./, "").replace(/\.$/, "");
    const oldSuffix = `.${oldName}.${apex}`;
    const newSuffix = `.${newName}.${apex}`;

    const stmts: D1PreparedStatement[] = [this.db.prepare("PRAGMA defer_foreign_keys = ON")];
    for (const [t, c] of present) {
      // A voucher redeemed by a previous holder of the name is payment history,
      // never shown to anyone — leave it.
      if (t === "vouchers") continue;
      stmts.push(this.db.prepare(`DELETE FROM ${t} WHERE ${c} = ?1`).bind(newName));
    }
    // Records signed over the old names can't move; the renaming device signs new ones. A previous holder's under the
    // new name go too.
    for (const [t, c] of DROPPED_ON_RENAME_COLUMNS) {
      if (tables.has(t)) stmts.push(this.db.prepare(`DELETE FROM ${t} WHERE ${c} IN (?1, ?2)`).bind(oldName, newName));
    }
    // The account's servers move to `<server>.<new>.<apex>`. A previous holder's leftovers under those names go
    // first, so a moved row never meets one; then each server's old name is kept for the boot routes.
    const serverCols = RENAMED_SERVER_DOMAIN_COLUMNS.filter(([t]) => tables.has(t));
    for (const [t, c] of serverCols) {
      stmts.push(this.db.prepare(`DELETE FROM ${t} WHERE ${serverNameMatch(c, "?1")}`).bind(newSuffix));
    }
    if (tables.has("server_renames")) {
      stmts.push(
        this.db
          .prepare(`UPDATE server_renames SET new_domain = ${serverNameRewrite("new_domain", "?1", "?2")} WHERE ${serverNameMatch("new_domain", "?1")}`)
          .bind(oldSuffix, newSuffix),
      );
      stmts.push(
        this.db
          .prepare(
            `INSERT OR REPLACE INTO server_renames (old_domain, new_domain, renamed_at)
               SELECT lower(server_domain), ${serverNameRewrite("lower(server_domain)", "?1", "?2")}, ?3 FROM servers WHERE ${serverNameMatch("server_domain", "?1")}`,
          )
          .bind(oldSuffix, newSuffix, rec.at),
      );
      // A server back at a name it had before needs no alias for it.
      stmts.push(this.db.prepare("DELETE FROM server_renames WHERE old_domain = new_domain"));
    }
    for (const [t, c] of serverCols) {
      if (t === "server_renames") continue;
      stmts.push(
        this.db.prepare(`UPDATE ${t} SET ${c} = ${serverNameRewrite(c, "?1", "?2")} WHERE ${serverNameMatch(c, "?1")}`).bind(oldSuffix, newSuffix),
      );
    }
    // Quantum-safe trust: each scope's assurance-policy chain moves to the server's new name (the rows keep the bytes
    // the owner signed under the old one; the renaming device signs a carry that continues the chain under the new
    // name, assurancePolicyCarry.ts), so a strict server stays strict with no gap. A previous holder's chains under
    // the new names go first. The account-irk and admin-root bindings name the account: the old ones stay (the next
    // binding under the new name must keep their ML-DSA key) and a previous holder's under the new name go.
    for (const t of ["assurance_policy_changes", "assurance_policy_states"]) {
      if (!tables.has(t)) continue;
      const dom = "substr(scope_id, 1, instr(scope_id, ':') - 1)";
      const scoped = "scope_kind NOT IN ('installation', 'device') AND instr(scope_id, ':') > 1";
      stmts.push(this.db.prepare(`DELETE FROM ${t} WHERE scope_kind = 'installation' AND ${serverNameMatch("scope_id", "?1")}`).bind(newSuffix));
      stmts.push(this.db.prepare(`DELETE FROM ${t} WHERE ${scoped} AND ${serverNameMatch(dom, "?1")}`).bind(newSuffix));
      stmts.push(
        this.db
          .prepare(`UPDATE ${t} SET scope_id = ${serverNameRewrite("scope_id", "?1", "?2")} WHERE scope_kind = 'installation' AND ${serverNameMatch("scope_id", "?1")}`)
          .bind(oldSuffix, newSuffix),
      );
      stmts.push(
        this.db
          .prepare(`UPDATE ${t} SET scope_id = ${serverNameRewrite(dom, "?1", "?2")} || substr(scope_id, instr(scope_id, ':')) WHERE ${scoped} AND ${serverNameMatch(dom, "?1")}`)
          .bind(oldSuffix, newSuffix),
      );
    }
    if (tables.has("pq_key_bindings")) {
      stmts.push(this.db.prepare("DELETE FROM pq_key_bindings WHERE role IN ('account-irk', 'admin-root') AND subject_id = ?1").bind(newName));
    }
    for (const [t, c] of RENAMED_SERVER_URL_COLUMNS) {
      if (!tables.has(t)) continue;
      // `https://<host><old suffix>` followed by the path, a port, a query, a fragment or nothing.
      // Only inside the host: the match must end where the host does (before the first `/`, or the URL's end).
      const hostEnd = `(8 + instr(substr(${c}, 9) || '/', '/'))`;
      for (const end of ["/", ":", "?", "#"]) {
        stmts.push(
          this.db
            .prepare(
              `UPDATE ${t} SET ${c} = substr(${c}, 1, instr(${c}, ?1) - 1) || ?2 || substr(${c}, instr(${c}, ?1) + length(?1))
                WHERE ${c} LIKE 'https://%' AND instr(${c}, ?1) > 8 AND instr(${c}, ?1) + length(?1) - 1 <= ${hostEnd}`,
            )
            .bind(`${oldSuffix}${end}`, `${newSuffix}${end}`),
        );
      }
      stmts.push(
        this.db
          .prepare(
            `UPDATE ${t} SET ${c} = substr(${c}, 1, length(${c}) - length(?1)) || ?2
              WHERE ${c} LIKE 'https://%' AND instr(substr(${c}, 9), '/') = 0 AND substr(${c}, -length(?1)) = ?1`,
          )
          .bind(oldSuffix, newSuffix),
      );
    }
    for (const [t, c] of RENAMED_SERVER_DOMAIN_JSON_COLUMNS) {
      if (!tables.has(t)) continue;
      stmts.push(
        this.db
          .prepare(`UPDATE ${t} SET ${c} = replace(${c}, ?1, ?2) WHERE instr(${c}, ?1) > 0`)
          .bind(`${oldSuffix}"`, `${newSuffix}"`),
      );
    }
    stmts.push(
      this.db
        .prepare(
          `INSERT INTO usernames (username, ${others.join(", ")}) SELECT ?1, ${others.join(", ")} FROM usernames WHERE username = ?2`,
        )
        .bind(newName, oldName),
    );
    for (const [t, c] of present) {
      stmts.push(this.db.prepare(`UPDATE ${t} SET ${c} = ?1 WHERE ${c} = ?2`).bind(newName, oldName));
    }
    // The names registry (migration 0127) moves in the same batch: the old name is held (or released, for a name
    // nobody but its owner saw) and the new one claimed under its look-alike key, so a taken or too-similar new name
    // rolls the whole rename back.
    if (tables.has("names")) stmts.push(...renameOwnerStatements(this.db, oldName, newName, rec.at, rec.oldNameHoldMs ?? NAME_HOLD_MS));
    stmts.push(this.db.prepare("DELETE FROM usernames WHERE username = ?1").bind(oldName));
    // The relay log learns each live server under its new name (the shape trg_relay_log_box_inserted writes).
    if (tables.has("relay_log")) {
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO relay_log (kind, at, account, src, f1, f2, f3, f4, created_at)
               SELECT 'box-register', ?2, lower(username), lower(server_domain), NULL, lower(identity_pubkey_hex), CAST(reg_gen AS TEXT), '', ?2
                 FROM servers
                WHERE username = ?1 AND revoked_at IS NULL AND reg_gen >= 1 AND length(identity_pubkey_hex) = 64
                  AND lower(identity_pubkey_hex) NOT GLOB '*[^0-9a-f]*' AND length(server_domain) BETWEEN 3 AND 253
                  AND lower(server_domain) NOT GLOB '*[^a-z0-9.-]*'`,
          )
          .bind(newName, rec.at),
      );
    }
    stmts.push(
      this.db
        .prepare(
          "INSERT INTO name_changes (aid_pub_hex, old_username, new_username, changed_at, request_json, signature_hex) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(rec.aidPubHex.toLowerCase(), oldName, newName, rec.at, rec.requestJson ?? null, rec.signatureHex ?? null),
    );
    if (payment) stmts.push(...this.paymentStatements(payment, newName, rec.at));
    try {
      await this.db.batch(stmts);
    } catch (e) {
      const msg = String((e as Error)?.message ?? e);
      if (payment) {
        const why = await this.paymentFailure(payment);
        if (why) return { ok: false, reason: why.payment, ...why };
      }
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(msg)) return { ok: false, reason: "name already taken" };
      throw e;
    }
    return { ok: true };
  }

  /**
   * The rename's payment, appended to its batch (0.5 runbook §10): the nullifiers under the supply ceiling (as a
   * voucher spend commits them, voucherSpendOps.ts), the grant (unredeemed, then deleted), the code (redeemed by the
   * new name), the operation's reply. Any failed condition inserts NULL into the always-empty guard table, which
   * aborts the whole batch, the rename with it.
   */
  private paymentStatements(p: RenamePayment, newName: string, at: number): D1PreparedStatement[] {
    const db = this.db;
    const guard = (cond: string) => `INSERT INTO voucher_spend_guards (ok) SELECT CASE WHEN ${cond} THEN 1 END`;
    const out: D1PreparedStatement[] = [];
    if (p.nullifiers && p.nullifiers.items.length > 0) {
      for (const f of p.nullifiers.items) {
        out.push(
          db
            .prepare(
              "INSERT INTO voucher_nullifiers (nullifier, key_id, spent_day) SELECT ?1, ?2, ?3 " +
                "WHERE EXISTS (SELECT 1 FROM voucher_key_supply WHERE key_id = ?2 AND spent < signed)",
            )
            .bind(f.nullifier, f.keyId, p.nullifiers.day),
        );
      }
      const ids = p.nullifiers.items.map((f) => f.nullifier);
      const ph = ids.map((_, i) => `?${i + 2}`).join(",");
      out.push(db.prepare(guard(`(SELECT COUNT(*) FROM voucher_nullifiers WHERE nullifier IN (${ph})) = ?1`)).bind(ids.length, ...ids));
    }
    if (p.grantCodeHash) {
      out.push(
        db
          .prepare(guard("EXISTS (SELECT 1 FROM vouchers WHERE code_hash = ?1 AND redeemed_at IS NULL AND kind IN ('name-grant', 'name-grant-paid'))"))
          .bind(p.grantCodeHash),
      );
      out.push(db.prepare("DELETE FROM vouchers WHERE code_hash = ?1").bind(p.grantCodeHash));
    }
    if (p.code) {
      out.push(
        db
          .prepare("UPDATE vouchers SET redeemed_at = ?1, redeemed_by = ?2 WHERE code_hash = ?3 AND redeemed_at IS NULL AND IFNULL(kind, 'tier') = ?4")
          .bind(at, newName, p.code.codeHash, p.code.kind),
      );
      out.push(db.prepare(guard("EXISTS (SELECT 1 FROM vouchers WHERE code_hash = ?1 AND redeemed_at = ?2 AND redeemed_by = ?3)")).bind(p.code.codeHash, at, newName));
    }
    if (p.op) {
      out.push(db.prepare("DELETE FROM voucher_spend_ops WHERE created_at < ?1").bind(at - SPEND_OP_KEEP_MS));
      // Fails on the primary key when the operation committed before.
      out.push(
        db
          .prepare("INSERT INTO voucher_spend_ops (op, username, for_what, result, rights_revision, created_at) VALUES (?1, ?2, ?3, ?4, NULL, ?5)")
          .bind(p.op.op, newName, p.op.forWhat, p.op.result, at),
      );
    }
    if (p.nullifiers || p.grantCodeHash || p.code) out.push(db.prepare("DELETE FROM voucher_spend_guards").bind());
    return out;
  }

  /** Why a batch with a payment rolled back, when the payment was the reason (read after the fact); else null. */
  private async paymentFailure(p: RenamePayment): Promise<{ payment: RenamePaymentFailure; spent?: string[] } | null> {
    const db = this.db;
    if (p.op && (await db.prepare("SELECT 1 AS x FROM voucher_spend_ops WHERE op = ?1").bind(p.op.op).first())) return { payment: "op-exists" };
    if (p.nullifiers && p.nullifiers.items.length > 0) {
      const spent: string[] = [];
      for (const f of p.nullifiers.items) {
        if (await db.prepare("SELECT 1 AS x FROM voucher_nullifiers WHERE nullifier = ?1").bind(f.nullifier).first()) spent.push(f.nullifier);
      }
      if (spent.length > 0) return { payment: "voucher-spent", spent };
      for (const k of new Set(p.nullifiers.items.map((f) => f.keyId))) {
        if (!(await db.prepare("SELECT 1 AS x FROM voucher_key_supply WHERE key_id = ?1 AND spent < signed").bind(k).first())) return { payment: "exhausted" };
      }
    }
    if (p.grantCodeHash) {
      const g = await db.prepare("SELECT 1 AS x FROM vouchers WHERE code_hash = ?1 AND redeemed_at IS NULL").bind(p.grantCodeHash).first();
      if (!g) return { payment: "grant-used" };
    }
    if (p.code) {
      const c = await db.prepare("SELECT 1 AS x FROM vouchers WHERE code_hash = ?1 AND redeemed_at IS NULL").bind(p.code.codeHash).first();
      if (!c) return { payment: "code-used" };
    }
    return null;
  }

  async countSince(aidPubHex: string, since: number): Promise<number> {
    const r = await this.db
      .prepare("SELECT COUNT(*) AS n FROM name_changes WHERE aid_pub_hex = ?1 AND changed_at >= ?2")
      .bind(aidPubHex.toLowerCase(), since)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }

  async history(aidPubHex: string): Promise<NameChangeRecord[]> {
    const r = await this.db
      .prepare("SELECT * FROM name_changes WHERE aid_pub_hex = ?1 ORDER BY changed_at ASC")
      .bind(aidPubHex.toLowerCase())
      .all<NameChangeRow>();
    return (r.results ?? []).map(nameChangeFromRow);
  }

  async serverRenamedTo(oldDomain: string): Promise<string | null> {
    try {
      const r = await this.db
        .prepare("SELECT new_domain FROM server_renames WHERE old_domain = ?1")
        .bind(oldDomain.trim().toLowerCase())
        .first<{ new_domain: string }>();
      return r?.new_domain ?? null;
    } catch {
      return null;
    }
  }

  async fromName(oldUsername: string): Promise<NameChangeRecord[]> {
    const r = await this.db
      .prepare("SELECT * FROM name_changes WHERE old_username = ?1 ORDER BY changed_at DESC LIMIT 8")
      .bind(oldUsername.toLowerCase())
      .all<NameChangeRow>();
    return (r.results ?? []).map(nameChangeFromRow);
  }
}

interface NameDibsClaimRow {
  name: string;
  username: string;
  irk_pub_hex: string;
  nonce: string;
  created_at: number;
  attempts: number;
  verified_at: number | null;
  method: string | null;
  consumed_at: number | null;
}

function rowToNameDibsClaim(r: NameDibsClaimRow): NameDibsClaimRecord {
  return {
    name: r.name,
    username: r.username,
    irkPubHex: r.irk_pub_hex,
    nonce: r.nonce,
    createdAt: r.created_at,
    attempts: r.attempts,
    ...(r.verified_at !== null ? { verifiedAt: r.verified_at } : {}),
    ...(r.method === "dns" || r.method === "http" ? { method: r.method } : {}),
    ...(r.consumed_at !== null ? { consumedAt: r.consumed_at } : {}),
  };
}

/** Name-dibs claims (migration 0092). "At most one verified claim per name" is
 *  a partial UNIQUE index, so two racing verifications can't both win. */
export class D1NameDibsClaimStorage implements NameDibsClaimStorage {
  constructor(private readonly db: D1Database) {}
  async start(rec: { name: string; username: string; irkPubHex: string; nonce: string; createdAt: number }): Promise<NameDibsClaimRecord> {
    const name = rec.name.toLowerCase();
    const username = rec.username.toLowerCase();
    await this.db.batch([
      this.db
        .prepare(`INSERT INTO name_dibs_starts (username, started_at) VALUES (?1, ?2)`)
        .bind(username, rec.createdAt),
      this.db
        .prepare(
          `INSERT INTO name_dibs_claims (name, username, irk_pub_hex, nonce, created_at, attempts)
           VALUES (?1, ?2, ?3, ?4, ?5, 1)
           ON CONFLICT(name, username) DO UPDATE SET
             irk_pub_hex = excluded.irk_pub_hex,
             nonce = excluded.nonce,
             created_at = excluded.created_at,
             attempts = name_dibs_claims.attempts + 1
           WHERE name_dibs_claims.verified_at IS NULL`,
        )
        .bind(name, username, rec.irkPubHex.toLowerCase(), rec.nonce.toLowerCase(), rec.createdAt),
    ]);
    const row = await this.get(name, username);
    if (!row) throw new Error("name dibs claim vanished after start");
    return row;
  }
  async get(name: string, username: string): Promise<NameDibsClaimRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT * FROM name_dibs_claims WHERE name = ?1 AND username = ?2`)
      .bind(name.toLowerCase(), username.toLowerCase())
      .first<NameDibsClaimRow>();
    return r ? rowToNameDibsClaim(r) : undefined;
  }
  async winner(name: string): Promise<NameDibsClaimRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT * FROM name_dibs_claims WHERE name = ?1 AND verified_at IS NOT NULL LIMIT 1`)
      .bind(name.toLowerCase())
      .first<NameDibsClaimRow>();
    return r ? rowToNameDibsClaim(r) : undefined;
  }
  async markVerified(name: string, username: string, method: "dns" | "http", at: number): Promise<{ ok: true } | { ok: false; reason: "taken" | "missing" }> {
    const existing = await this.get(name, username);
    if (!existing) return { ok: false, reason: "missing" };
    if (existing.verifiedAt !== undefined) return { ok: true };
    try {
      await this.db
        .prepare(
          `UPDATE name_dibs_claims SET verified_at = ?3, method = ?4
           WHERE name = ?1 AND username = ?2 AND verified_at IS NULL`,
        )
        .bind(name.toLowerCase(), username.toLowerCase(), at, method)
        .run();
    } catch (e) {
      // The partial unique index refuses a second verified row for the name.
      if (/UNIQUE/i.test(String((e as Error)?.message ?? e))) return { ok: false, reason: "taken" };
      throw e;
    }
    const w = await this.winner(name);
    return w && w.username === username.toLowerCase() ? { ok: true } : { ok: false, reason: "taken" };
  }
  async markConsumed(name: string, username: string, at: number): Promise<boolean> {
    const r = await this.db
      .prepare(
        `UPDATE name_dibs_claims SET consumed_at = ?3
         WHERE name = ?1 AND username = ?2 AND verified_at IS NOT NULL AND consumed_at IS NULL`,
      )
      .bind(name.toLowerCase(), username.toLowerCase(), at)
      .run();
    const meta = (r as { meta?: { changes?: number } }).meta;
    return (meta?.changes ?? 0) > 0;
  }
  async countStartsSince(username: string, since: number): Promise<number> {
    const r = await this.db
      .prepare(`SELECT COUNT(*) AS n FROM name_dibs_starts WHERE username = ?1 AND started_at >= ?2`)
      .bind(username.toLowerCase(), since)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }
}

export class D1UsernameOfferStorage implements UsernameOfferStorage {
  constructor(private readonly db: D1Database) {}
  async record(name: string, deviceKey: string, at: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO username_offer (name, device_key, offered_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET device_key = excluded.device_key, offered_at = excluded.offered_at`,
      )
      .bind(name.toLowerCase(), deviceKey, at)
      .run();
  }
  async isOffered(name: string, notBefore: number): Promise<boolean> {
    const r = await this.db
      .prepare(
        `SELECT 1 FROM username_offer WHERE name = ?1 AND offered_at >= ?2 LIMIT 1`,
      )
      .bind(name.toLowerCase(), notBefore)
      .first();
    return !!r;
  }
  async consume(name: string): Promise<void> {
    await this.db
      .prepare(`DELETE FROM username_offer WHERE name = ?1`)
      .bind(name.toLowerCase())
      .run();
  }
  async prune(olderThan: number): Promise<number> {
    const r = await this.db
      .prepare(`DELETE FROM username_offer WHERE offered_at < ?1`)
      .bind(olderThan)
      .run();
    return r.meta?.changes ?? 0;
  }
}

/** D1 CtAlertStorage — owner-push dedup ledger for the CT watcher.
 *  claimAlertSlot uses INSERT ... and treats a UNIQUE/PRIMARY-KEY
 *  collision as "already alerted" (returns false). Migration 0047. */
export class D1CtAlertStorage implements CtAlertStorage {
  constructor(private readonly db: D1Database) {}
  async claimAlertSlot(username: string, certSha256: string, now: number) {
    try {
      await this.db
        .prepare(
          `INSERT INTO ct_alerts (username, cert_sha256, alerted_at)
           VALUES (?1, ?2, ?3)`,
        )
        .bind(username.toLowerCase(), certSha256.toLowerCase(), now)
        .run();
      return true;
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(msg)) return false;
      throw e;
    }
  }
  async has(username: string, certSha256: string) {
    const r = await this.db
      .prepare(
        `SELECT 1 FROM ct_alerts WHERE username = ?1 AND cert_sha256 = ?2 LIMIT 1`,
      )
      .bind(username.toLowerCase(), certSha256.toLowerCase())
      .first();
    return !!r;
  }
}

interface TrustExceptionRow {
  username: string;
  cert_hash: string;
  cert_class: string;
  granted_at: number;
  granted_by_device_pub: string;
  envelope_json: string;
  stored_at: number;
}
function rowToTrustException(r: TrustExceptionRow): TrustExceptionRecord {
  return {
    username: r.username,
    certHash: r.cert_hash,
    certClass: r.cert_class,
    grantedAt: r.granted_at,
    grantedByDevicePub: r.granted_by_device_pub,
    envelopeJson: r.envelope_json,
    storedAt: r.stored_at,
  };
}

interface ServiceInviteRow {
  invite_id: string;
  author_aid: string;
  service_ref: string;
  encrypted_bundle: string;
  secret_hash: string;
  bound_aid: string | null;
  bound_at: number | null;
  created_at: number;
  revoked_at: number | null;
  // v2 (migration 0057). Nullable so a SELECT against a pre-0057 DB decodes.
  create_sig?: string | null;
  create_issued_at?: number | null;
  max_redemptions?: number | null;
  expires_at?: number | null;
  redemptions?: number | null;
  approval_mode?: string | null;
  // migration 0100
  creator_tier?: string | null;
  creator_pub_hex?: string | null;
  creator_device_id?: string | null;
  // migration 0102
  revoke_sig?: string | null;
  revoke_issued_at?: number | null;
  revoke_signer_pub_hex?: string | null;
}

function rowToServiceInvite(r: ServiceInviteRow, boundAIDs: string[]): ServiceInviteRecord {
  return {
    inviteId: r.invite_id,
    authorAID: r.author_aid,
    serviceRef: r.service_ref,
    encryptedBundle: r.encrypted_bundle,
    secretHash: r.secret_hash,
    boundAID: r.bound_aid,
    boundAt: r.bound_at,
    createdAt: r.created_at,
    revokedAt: r.revoked_at,
    createSig: r.create_sig ?? null,
    createIssuedAt: r.create_issued_at ?? null,
    maxRedemptions: r.max_redemptions ?? null,
    expiresAt: r.expires_at ?? null,
    redemptions: r.redemptions ?? 0,
    approvalMode: r.approval_mode === "manual" ? "manual" : "auto",
    boundAIDs,
    creatorTier:
      r.creator_tier === "admin" || r.creator_tier === "member" || r.creator_tier === "co-manager" ? r.creator_tier : null,
    creatorPubHex: r.creator_pub_hex ?? null,
    creatorDeviceId: r.creator_device_id ?? null,
    revokeSig: r.revoke_sig ?? null,
    revokeIssuedAt: r.revoke_issued_at ?? null,
    revokeSignerPubHex: r.revoke_signer_pub_hex ?? null,
  };
}

const SERVICE_INVITE_COLS =
  `invite_id, author_aid, service_ref, encrypted_bundle, secret_hash,
   bound_aid, bound_at, created_at, revoked_at,
   create_sig, create_issued_at, max_redemptions, expires_at, redemptions, approval_mode,
   creator_tier, creator_pub_hex, creator_device_id,
   revoke_sig, revoke_issued_at, revoke_signer_pub_hex`;

/**
 * D1 ServiceInviteStorage — bearer-link service-access capability invites
 * bound to the redeemer's stable AID (docs/service-access-gating.md). PRIMARY
 * KEY invite_id; UNIQUE secret_hash (the redeem lookup key). `redeem` binds
 * via the `service_invite_bindings` ledger (`INSERT OR IGNORE`, whose
 * `meta.changes` distinguishes a new bind from an idempotent re-redeem),
 * supporting GROUP / multi-use invites (the `bound_aid`/`bound_at` columns
 * stay the FIRST bind for v1-compatible reads). v2 adds the create signature,
 * maxRedemptions/expiry caps, approval mode, and `revokedSince`.
 */
export class D1ServiceInviteStorage implements ServiceInviteStorage {
  constructor(private readonly db: D1Database) {}

  /** Bound AIDs for an invite (bind order), from the ledger. */
  private async boundAIDsFor(inviteId: string): Promise<string[]> {
    const rs = await this.db
      .prepare(
        `SELECT aid FROM service_invite_bindings
           WHERE invite_id = ?1 ORDER BY bound_at ASC, aid ASC`,
      )
      .bind(inviteId)
      .all<{ aid: string }>();
    return (rs.results ?? []).map((r) => r.aid);
  }

  private async hydrate(row: ServiceInviteRow): Promise<ServiceInviteRecord> {
    return rowToServiceInvite(row, await this.boundAIDsFor(row.invite_id));
  }

  async create(rec: {
    inviteId: string;
    authorAID: string;
    serviceRef: string;
    encryptedBundle: string;
    secretHash: string;
    createdAt: number;
    createSig?: string;
    createIssuedAt?: number;
    maxRedemptions?: number;
    expiresAt?: number;
    approvalMode?: ServiceInviteApprovalMode;
    creatorTier?: ServiceInviteCreatorTier;
    creatorPubHex?: string;
    creatorDeviceId?: string;
  }): Promise<{ ok: true } | { ok: false; reason: string }> {
    // INSERT OR IGNORE so a byte-identical re-create is idempotent; a
    // DIFFERENT invite reusing the id (or the same secret_hash via the
    // UNIQUE index) is rejected as a duplicate.
    const res = await this.db
      .prepare(
        `INSERT OR IGNORE INTO service_invites
           (invite_id, author_aid, service_ref, encrypted_bundle,
            secret_hash, bound_aid, bound_at, created_at, revoked_at,
            create_sig, create_issued_at, max_redemptions, expires_at,
            redemptions, approval_mode, creator_tier, creator_pub_hex, creator_device_id)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, NULL, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14)`,
      )
      .bind(
        rec.inviteId,
        rec.authorAID.toLowerCase(),
        rec.serviceRef,
        rec.encryptedBundle,
        rec.secretHash.toLowerCase(),
        rec.createdAt,
        rec.createSig ?? null,
        rec.createIssuedAt ?? null,
        rec.maxRedemptions ?? null,
        rec.expiresAt ?? null,
        rec.approvalMode ?? "auto",
        rec.creatorTier ?? null,
        rec.creatorPubHex?.toLowerCase() ?? null,
        rec.creatorDeviceId ?? null,
      )
      .run();
    if ((res.meta.changes ?? 0) > 0) return { ok: true };
    // Nothing inserted: either the SAME invite (idempotent ok) or a clash.
    const existing = await this.get(rec.inviteId);
    if (
      existing &&
      existing.authorAID === rec.authorAID.toLowerCase() &&
      existing.serviceRef === rec.serviceRef &&
      existing.secretHash === rec.secretHash.toLowerCase()
    ) {
      return { ok: true };
    }
    return { ok: false, reason: "duplicate inviteId" };
  }

  async redeem(
    secretHash: string,
    visitorAID: string,
    now: number,
  ): Promise<ServiceInviteRedeemResult> {
    const sh = secretHash.toLowerCase();
    const aid = visitorAID.toLowerCase();
    const current = await this.getBySecretHash(sh);
    if (!current) return { ok: false, reason: "unknown secret" };
    if (current.revokedAt !== null) return { ok: false, reason: "revoked" };
    if (current.expiresAt !== null && now > current.expiresAt) {
      return { ok: false, reason: "expired" };
    }
    // Already bound to this AID ⇒ idempotent (personal AND group).
    if (current.boundAIDs.includes(aid)) {
      return { ok: true, firstBind: false, record: current };
    }
    // A NEW AID. The cap, revoke and expiry are checked by the INSERT itself,
    // so concurrent redeems can never bind more AIDs than the cap (F4: a
    // read-then-insert raced). NULL max = single-use (1); 0 = unlimited. A D1
    // batch is one transaction, so the counter UPDATE lands with the bind.
    const [ins] = await this.db.batch([
      this.db
        .prepare(
          `INSERT OR IGNORE INTO service_invite_bindings (invite_id, aid, bound_at)
           SELECT i.invite_id, ?2, ?3 FROM service_invites i
            WHERE i.invite_id = ?1 AND i.revoked_at IS NULL
              AND (i.expires_at IS NULL OR ?3 <= i.expires_at)
              AND (SELECT COUNT(*) FROM service_invite_bindings b WHERE b.invite_id = ?1)
                  < CASE WHEN i.max_redemptions IS NULL THEN 1
                         WHEN i.max_redemptions = 0 THEN 9007199254740991
                         ELSE i.max_redemptions END`,
        )
        .bind(current.inviteId, aid, now),
      this.db
        .prepare(
          `UPDATE service_invites
             SET bound_aid = COALESCE(bound_aid,
                   (SELECT aid FROM service_invite_bindings WHERE invite_id = ?1 AND aid = ?2)),
                 bound_at = COALESCE(bound_at,
                   (SELECT bound_at FROM service_invite_bindings WHERE invite_id = ?1 AND aid = ?2)),
                 redemptions = (SELECT COUNT(*) FROM service_invite_bindings WHERE invite_id = ?1)
           WHERE invite_id = ?1`,
        )
        .bind(current.inviteId, aid),
    ]);
    const after = await this.get(current.inviteId);
    if (!after) return { ok: false, reason: "unknown secret" };
    if ((ins?.meta.changes ?? 0) > 0) return { ok: true, firstBind: true, record: after };
    // Nothing bound: the same AID won a concurrent redeem (idempotent), or the
    // invite was revoked, expired or filled in the meantime.
    if (after.boundAIDs.includes(aid)) return { ok: true, firstBind: false, record: after };
    if (after.revokedAt !== null) return { ok: false, reason: "revoked" };
    if (after.expiresAt !== null && now > after.expiresAt) return { ok: false, reason: "expired" };
    return {
      ok: false,
      reason: after.maxRedemptions === null ? "already bound" : "max redemptions reached",
    };
  }

  async revoke(inviteId: string, now: number, proof?: ServiceInviteRevokeProof): Promise<boolean> {
    // Set revoked_at only if not already set (preserve the first revoke time
    // and its signed revoke); report existence regardless so a re-revoke of a
    // known id returns true.
    await this.db
      .prepare(
        `UPDATE service_invites SET revoked_at = ?2, revoke_sig = ?3, revoke_issued_at = ?4,
             revoke_signer_pub_hex = ?5
           WHERE invite_id = ?1 AND revoked_at IS NULL`,
      )
      .bind(
        inviteId,
        now,
        proof?.signature.toLowerCase() ?? null,
        proof?.issuedAt ?? null,
        proof?.signerPubHex.toLowerCase() ?? null,
      )
      .run();
    const r = await this.db
      .prepare(`SELECT 1 AS one FROM service_invites WHERE invite_id = ?1 LIMIT 1`)
      .bind(inviteId)
      .first<{ one: number }>();
    return r !== null && r !== undefined;
  }

  async get(inviteId: string): Promise<ServiceInviteRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT ${SERVICE_INVITE_COLS} FROM service_invites WHERE invite_id = ?1 LIMIT 1`)
      .bind(inviteId)
      .first<ServiceInviteRow>();
    return r ? this.hydrate(r) : undefined;
  }

  async getBySecretHash(secretHash: string): Promise<ServiceInviteRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT ${SERVICE_INVITE_COLS} FROM service_invites WHERE secret_hash = ?1 LIMIT 1`)
      .bind(secretHash.toLowerCase())
      .first<ServiceInviteRow>();
    return r ? this.hydrate(r) : undefined;
  }

  async listForAuthor(authorAID: string): Promise<ServiceInviteRecord[]> {
    const rs = await this.db
      .prepare(
        `SELECT ${SERVICE_INVITE_COLS} FROM service_invites WHERE author_aid = ?1
           ORDER BY created_at DESC`,
      )
      .bind(authorAID.toLowerCase())
      .all<ServiceInviteRow>();
    const out: ServiceInviteRecord[] = [];
    for (const row of rs.results ?? []) out.push(await this.hydrate(row));
    return out;
  }

  async revokedSince(authorAID: string, cursor: number): Promise<RevokedInviteRecord[]> {
    const rs = await this.db
      .prepare(
        `SELECT invite_id, service_ref, revoked_at, revoke_sig, revoke_issued_at, revoke_signer_pub_hex
           FROM service_invites
           WHERE author_aid = ?1 AND revoked_at IS NOT NULL AND revoked_at > ?2
           ORDER BY revoked_at ASC`,
      )
      .bind(authorAID.toLowerCase(), cursor)
      .all<{
        invite_id: string;
        service_ref: string;
        revoked_at: number;
        revoke_sig: string | null;
        revoke_issued_at: number | null;
        revoke_signer_pub_hex: string | null;
      }>();
    const out: RevokedInviteRecord[] = [];
    for (const r of rs.results ?? []) {
      out.push({
        inviteId: r.invite_id,
        serviceRef: r.service_ref,
        boundAIDs: await this.boundAIDsFor(r.invite_id),
        revokedAt: r.revoked_at,
        revokeSig: r.revoke_sig ?? null,
        revokeIssuedAt: r.revoke_issued_at ?? null,
        revokeSignerPubHex: r.revoke_signer_pub_hex ?? null,
      });
    }
    return out;
  }
}

/** D1 TrustExceptionStorage — owner-signed per-cert maintainer-trust
 *  overrides, synced through `.com`. PRIMARY KEY (username, cert_hash);
 *  `put` is a REPLACE (last-writer; replay-safe). */
export class D1TrustExceptionStorage implements TrustExceptionStorage {
  constructor(private readonly db: D1Database) {}
  async put(
    username: string,
    exc: {
      kind: string;
      certClass: string;
      certHash: string;
      grantedAt: number;
      grantedByDevicePub: string;
      signatures: { pubkey: string; sig: string }[];
    },
    now: number = Date.now(),
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO trust_exceptions
           (username, cert_hash, cert_class, granted_at,
            granted_by_device_pub, envelope_json, stored_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(username, cert_hash) DO UPDATE SET
           cert_class = excluded.cert_class,
           granted_at = excluded.granted_at,
           granted_by_device_pub = excluded.granted_by_device_pub,
           envelope_json = excluded.envelope_json,
           stored_at = excluded.stored_at`,
      )
      .bind(
        username.toLowerCase(),
        exc.certHash.toLowerCase(),
        exc.certClass,
        exc.grantedAt,
        exc.grantedByDevicePub.toLowerCase(),
        JSON.stringify(exc),
        now,
      )
      .run();
  }
  async listForUser(username: string): Promise<TrustExceptionRecord[]> {
    const rs = await this.db
      .prepare(
        `SELECT username, cert_hash, cert_class, granted_at,
                granted_by_device_pub, envelope_json, stored_at
           FROM trust_exceptions WHERE username = ?1
           ORDER BY granted_at DESC`,
      )
      .bind(username.toLowerCase())
      .all<TrustExceptionRow>();
    return (rs.results ?? []).map(rowToTrustException);
  }
  async get(
    username: string,
    certHash: string,
  ): Promise<TrustExceptionRecord | undefined> {
    const r = await this.db
      .prepare(
        `SELECT username, cert_hash, cert_class, granted_at,
                granted_by_device_pub, envelope_json, stored_at
           FROM trust_exceptions WHERE username = ?1 AND cert_hash = ?2 LIMIT 1`,
      )
      .bind(username.toLowerCase(), certHash.toLowerCase())
      .first<TrustExceptionRow>();
    return r ? rowToTrustException(r) : undefined;
  }
}

interface WatchDelegateRow {
  grant_id: string;
  username: string;
  delegate_pub_hex: string;
  scopes_json: string;
  issued_at: number;
  expires_at: number;
  signature_hex: string;
  revoked_at: number | null;
}
function rowToWatchDelegate(r: WatchDelegateRow): WatchDelegateRecord {
  return {
    grantId: r.grant_id,
    username: r.username,
    delegatePubHex: r.delegate_pub_hex,
    scopesJson: r.scopes_json,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    signatureHex: r.signature_hex,
    revokedAt: r.revoked_at,
  };
}

/** D1 WatchDelegateStorage — opt-in Watch quick-approve delegate keys.
 *  Mirrors D1DeviceCapabilityGrantStorage; one active delegate per user is
 *  enforced by the unique partial index `idx_wd_username_active`. */
export class D1WatchDelegateStorage implements WatchDelegateStorage {
  constructor(private readonly db: D1Database) {}
  async put(rec: WatchDelegateRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO watch_delegates
            (grant_id, username, delegate_pub_hex, scopes_json,
             issued_at, expires_at, signature_hex, revoked_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
        )
        .bind(
          rec.grantId,
          rec.username.toLowerCase(),
          rec.delegatePubHex.toLowerCase(),
          rec.scopesJson,
          rec.issuedAt,
          rec.expiresAt,
          rec.signatureHex,
          rec.revokedAt,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE/i.test(msg)) {
        return { ok: false as const, reason: "duplicate active watch delegate for user" };
      }
      throw e;
    }
  }
  async get(grantId: string) {
    const r = await this.db
      .prepare(`SELECT * FROM watch_delegates WHERE grant_id = ?1`)
      .bind(grantId)
      .first<WatchDelegateRow>();
    return r ? rowToWatchDelegate(r) : undefined;
  }
  async listForUser(username: string) {
    const r = await this.db
      .prepare(`SELECT * FROM watch_delegates WHERE username = ?1 ORDER BY issued_at DESC`)
      .bind(username.toLowerCase())
      .all<WatchDelegateRow>();
    return (r.results ?? []).map(rowToWatchDelegate);
  }
  async getActiveForUser(username: string) {
    const r = await this.db
      .prepare(`SELECT * FROM watch_delegates WHERE username = ?1 AND revoked_at IS NULL`)
      .bind(username.toLowerCase())
      .all<WatchDelegateRow>();
    const rows = r.results ?? [];
    if (rows.length > 1) {
      throw new Error(`getActiveForUser: more than one active watch delegate for ${username}`);
    }
    return rows[0] ? rowToWatchDelegate(rows[0]) : undefined;
  }
  async getActiveByDelegatePub(delegatePubHex: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM watch_delegates
         WHERE delegate_pub_hex = ?1 AND revoked_at IS NULL
         ORDER BY issued_at DESC LIMIT 1`,
      )
      .bind(delegatePubHex.toLowerCase())
      .first<WatchDelegateRow>();
    return r ? rowToWatchDelegate(r) : undefined;
  }
  async revoke(grantId: string, revokedAt: number) {
    const res = await this.db
      .prepare(`UPDATE watch_delegates SET revoked_at = ?2 WHERE grant_id = ?1`)
      .bind(grantId, revokedAt)
      .run();
    const changes = (res as { meta?: { changes?: number } }).meta?.changes ?? 0;
    if (changes === 0) throw new Error("unknown grantId");
  }
}

interface MintReservationRow {
  username: string;
  holder_pub_hex: string;
  acquired_at: number;
  expires_at: number;
}

function rowToMintReservation(r: MintReservationRow): MintReservationRecord {
  return {
    username: r.username,
    holderPubHex: r.holder_pub_hex,
    acquiredAt: r.acquired_at,
    expiresAt: r.expires_at,
  };
}

/**
 * D1 MintReservationStorage — the dead-lead-safe CAS lease (per-user-cert).
 * Acquire is a single SQLite conditional upsert: it writes IFF there's no
 * row, the existing row is EXPIRED, or you already hold it (the `ON CONFLICT
 * … WHERE` clause). D1's single-writer serialization makes that atomic, so
 * two minters racing can't both win. We read the row back to report who holds
 * it now.
 */
export class D1MintReservationStorage implements MintReservationStorage {
  constructor(private readonly db: D1Database) {}

  async tryAcquire(args: {
    username: string;
    holderPubHex: string;
    expiresAt: number;
    now: number;
  }) {
    const u = args.username.toLowerCase();
    const holder = args.holderPubHex.toLowerCase();
    await this.db
      .prepare(
        `INSERT INTO mint_reservations (username, holder_pub_hex, acquired_at, expires_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(username) DO UPDATE SET
           holder_pub_hex = excluded.holder_pub_hex,
           acquired_at    = excluded.acquired_at,
           expires_at     = excluded.expires_at
         WHERE mint_reservations.expires_at <= ?5
            OR mint_reservations.holder_pub_hex = excluded.holder_pub_hex`,
      )
      .bind(u, holder, args.now, args.expiresAt, args.now)
      .run();
    const row = await this.db
      .prepare(`SELECT * FROM mint_reservations WHERE username = ?1`)
      .bind(u)
      .first<MintReservationRow>();
    const rec = rowToMintReservation(row!);
    return { acquired: rec.holderPubHex === holder, holder: rec };
  }

  async get(username: string) {
    const r = await this.db
      .prepare(`SELECT * FROM mint_reservations WHERE username = ?1`)
      .bind(username.toLowerCase())
      .first<MintReservationRow>();
    return r ? rowToMintReservation(r) : undefined;
  }

  async release(username: string, holderPubHex: string) {
    await this.db
      .prepare(`DELETE FROM mint_reservations WHERE username = ?1 AND holder_pub_hex = ?2`)
      .bind(username.toLowerCase(), holderPubHex.toLowerCase())
      .run();
  }
}

interface AcmeAccountKeyGrantRow {
  grant_id: string;
  username: string;
  account_key_id: string;
  recipient_pub_hex: string;
  sealed_account_key_hex: string;
  issued_at: number;
  expires_at: number;
  signature_hex: string;
  revoked_at: number | null;
}
function rowToAcmeAccountKeyGrant(r: AcmeAccountKeyGrantRow): AcmeAccountKeyGrantRecord {
  return {
    grantId: r.grant_id,
    username: r.username,
    accountKeyId: r.account_key_id,
    recipientPubHex: r.recipient_pub_hex,
    sealedAccountKeyHex: r.sealed_account_key_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    signatureHex: r.signature_hex,
    revokedAt: r.revoked_at,
  };
}

/** D1 AcmeAccountKeyGrantStorage — sealed ACME account keys handed to admin
 *  devices (per-user-cert design). MANY active grants per user coexist (one per
 *  admin device), so there is NO unique-active index; `put` only rejects a
 *  duplicate grant_id (the PRIMARY KEY). `revokeByAccountKeyId` tombstones every
 *  active copy of a rotated key in one statement. */
export class D1AcmeAccountKeyGrantStorage implements AcmeAccountKeyGrantStorage {
  constructor(private readonly db: D1Database) {}
  async put(rec: AcmeAccountKeyGrantRecord) {
    try {
      await this.db
        .prepare(
          `INSERT INTO acme_account_key_grants
            (grant_id, username, account_key_id, recipient_pub_hex,
             sealed_account_key_hex, issued_at, expires_at, signature_hex, revoked_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
        )
        .bind(
          rec.grantId,
          rec.username.toLowerCase(),
          rec.accountKeyId,
          rec.recipientPubHex.toLowerCase(),
          rec.sealedAccountKeyHex,
          rec.issuedAt,
          rec.expiresAt,
          rec.signatureHex,
          rec.revokedAt,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) {
        return { ok: false as const, reason: "duplicate acme account key grant id" };
      }
      throw e;
    }
  }
  async get(grantId: string) {
    const r = await this.db
      .prepare(`SELECT * FROM acme_account_key_grants WHERE grant_id = ?1`)
      .bind(grantId)
      .first<AcmeAccountKeyGrantRow>();
    return r ? rowToAcmeAccountKeyGrant(r) : undefined;
  }
  async listForUser(username: string) {
    const r = await this.db
      .prepare(`SELECT * FROM acme_account_key_grants WHERE username = ?1 ORDER BY issued_at DESC`)
      .bind(username.toLowerCase())
      .all<AcmeAccountKeyGrantRow>();
    return (r.results ?? []).map(rowToAcmeAccountKeyGrant);
  }
  async getActiveForUser(username: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM acme_account_key_grants
         WHERE username = ?1 AND revoked_at IS NULL
         ORDER BY issued_at DESC`,
      )
      .bind(username.toLowerCase())
      .all<AcmeAccountKeyGrantRow>();
    return (r.results ?? []).map(rowToAcmeAccountKeyGrant);
  }
  async getActiveByRecipient(recipientPubHex: string) {
    const r = await this.db
      .prepare(
        `SELECT * FROM acme_account_key_grants
         WHERE recipient_pub_hex = ?1 AND revoked_at IS NULL
         ORDER BY issued_at DESC`,
      )
      .bind(recipientPubHex.toLowerCase())
      .all<AcmeAccountKeyGrantRow>();
    return (r.results ?? []).map(rowToAcmeAccountKeyGrant);
  }
  async revoke(grantId: string, revokedAt: number) {
    const res = await this.db
      .prepare(`UPDATE acme_account_key_grants SET revoked_at = ?2 WHERE grant_id = ?1`)
      .bind(grantId, revokedAt)
      .run();
    const changes = (res as { meta?: { changes?: number } }).meta?.changes ?? 0;
    if (changes === 0) throw new Error("unknown grantId");
  }
  async revokeByAccountKeyId(accountKeyId: string, revokedAt: number) {
    const res = await this.db
      .prepare(
        `UPDATE acme_account_key_grants SET revoked_at = ?2
         WHERE account_key_id = ?1 AND revoked_at IS NULL`,
      )
      .bind(accountKeyId, revokedAt)
      .run();
    return (res as { meta?: { changes?: number } }).meta?.changes ?? 0;
  }
}

interface AcmeAccountKeyDeliveryRow {
  server_domain: string;
  account_key_id: string;
  sealed_account_key_hex: string;
  recipient_pub_hex: string;
  issued_at: number;
  expires_at: number;
  revoked_at: number | null;
}
function rowToAcmeAccountKeyDelivery(
  r: AcmeAccountKeyDeliveryRow,
): AcmeAccountKeyDeliveryRecord {
  return {
    serverDomain: r.server_domain,
    accountKeyId: r.account_key_id,
    sealedAccountKeyHex: r.sealed_account_key_hex,
    recipientPubHex: r.recipient_pub_hex,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    revokedAt: r.revoked_at,
  };
}

/** D1 AcmeAccountKeyDeliveryStorage — seal-to-box delivery of the shared ACME
 *  account key (#28 Option B). ONE slot per server_domain (PK); `put` is an
 *  upsert (a fresh deposit supersedes the prior seal). `deleteByAccountKeyId`
 *  drops every slot of a rotated key in one statement (the rotation hook).
 *  Mirrors D1BoxSealedLeaseStorage; `.com` holds ciphertext only (I1). */
export class D1AcmeAccountKeyDeliveryStorage
  implements AcmeAccountKeyDeliveryStorage
{
  constructor(private readonly db: D1Database) {}

  async put(rec: AcmeAccountKeyDeliveryRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO acme_account_key_delivery
           (server_domain, account_key_id, sealed_account_key_hex,
            recipient_pub_hex, issued_at, expires_at, revoked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(server_domain) DO UPDATE SET
           account_key_id = excluded.account_key_id,
           sealed_account_key_hex = excluded.sealed_account_key_hex,
           recipient_pub_hex = excluded.recipient_pub_hex,
           issued_at = excluded.issued_at,
           expires_at = excluded.expires_at,
           revoked_at = excluded.revoked_at`,
      )
      .bind(
        rec.serverDomain,
        rec.accountKeyId,
        rec.sealedAccountKeyHex,
        rec.recipientPubHex.toLowerCase(),
        rec.issuedAt,
        rec.expiresAt,
        rec.revokedAt,
      )
      .run();
  }

  async getByDomain(serverDomain: string): Promise<AcmeAccountKeyDeliveryRecord | undefined> {
    const r = await this.db
      .prepare(`SELECT * FROM acme_account_key_delivery WHERE server_domain = ?1`)
      .bind(serverDomain)
      .first<AcmeAccountKeyDeliveryRow>();
    return r ? rowToAcmeAccountKeyDelivery(r) : undefined;
  }

  async deleteByDomain(serverDomain: string): Promise<void> {
    await this.db
      .prepare(`DELETE FROM acme_account_key_delivery WHERE server_domain = ?1`)
      .bind(serverDomain)
      .run();
  }

  async deleteByAccountKeyId(accountKeyId: string): Promise<number> {
    const res = await this.db
      .prepare(`DELETE FROM acme_account_key_delivery WHERE account_key_id = ?1`)
      .bind(accountKeyId)
      .run();
    return (res as { meta?: { changes?: number } }).meta?.changes ?? 0;
  }
}

interface NameClaimRow {
  username: string;
  label: string;
  kind: string;
  ref_id: string;
  claimed_at: number;
}
function rowToNameClaim(r: NameClaimRow): NameClaimRecord {
  return {
    username: r.username,
    label: r.label,
    kind: r.kind as NameClaimKind,
    refId: r.ref_id,
    claimedAt: r.claimed_at,
  };
}

/** D1 NamespaceStorage — the merged per-user leftmost-label uniqueness
 *  invariant (§3.4; per-user-cert design). The unique index
 *  `idx_name_claims_username_device` enforces "at most one claim per
 *  (username, label)" at the DB level. `claim` first reads the existing
 *  row: an identical (kind, ref_id) is idempotent (ok, original claimed_at
 *  preserved); otherwise it INSERTs and translates a surfaced UNIQUE
 *  violation — the read-then-insert race where a DIFFERENT claim landed
 *  in between — into the shared `"name taken"` reason. Both columns are
 *  stored lower-cased so the index key is the case-insensitive pair. */
export class D1NamespaceStorage implements NamespaceStorage {
  constructor(private readonly db: D1Database) {}
  async claim(rec: NameClaimRecord) {
    const existing = await this.resolve(rec.username, rec.label);
    if (existing) {
      if (existing.kind === rec.kind && existing.refId === rec.refId) {
        return { ok: true as const };
      }
      return { ok: false as const, reason: "name taken" };
    }
    try {
      await this.db
        .prepare(
          `INSERT INTO name_claims (username, label, kind, ref_id, claimed_at)
           VALUES (?1, ?2, ?3, ?4, ?5)`,
        )
        .bind(
          rec.username.toLowerCase(),
          rec.label.toLowerCase(),
          rec.kind,
          rec.refId,
          rec.claimedAt,
        )
        .run();
      return { ok: true as const };
    } catch (e) {
      const msg = String((e as Error).message ?? e);
      if (/UNIQUE/i.test(msg)) {
        // A concurrent claim raced in between the resolve and the insert.
        // Re-resolve so an identical (kind, refId) still reads as
        // idempotent; anything else is the collision.
        const now = await this.resolve(rec.username, rec.label);
        if (now && now.kind === rec.kind && now.refId === rec.refId) {
          return { ok: true as const };
        }
        return { ok: false as const, reason: "name taken" };
      }
      throw e;
    }
  }
  async release(username: string, label: string) {
    await this.db
      .prepare(`DELETE FROM name_claims WHERE username = ?1 AND label = ?2`)
      .bind(username.toLowerCase(), label.toLowerCase())
      .run();
  }
  async resolve(username: string, label: string) {
    const r = await this.db
      .prepare(`SELECT * FROM name_claims WHERE username = ?1 AND label = ?2`)
      .bind(username.toLowerCase(), label.toLowerCase())
      .first<NameClaimRow>();
    return r ? rowToNameClaim(r) : undefined;
  }
  async listForUser(username: string) {
    const r = await this.db
      .prepare(`SELECT * FROM name_claims WHERE username = ?1 ORDER BY claimed_at ASC`)
      .bind(username.toLowerCase())
      .all<NameClaimRow>();
    return (r.results ?? []).map(rowToNameClaim);
  }
}

/**
 * D1 PeerBackupManifestStorage (migration 0080) — one row per server,
 * latest-wins by the box-signed `generation`. The upsert's conflict
 * clause carries `WHERE excluded.generation > generation` so a replayed
 * older deposit is a 0-change no-op (`meta.changes` drives the stale
 * signal), atomically — no read-then-write race.
 */
export class D1PeerBackupManifestStorage implements PeerBackupManifestStorage {
  constructor(private readonly db: D1Database) {}

  async put(rec: PeerBackupManifestRecord) {
    const r = await this.db
      .prepare(
        `INSERT INTO peer_backup_manifests
           (server_domain, username, generation, updated_at, ciphertext_hex, nonce_hex)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(server_domain) DO UPDATE SET
           username = excluded.username,
           generation = excluded.generation,
           updated_at = excluded.updated_at,
           ciphertext_hex = excluded.ciphertext_hex,
           nonce_hex = excluded.nonce_hex
         WHERE excluded.generation > peer_backup_manifests.generation`,
      )
      .bind(
        rec.serverDomain.toLowerCase(),
        rec.username.toLowerCase(),
        rec.generation,
        rec.updatedAt,
        rec.ciphertextHex,
        rec.nonceHex,
      )
      .run();
    if ((r.meta?.changes ?? 0) === 0) {
      return { ok: false as const, reason: "stale generation" };
    }
    return { ok: true as const };
  }

  async get(serverDomain: string) {
    const r = await this.db
      .prepare(
        `SELECT server_domain, username, generation, updated_at, ciphertext_hex, nonce_hex
         FROM peer_backup_manifests WHERE server_domain = ?1`,
      )
      .bind(serverDomain.toLowerCase())
      .first<{
        server_domain: string;
        username: string;
        generation: number;
        updated_at: number;
        ciphertext_hex: string;
        nonce_hex: string;
      }>();
    if (!r) return undefined;
    return {
      serverDomain: r.server_domain,
      username: r.username,
      generation: r.generation,
      updatedAt: r.updated_at,
      ciphertextHex: r.ciphertext_hex,
      nonceHex: r.nonce_hex,
    };
  }

  async delete(serverDomain: string) {
    const r = await this.db
      .prepare(`DELETE FROM peer_backup_manifests WHERE server_domain = ?1`)
      .bind(serverDomain.toLowerCase())
      .run();
    return r.meta?.changes === undefined ? true : r.meta.changes > 0;
  }
}
