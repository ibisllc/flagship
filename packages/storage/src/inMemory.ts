import { InMemoryAdminRootRecoveryStorage } from "./adminRootRecoveries.js";
import { InMemoryRecoveryTotpStorage } from "./recoveryTotp.js";
import { InMemorySyncCrownStorage } from "./syncCrowns.js";
import { InMemoryServerShareStorage } from "./serverShares.js";
import { InMemoryServerOrderStorage } from "./serverOrders.js";
import { InMemoryServerBootKeyStorage } from "./serverBootKeys.js";
import { InMemoryPqTrustStorage } from "./pqTrust.js";
import { InMemoryVoiciStorage } from "./voici.js";
import { InMemoryDirectAccessStorage } from "./directAccess.js";
import { InMemoryNameRegistryStorage, NAME_HOLD_MS, type NameRecord } from "./names.js";
import { applyBootSuspension, type BootSuspensionOrder, type BootSuspensionState, type SuspensionOutcome } from "@flagship/protocol";
import { InMemoryRelayHealthStorage } from "./relayHealth.js";
import { InMemoryBoxProxyLaneStorage } from "./boxProxyLane.js";
import { InMemoryAccountKeyRotationStorage } from "./accountKeyRotations.js";
import type {
  SchemaVersionRecord,
  SchemaVersionStorage,
  SuggestionQueueStorage,
  SuggestThrottleStorage,
  SuggestThrottleRecord,
  UsernameOfferStorage,
  CtAlertRecord,
  CtAlertStorage,
  TrustExceptionRecord,
  TrustExceptionStorage,
  ServiceInviteRecord,
  ServiceInviteStorage,
  ServiceInviteRedeemResult,
  ServiceInviteApprovalMode,
  ServiceInviteCreatorTier,
  ServiceInviteRevokeProof,
  RevokedInviteRecord,
  WatchDelegateRecord,
  WatchBootKeyRecord,
  WatchBootKeyStorage,
  WatchDelegateStorage,
  AcmeAccountKeyGrantRecord,
  AcmeAccountKeyGrantStorage,
  AcmeAccountKeyDeliveryRecord,
  AcmeAccountKeyDeliveryStorage,
  MintReservationRecord,
  MintReservationStorage,
  AuditEventRecord,
  AuditEventStorage,
  AutoUnlockLeaseRecord,
  AutoUnlockLeaseStorage,
  SecretMailboxRecord,
  SecretMailboxPurpose,
  SecretMailboxStorage,
  PeerBackupManifestRecord,
  PeerBackupManifestStorage,
  PairingDepositRecord,
  ServerTransferRecord,
  ServerTransferStorage,
  ServerEvictionRecord,
  ServerEvictionStorage,
  ServerMigrationPhase,
  ServerMigrationRecord,
  ServerMigrationStorage,
  AdminRootRotationRecord,
  AdminRootRotationStorage,
  BoxSealedLeaseRecord,
  BoxSealedLeaseStorage,
  BootSuspensionStorage,
  PendingRePairRecord,
  PendingRePairStorage,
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
  MarketplaceListingRecord,
  MarketplaceReportRecord,
  MarketplaceSearchQuery,
  MarketplaceStorage,
  AppSalesStorage,
  AppSaleRecord,
  AppSalesTotals,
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
  DiskKeyslotRecord,
  PutSealedOutcome,
  ServerRecord,
  ServerStorage,
  Storage,
  TierStorage,
  TierSubscriptionRecord,
  UsernameAliasRecord,
  UsernameAliasStorage,
  UsernameRecord,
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
  NameClaimRecord,
  NamespaceStorage,
  NameDibsClaimRecord,
  NameDibsClaimStorage,
  VoucherRecord,
  VoucherStorage,
  NameChangeRecord,
  NameChangeStorage,
} from "./types.js";

/**
 * Reference in-process implementations of the storage interfaces.
 * Used by tests and by dev runs of the Fastify server.
 */

export class InMemoryUsernameStorage implements UsernameStorage {
  private byName = new Map<string, UsernameRecord>();
  /** The names registry this store claims in (shared with the link and code stores by InMemoryStorage), and the demo
   *  rows a deleted account's row takes with it (D1: the same batch). */
  constructor(
    readonly names: InMemoryNameRegistryStorage = new InMemoryNameRegistryStorage(),
    private readonly demos?: Pick<DemoUsersStorage, "delete">,
  ) {}
  async put(rec: UsernameRecord) {
    const norm = rec.username.toLowerCase();
    const existing = this.byName.get(norm);
    if (existing && existing.irkPubHex.toLowerCase() !== rec.irkPubHex.toLowerCase()) {
      return { ok: false as const, reason: "taken" };
    }
    const own = this.names.rows.some((r) => r.kind === "username" && r.name === norm && r.owner === norm && r.status === "active");
    if (!own && !this.names.claim({ name: norm, kind: "username", owner: norm, at: rec.claimedAt }).ok) {
      return { ok: false as const, reason: "taken" };
    }
    // A re-claim (same IRK) must not silently clear an already-set
    // demo flag: only an explicit isDemo on the incoming record, or
    // setDemo(), changes it. The same preservation logic applies to
    // the v1.2 fields (accountType + TOTP enrolment artifacts) — a
    // benign re-put with `accountType` absent must keep the existing
    // value, otherwise a recovery flow re-claim could silently kick
    // a multi-device account back to single-device.
    this.byName.set(norm, {
      ...rec,
      username: norm,
      isDemo: rec.isDemo ?? existing?.isDemo ?? false,
      accountType: rec.accountType ?? existing?.accountType ?? "single",
      totpSecretEncrypted:
        rec.totpSecretEncrypted ?? existing?.totpSecretEncrypted,
      recoveryCodesHashesJson:
        rec.recoveryCodesHashesJson ?? existing?.recoveryCodesHashesJson,
      totpEnrolledAt: rec.totpEnrolledAt ?? existing?.totpEnrolledAt,
      // v2.1 — recovery-wipe policy survives a benign re-put. Absent
      // on incoming + existing → 'graceful' (the migration default).
      recoveryWipePolicy:
        rec.recoveryWipePolicy ??
        existing?.recoveryWipePolicy ??
        "graceful",
      // gating v2 — the stable AID survives a benign re-put, mirroring the
      // demo/TOTP fields (a recovery-flow re-claim must not drop it).
      aidPubHex: rec.aidPubHex ?? existing?.aidPubHex,
      // 0058 — last_active survives a benign re-put (only the explicit
      // touchLastActive path advances it).
      lastActive: rec.lastActive ?? existing?.lastActive,
      // Slice D (0064) — the pinned admin master root survives a benign
      // re-put, mirroring the AID (a recovery-flow re-claim must not drop it).
      adminRootPubHex: rec.adminRootPubHex ?? existing?.adminRootPubHex,
      ...(rec.keyEpoch ?? existing?.keyEpoch ? { keyEpoch: rec.keyEpoch ?? existing?.keyEpoch } : {}),
    });
    return { ok: true as const };
  }
  /** Account key rotation (InMemoryAccountKeyRotationStorage): the swap after its checks passed. */
  setAccountKeys(username: string, irkPubHex: string, aidPubHex: string, keyEpoch: number): void {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (r) this.byName.set(norm, { ...r, irkPubHex, aidPubHex, keyEpoch });
  }
  async get(username: string) {
    const r = this.byName.get(username.toLowerCase());
    return r ? { ...r } : undefined;
  }
  async list() {
    return [...this.byName.values()].map((r) => ({ ...r }));
  }
  async swapIrkPub(username: string, expectedOldIrkPubHex: string, newIrkPubHex: string, at: number) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    if (r.irkPubHex.toLowerCase() !== expectedOldIrkPubHex.toLowerCase()) return false;
    this.byName.set(norm, { ...r, irkPubHex: newIrkPubHex, claimedAt: at });
    return true;
  }
  async swapAdminRootPub(
    username: string,
    expectedOldAdminRootPubHex: string,
    newAdminRootPubHex: string,
  ) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    // No admin root pinned ⇒ nothing to rotate (a fresh proof can only chain
    // FROM an existing anchor).
    if (!r.adminRootPubHex) return false;
    if (r.adminRootPubHex.toLowerCase() !== expectedOldAdminRootPubHex.toLowerCase()) {
      return false;
    }
    this.byName.set(norm, { ...r, adminRootPubHex: newAdminRootPubHex.toLowerCase() });
    return true;
  }
  async setAdminRootAttestation(
    username: string,
    json: string,
    expect: { irkPubHex: string; adminRootPubHex: string; keyEpoch: number },
  ) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (
      !r || r.irkPubHex.toLowerCase() !== expect.irkPubHex.toLowerCase() ||
      r.adminRootPubHex?.toLowerCase() !== expect.adminRootPubHex.toLowerCase() || (r.keyEpoch ?? 0) !== expect.keyEpoch
    ) return false;
    this.byName.set(norm, { ...r, adminRootAttestationJson: json });
    return true;
  }
  async setDemo(username: string, isDemo: boolean) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    this.byName.set(norm, { ...r, isDemo });
    return true;
  }
  async setTotpPendingSecret(username: string, encrypted: string, at: number) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r || r.totpEnrolledAt != null) return false;
    this.byName.set(norm, { ...r, totpPendingSecretEncrypted: encrypted, totpPendingAt: at });
    return true;
  }
  async finalizeTotpEnrollment(
    username: string,
    at: number,
    recoveryCodesHashesJson: string,
    pendingSecretEncrypted: string,
  ) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r || r.totpEnrolledAt != null || r.totpPendingSecretEncrypted !== pendingSecretEncrypted) return false;
    const { totpPendingSecretEncrypted: _p, totpPendingAt: _a, ...rest } = r;
    this.byName.set(norm, {
      ...rest,
      accountType: "multi",
      totpSecretEncrypted: pendingSecretEncrypted,
      totpEnrolledAt: at,
      recoveryCodesHashesJson,
    });
    return true;
  }
  async clearTotpPending(username: string) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    const { totpPendingSecretEncrypted: _p, totpPendingAt: _a, ...rest } = r;
    this.byName.set(norm, rest);
    return true;
  }
  async clearTotp(username: string) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    const next: UsernameRecord = {
      username: r.username,
      irkPubHex: r.irkPubHex,
      claimedAt: r.claimedAt,
      accountType: "single",
    };
    if (r.isDemo !== undefined) next.isDemo = r.isDemo;
    // v2.1 — wipe policy is independent of TOTP state. Preserve it.
    if (r.recoveryWipePolicy !== undefined) {
      next.recoveryWipePolicy = r.recoveryWipePolicy;
    }
    // Slice D — the admin authority anchor is independent of TOTP. Preserve it.
    if (r.adminRootPubHex !== undefined) {
      next.adminRootPubHex = r.adminRootPubHex;
    }
    this.byName.set(norm, next);
    return true;
  }
  async casRecoveryCodes(
    username: string,
    expectedJson: string,
    newJson: string,
  ) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    // Match by string equality. `undefined ⇄ ""` collapses so the
    // caller can pass `""` for the "no-codes" baseline.
    const current = r.recoveryCodesHashesJson ?? "";
    if (current !== expectedJson) return false;
    this.byName.set(norm, { ...r, recoveryCodesHashesJson: newJson });
    return true;
  }
  async touchLastActive(username: string, atMs: number) {
    const norm = username.toLowerCase();
    const r = this.byName.get(norm);
    if (!r) return false;
    this.byName.set(norm, { ...r, lastActive: atMs });
    return true;
  }
  async delete(username: string, at = Date.now()) {
    const u = username.toLowerCase();
    this.names.accountGone(u, at);
    await this.demos?.delete(u);
    return this.byName.delete(u);
  }
  /** A rename (InMemoryNameChangeStorage): the registry moves the names, then the record changes key. */
  async rename(oldName: string, newName: string, at: number, holdMs = NAME_HOLD_MS): Promise<{ ok: true } | { ok: false; reason: string }> {
    const o = oldName.toLowerCase();
    const n = newName.toLowerCase();
    const rec = this.byName.get(o);
    if (!rec) return { ok: false, reason: "account not found" };
    if (this.byName.has(n)) return { ok: false, reason: "name already taken" };
    if (this.names.rows.some((r) => r.kind === "username" && r.owner === o && r.status === "active")) {
      const moved = await this.names.renameUsername(o, n, at, holdMs);
      if (!moved.ok) return { ok: false, reason: "name already taken" };
    } else if (!this.names.claim({ name: n, kind: "username", owner: n, at }).ok) {
      return { ok: false, reason: "name already taken" };
    }
    this.byName.delete(o);
    this.byName.set(n, { ...rec, username: n });
    return { ok: true };
  }
  /** Demo teardown (an operator's, not a person's): the name is released at once. */
  demoGone(username: string, at = Date.now()) {
    const u = username.toLowerCase();
    this.names.demoGone(u, at);
    return this.byName.delete(u);
  }
}

export class InMemoryUsernameAliasStorage implements UsernameAliasStorage {
  private byOld = new Map<string, UsernameAliasRecord>();
  async put(rec: UsernameAliasRecord) {
    const oldNorm = rec.oldUsername.toLowerCase();
    const newNorm = rec.newUsername.toLowerCase();
    const existing = this.byOld.get(oldNorm);
    if (existing && existing.newUsername.toLowerCase() !== newNorm) {
      return { ok: false as const, reason: "alias already points elsewhere" };
    }
    this.byOld.set(oldNorm, { ...rec, oldUsername: oldNorm, newUsername: newNorm });
    return { ok: true as const };
  }
  async resolve(username: string) {
    const chain: string[] = [];
    let current = username.toLowerCase();
    chain.push(current);
    for (let hops = 0; hops < 8; hops++) {
      const next = this.byOld.get(current);
      if (!next) break;
      current = next.newUsername.toLowerCase();
      chain.push(current);
    }
    return { current, chain };
  }
  async isConsumed(username: string) {
    const norm = username.toLowerCase();
    if (this.byOld.has(norm)) return true;
    for (const v of this.byOld.values()) {
      if (v.newUsername.toLowerCase() === norm) return true;
    }
    return false;
  }
}

export class InMemoryPendingRePairStorage implements PendingRePairStorage {
  private rows = new Map<string, PendingRePairRecord>();
  async initiate(rec: PendingRePairRecord) {
    const key = rec.username.toLowerCase();
    if (this.rows.has(key)) return { ok: false as const, reason: "re-pair already pending" };
    // v1.2 — capture defaults so callers that don't yet set the new
    // fields land a 24h grace + no-TOTP row, matching the SQL DEFAULTs.
    this.rows.set(key, {
      ...rec,
      username: key,
      graceSeconds: rec.graceSeconds ?? 86_400,
      totpRequired: rec.totpRequired ?? false,
      totpProofConsumed: rec.totpProofConsumed ?? false,
      alertsFiredBitmap: rec.alertsFiredBitmap ?? 0,
    });
    return { ok: true as const };
  }
  async get(username: string) {
    const r = this.rows.get(username.toLowerCase());
    return r ? { ...r } : undefined;
  }
  async object(username: string, at: number) {
    const r = this.rows.get(username.toLowerCase());
    if (!r) return false;
    if (r.objectedAt !== undefined || r.completingAt !== undefined) return false;
    r.objectedAt = at;
    return true;
  }
  async veto(username: string, at: number, byHex: string, signatureHex: string) {
    const r = this.rows.get(username.toLowerCase());
    if (!r || r.objectedAt !== undefined || r.completingAt !== undefined) return false;
    r.objectedAt = at;
    r.vetoedByHex = byHex;
    r.vetoSignatureHex = signatureHex;
    return true;
  }
  async claimCompletion(username: string, at: number) {
    const r = this.rows.get(username.toLowerCase());
    if (!r || r.objectedAt !== undefined || r.completingAt !== undefined) return false;
    r.completingAt = at;
    return true;
  }
  async delete(username: string) {
    return this.rows.delete(username.toLowerCase());
  }
  async listActive(limit = 100): Promise<PendingRePairRecord[]> {
    const all = [...this.rows.values()]
      .filter((r) => r.objectedAt === undefined)
      .sort((a, b) => a.initiatedAt - b.initiatedAt)
      .slice(0, Math.max(0, limit));
    return all.map((r) => ({ ...r }));
  }
  async orInAlertsFiredBit(username: string, bit: number): Promise<number> {
    const r = this.rows.get(username.toLowerCase());
    if (!r) return 0;
    r.alertsFiredBitmap = (r.alertsFiredBitmap ?? 0) | bit;
    return r.alertsFiredBitmap;
  }
  private usedInitiates = new Map<string, number>();
  async claimInitiate(digestHex: string, expiresAt: number, now: number): Promise<boolean> {
    for (const [d, at] of this.usedInitiates) if (at < now) this.usedInitiates.delete(d);
    const key = digestHex.toLowerCase();
    if (this.usedInitiates.has(key)) return false;
    this.usedInitiates.set(key, expiresAt);
    return true;
  }
  private vetoedKeys = new Map<string, number>();
  async blockVetoedKey(username: string, newIrkPubHex: string, until: number): Promise<void> {
    this.vetoedKeys.set(`${username.toLowerCase()}|${newIrkPubHex.toLowerCase()}`, until);
  }
  async vetoedKeyBlockedUntil(username: string, newIrkPubHex: string, now: number): Promise<number | undefined> {
    for (const [k, at] of this.vetoedKeys) if (at <= now) this.vetoedKeys.delete(k);
    return this.vetoedKeys.get(`${username.toLowerCase()}|${newIrkPubHex.toLowerCase()}`);
  }
}

export class InMemoryAuthCodeStorage implements AuthCodeStorage {
  private bySerial = new Map<string, AuthCodeRecord>();
  async put(rec: AuthCodeRecord) {
    if (this.bySerial.has(rec.serial)) {
      return { ok: false as const, reason: "serial already issued" };
    }
    this.bySerial.set(rec.serial, { ...rec });
    return { ok: true as const };
  }
  async get(serial: string) {
    const r = this.bySerial.get(serial);
    return r ? { ...r } : undefined;
  }
  async markUsed(serial: string, now: number) {
    const r = this.bySerial.get(serial);
    if (!r) return { ok: false as const, reason: "unknown serial" };
    if (r.status === "used") return { ok: false as const, reason: "already used" };
    if (r.status === "revoked") return { ok: false as const, reason: "revoked" };
    if (now > r.expiresAt) return { ok: false as const, reason: "expired" };
    r.status = "used";
    r.usedAt = now;
    return { ok: true as const };
  }
  async markRevoked(serial: string, now: number) {
    const r = this.bySerial.get(serial);
    if (!r) return { ok: false as const, reason: "unknown serial" };
    if (r.status === "revoked") return { ok: true as const };
    r.status = "revoked";
    r.revokedAt = now;
    return { ok: true as const };
  }
  async listActiveByServerDomain(serverDomain: string) {
    return [...this.bySerial.values()]
      .filter((r) => r.serverDomain === serverDomain && r.status === "active")
      .map((r) => ({ ...r }));
  }
  async latestByServerDomain(serverDomain: string) {
    const matches = [...this.bySerial.values()]
      .filter((r) => r.serverDomain === serverDomain)
      .sort((a, b) => b.recordedAt - a.recordedAt);
    const top = matches[0];
    return top ? { ...top } : undefined;
  }
  async listOutstandingByUsername(username: string, now: number) {
    return [...this.bySerial.values()]
      .filter(
        (r) =>
          r.username === username && r.status === "active" && r.expiresAt > now,
      )
      .map((r) => ({ ...r }));
  }
}

export class InMemoryServerStorage implements ServerStorage {
  private byDomain = new Map<string, ServerRecord>();
  async put(rec: ServerRecord) {
    this.byDomain.set(rec.serverDomain, { ...rec });
  }
  async get(serverDomain: string) {
    const r = this.byDomain.get(serverDomain);
    return r ? { ...r } : undefined;
  }
  async listForUser(username: string) {
    return [...this.byDomain.values()]
      .filter((r) => r.username === username)
      .map((r) => ({ ...r }));
  }
  async listAll() {
    return [...this.byDomain.values()].map((r) => ({ ...r }));
  }
  async revoke(serverDomain: string, reason: string, at: number) {
    const r = this.byDomain.get(serverDomain);
    if (!r) return false;
    r.revokedAt = at;
    r.revocationReason = reason;
    return true;
  }
  async unrevoke(serverDomain: string) {
    const r = this.byDomain.get(serverDomain);
    if (!r?.revokedAt) return false;
    delete r.revokedAt;
    delete r.revocationReason;
    return true;
  }
}

export class InMemoryRoutingStorage implements RoutingStorage {
  private bySubdomain = new Map<string, RoutingRecord>();
  async register(rec: RoutingRecord) {
    const existing = this.bySubdomain.get(rec.subdomain);
    if (existing && existing.rckPubKeyHex !== rec.rckPubKeyHex) {
      return { ok: false as const, reason: "subdomain already controlled by a different RCK" };
    }
    this.bySubdomain.set(rec.subdomain, { ...rec });
    return { ok: true as const };
  }
  async get(subdomain: string) {
    const r = this.bySubdomain.get(subdomain);
    return r ? { ...r } : undefined;
  }
  async replaceUnactivatedRck(
    subdomain: string,
    username: string,
    newRckPubKeyHex: string,
    at: number,
  ) {
    const r = this.bySubdomain.get(subdomain);
    if (!r || r.username !== username || r.currentTargetHex !== "") return false;
    if (r.rckPubKeyHex === newRckPubKeyHex) return false;
    r.rckPubKeyHex = newRckPubKeyHex;
    r.registeredAt = at;
    r.lastTargetUpdate = 0;
    r.lastTargetNonce = "";
    return true;
  }
  async setTarget(subdomain: string, newTargetHex: string, nonce: string, at: number) {
    const r = this.bySubdomain.get(subdomain);
    if (!r) return { ok: false as const, reason: "unknown subdomain" };
    if (r.lastTargetNonce && nonce <= r.lastTargetNonce) {
      return { ok: false as const, reason: "stale nonce (replay)" };
    }
    r.currentTargetHex = newTargetHex;
    r.lastTargetUpdate = at;
    r.lastTargetNonce = nonce;
    return { ok: true as const };
  }
  async release(subdomain: string) {
    this.bySubdomain.delete(subdomain);
    return { ok: true as const };
  }
}

export class InMemoryInstallEventStorage implements InstallEventStorage {
  private bySerial = new Map<string, InstallEvent[]>();
  private maxPerSerial = 100;
  async put(rec: Omit<InstallEvent, "seq">) {
    const arr = this.bySerial.get(rec.serial) ?? [];
    const seq = arr.length === 0 ? 1 : arr[arr.length - 1]!.seq + 1;
    arr.push({ ...rec, seq });
    while (arr.length > this.maxPerSerial) arr.shift();
    this.bySerial.set(rec.serial, arr);
    return { ok: true as const, seq };
  }
  async list(serial: string, sinceSeq = 0) {
    const arr = this.bySerial.get(serial) ?? [];
    return arr.filter((e) => e.seq > sinceSeq).map((e) => ({ ...e }));
  }
}

export class InMemoryProvisionStatusStorage implements ProvisionStatusStorage {
  private bySerial = new Map<string, ProvisionStatusRecord>();
  async putProvisionStatus(
    serial: string,
    entry: { serverDomain?: string; phase: string; detail?: string; ts: number },
  ): Promise<void> {
    const existing = this.bySerial.get(serial);
    const historyEntry: ProvisionStatusHistoryEntry = {
      phase: entry.phase,
      ts: entry.ts,
      ...(entry.detail !== undefined ? { detail: entry.detail } : {}),
    };
    const next: ProvisionStatusRecord = {
      serial,
      serverDomain: entry.serverDomain ?? existing?.serverDomain,
      phase: entry.phase,
      detail: entry.detail,
      updatedAt: entry.ts,
      history: [...(existing?.history ?? []), historyEntry],
      ...(existing?.serverSeen ? { serverSeen: existing.serverSeen } : {}),
    };
    this.bySerial.set(serial, next);
  }
  async getProvisionStatus(serial: string): Promise<ProvisionStatusRecord | null> {
    const r = this.bySerial.get(serial);
    return r ? { ...r, history: r.history.map((h) => ({ ...h })), ...(r.serverSeen ? { serverSeen: r.serverSeen.map((e) => ({ ...e })) } : {}) } : null;
  }
  async addServerSeen(serial: string, entry: ServerSeenEntry, max: number): Promise<boolean> {
    const r = this.bySerial.get(serial);
    if (!r) return false;
    const kept = (r.serverSeen ?? []).filter((e) => !(e.stkPubHex === entry.stkPubHex && e.macHex === entry.macHex));
    r.serverSeen = [...kept, { ...entry }].slice(-max);
    return true;
  }
}

export class InMemoryLuksKeyStorage implements LuksKeyStorage {
  private sealed = new Map<string, Map<number, SealedLuksKeyRecord>>();
  private keyslots = new Map<string, DiskKeyslotRecord>();
  async putSealed(rec: SealedLuksKeyRecord): Promise<PutSealedOutcome> {
    const gens = this.sealed.get(rec.serverDomain) ?? new Map<number, SealedLuksKeyRecord>();
    const newest = Math.max(0, ...gens.keys());
    if (rec.keyslotGen < newest) return "older-generation";
    const cur = gens.get(rec.keyslotGen);
    if (cur && cur.umkEpoch > rec.umkEpoch) return "older-epoch";
    gens.set(rec.keyslotGen, { ...rec });
    const top = Math.max(...gens.keys());
    for (const g of [...gens.keys()]) if (g < top - 1) gens.delete(g);
    this.sealed.set(rec.serverDomain, gens);
    return "kept";
  }
  async listSealed(serverDomain: string): Promise<SealedLuksKeyRecord[]> {
    return [...(this.sealed.get(serverDomain)?.values() ?? [])].sort((a, b) => b.keyslotGen - a.keyslotGen).slice(0, 2).map((r) => ({ ...r }));
  }
  async deleteSealed(serverDomain: string): Promise<void> {
    this.sealed.delete(serverDomain);
    this.keyslots.delete(serverDomain);
  }
  async putKeyslot(rec: DiskKeyslotRecord): Promise<void> {
    const cur = this.keyslots.get(rec.serverDomain);
    if (!cur || rec.keyslotGen >= cur.keyslotGen) this.keyslots.set(rec.serverDomain, { ...rec });
  }
  async getKeyslot(serverDomain: string): Promise<DiskKeyslotRecord | undefined> {
    const r = this.keyslots.get(serverDomain);
    return r ? { ...r } : undefined;
  }
}

export class InMemoryMarketplaceStorage implements MarketplaceStorage {
  private listings = new Map<string, MarketplaceListingRecord>();
  private reports: MarketplaceReportRecord[] = [];
  private key(c: string, s: string) { return `${c.toLowerCase()}/${s.toLowerCase()}`; }
  async upsert(rec: MarketplaceListingRecord): Promise<void> {
    // As D1: a takedown is never written by an upsert, so a republish keeps it.
    const prev = this.listings.get(this.key(rec.creator, rec.slug));
    const { takenDownAt: _t, takedownReason: _r, ...rest } = rec;
    this.listings.set(this.key(rec.creator, rec.slug), {
      ...rest,
      ...(prev?.takenDownAt !== undefined ? { takenDownAt: prev.takenDownAt } : {}),
      ...(prev?.takedownReason !== undefined ? { takedownReason: prev.takedownReason } : {}),
    });
  }
  async get(creator: string, slug: string): Promise<MarketplaceListingRecord | undefined> {
    const r = this.listings.get(this.key(creator, slug));
    return r ? { ...r } : undefined;
  }
  async search(q: MarketplaceSearchQuery): Promise<MarketplaceListingRecord[]> {
    const limit = q.limit ?? 30;
    const offset = q.offset ?? 0;
    let all = [...this.listings.values()].filter((l) => l.status === "listed" && l.takenDownAt === undefined && !!l.bundleSha256Hex);
    if (q.category) all = all.filter((l) => l.category === q.category);
    if (q.verifiedOnly) all = all.filter((l) => l.scanGrade === "A" || l.scanGrade === "B");
    if (q.text) {
      const needle = q.text.toLowerCase();
      all = all.filter((l) =>
        l.name.toLowerCase().includes(needle) ||
        l.tagline.toLowerCase().includes(needle) ||
        l.tagsCsv.toLowerCase().includes(needle),
      );
    }
    switch (q.sort ?? "popular") {
      case "popular":
        all.sort((a, b) => b.rankScore - a.rankScore || b.installCount - a.installCount);
        break;
      case "newest":
        all.sort((a, b) => b.listedAt - a.listedAt);
        break;
      case "name":
        all.sort((a, b) => a.name.localeCompare(b.name));
        break;
    }
    return all.slice(offset, offset + limit).map((r) => ({ ...r }));
  }
  async remove(creator: string, slug: string): Promise<void> {
    const key = this.key(creator, slug);
    const r = this.listings.get(key);
    if (r) this.listings.set(key, { ...r, status: "removed" });
  }
  async recordInstall(creator: string, slug: string): Promise<void> {
    const r = this.listings.get(this.key(creator, slug));
    if (r) {
      r.installCount += 1;
      r.rankScore = computeMarketplaceRank(r);
    }
  }
  async setPrice(creator: string, slug: string, priceUsdCents: number): Promise<boolean> {
    const r = this.listings.get(this.key(creator, slug));
    if (!r) return false;
    r.priceUsdCents = priceUsdCents > 0 ? Math.floor(priceUsdCents) : undefined;
    return true;
  }
  async setScanResult(
    creator: string,
    slug: string,
    grade: "A" | "B" | "C" | "D" | "F",
    reportKey: string,
    completedAt: number,
    bundleSha256Hex: string,
  ): Promise<boolean> {
    const r = this.listings.get(this.key(creator, slug));
    if (!r || r.bundleSha256Hex !== bundleSha256Hex) return false;
    r.scanGrade = grade;
    r.scanReportKey = reportKey;
    r.scanCompletedAt = completedAt;
    r.rankScore = computeMarketplaceRank(r);
    return true;
  }
  async listNeedingScan(staleBeforeMs: number): Promise<MarketplaceListingRecord[]> {
    return [...this.listings.values()]
      .filter(
        (l) =>
          l.status === "listed" && l.takenDownAt === undefined && !!l.bundleSha256Hex &&
          (l.scanCompletedAt === undefined || l.scanCompletedAt < staleBeforeMs),
      )
      .map((l) => ({ ...l }));
  }
  async listByCreator(creator: string): Promise<MarketplaceListingRecord[]> {
    const c = creator.toLowerCase();
    return [...this.listings.values()]
      .filter((l) => l.creator.toLowerCase() === c && l.status !== "removed")
      .sort((a, b) => b.listedAt - a.listedAt)
      .map((l) => ({ ...l }));
  }
  async setTakedown(creator: string, slug: string, at: number | null, reason: string | null): Promise<boolean> {
    const r = this.listings.get(this.key(creator, slug));
    if (!r) return false;
    if (at === null) {
      delete r.takenDownAt;
      delete r.takedownReason;
    } else {
      r.takenDownAt = at;
      if (reason !== null) r.takedownReason = reason;
    }
    return true;
  }
  async addReport(rec: MarketplaceReportRecord): Promise<void> {
    this.reports.push({ ...rec });
  }
  async countOpenReporters(creator: string, slug: string, bundleSha256Hex: string | null): Promise<number> {
    const open = this.reports.filter(
      (r) => r.creator === creator && r.slug === slug && r.resolvedAt === undefined &&
        (r.bundleSha256Hex ?? null) === bundleSha256Hex,
    );
    return new Set(open.map((r) => r.reporterHash)).size;
  }
  async listReports(q: { creator?: string; slug?: string; openOnly?: boolean; limit?: number }): Promise<MarketplaceReportRecord[]> {
    return this.reports
      .filter((r) => (!q.creator || r.creator === q.creator) && (!q.slug || r.slug === q.slug) && (!q.openOnly || r.resolvedAt === undefined))
      .sort((a, b) => a.createdAt - b.createdAt)
      .slice(0, Math.min(q.limit ?? 100, 500))
      .map((r) => ({ ...r }));
  }
  async resolveReports(creator: string, slug: string, resolution: "dismissed" | "taken-down", at: number): Promise<number> {
    let n = 0;
    for (const r of this.reports) {
      if (r.creator === creator && r.slug === slug && r.resolvedAt === undefined) {
        r.resolvedAt = at;
        r.resolution = resolution;
        n++;
      }
    }
    return n;
  }
}

export class InMemoryAppSalesStorage implements AppSalesStorage {
  private rows = new Map<string, AppSaleRecord>();
  async record(rec: AppSaleRecord): Promise<boolean> {
    if (this.rows.has(rec.saleKey)) return false;
    this.rows.set(rec.saleKey, { ...rec });
    return true;
  }
  async listForCreator(creatorAccount: string): Promise<AppSaleRecord[]> {
    return [...this.rows.values()]
      .filter((r) => r.creatorAccount === creatorAccount)
      .sort((a, b) => b.at - a.at)
      .map((r) => ({ ...r }));
  }
  async totalsForCreator(creatorAccount: string): Promise<AppSalesTotals> {
    const mine = [...this.rows.values()].filter((r) => r.creatorAccount === creatorAccount);
    return {
      grossCents: mine.reduce((s, r) => s + r.grossCents, 0),
      cutCents: mine.reduce((s, r) => s + r.cutCents, 0),
      netCents: mine.reduce((s, r) => s + r.netCents, 0),
      saleCount: mine.length,
    };
  }
}

export function computeMarketplaceRank(l: MarketplaceListingRecord): number {
  const installs = Math.log10(l.installCount + 1) * 4;
  const recency = Math.max(0, 30 - (Date.now() - l.updatedAt) / 86_400_000);
  const grade = l.scanGrade ? { A: 5, B: 3, C: 1, D: -2, F: -5 }[l.scanGrade] : 0;
  const featured = l.featuredUntil && l.featuredUntil > Date.now() ? 10 : 0;
  return installs + recency + grade + featured;
}

export class InMemoryPushTokenStorage implements PushTokenStorage {
  private byId = new Map<string, PushTokenRecord>();
  async put(rec: PushTokenRecord): Promise<void> {
    // v1.2 — default quarantineUntil to 0 (already-trusted) when the
    // caller doesn't set it, matching the SQL column default. Lets
    // pre-cascade callers (Phase 2 hasn't shipped yet) keep working
    // without touching every put-site.
    // Same token for the same device under another id (a racing
    // registration): update that row, as D1's unique index does.
    const same = [...this.byId.values()].find(
      (r) => r.tokenId !== rec.tokenId && r.username === rec.username && r.deviceId === rec.deviceId && r.platform === rec.platform && r.providerToken === rec.providerToken,
    );
    if (same && !this.byId.has(rec.tokenId)) {
      same.pushX25519PubHex = rec.pushX25519PubHex;
      same.registrationSignatureHex = rec.registrationSignatureHex;
      same.lastSeenAt = rec.lastSeenAt;
      return;
    }
    this.byId.set(rec.tokenId, {
      ...rec,
      quarantineUntil: rec.quarantineUntil ?? 0,
      quarantineAlertsFiredBitmap: rec.quarantineAlertsFiredBitmap ?? 0,
    });
  }
  async get(tokenId: string): Promise<PushTokenRecord | undefined> {
    const r = this.byId.get(tokenId);
    return r ? { ...r } : undefined;
  }
  async listByUser(username: string): Promise<PushTokenRecord[]> {
    return [...this.byId.values()].filter((r) => r.username === username).map((r) => ({ ...r }));
  }
  async remove(tokenId: string): Promise<void> { this.byId.delete(tokenId); }
  async touchLastSeen(tokenId: string, at: number): Promise<void> {
    const r = this.byId.get(tokenId);
    if (r) r.lastSeenAt = at;
  }
  async setQuarantineUntil(tokenId: string, untilMs: number): Promise<boolean> {
    const r = this.byId.get(tokenId);
    if (!r) return false;
    r.quarantineUntil = untilMs;
    return true;
  }
  async listQuarantined(now: number, limit = 100): Promise<PushTokenRecord[]> {
    return [...this.byId.values()]
      .filter((r) => (r.quarantineUntil ?? 0) > now)
      .sort((a, b) => a.registeredAt - b.registeredAt)
      .slice(0, Math.max(0, limit))
      .map((r) => ({ ...r }));
  }
  async orInQuarantineAlertBit(tokenId: string, bit: number): Promise<number> {
    const r = this.byId.get(tokenId);
    if (!r) return 0;
    r.quarantineAlertsFiredBitmap = (r.quarantineAlertsFiredBitmap ?? 0) | bit;
    return r.quarantineAlertsFiredBitmap;
  }
}

export class InMemoryDeviceIdentityStorage implements DeviceIdentityStorage {
  private rows = new Map<string, DeviceIdentityRecord>();
  private key(accountId: string, deviceId: string) { return `${accountId.toLowerCase()}|${deviceId}`; }
  /** Device key rotate (InMemoryAccountKeyRotationStorage): false unless the device is active on `oldPub`. */
  rekey(accountId: string, deviceId: string, oldPub: string, newPub: string): boolean {
    const row = this.rows.get(this.key(accountId, deviceId.toLowerCase()));
    if (!row || row.revokedAt !== null || row.devicePubHex !== oldPub.toLowerCase()) return false;
    row.devicePubHex = newPub.toLowerCase();
    row.keyOrigin = "random";
    return true;
  }
  async put(rec: DeviceIdentityRecord) {
    const accountId = rec.accountId.toLowerCase();
    const deviceId = rec.deviceId.toLowerCase();
    const devicePubHex = rec.devicePubHex.toLowerCase();
    const existing = this.rows.get(this.key(accountId, deviceId));
    if (existing && existing.devicePubHex !== devicePubHex) {
      return { ok: false as const, reason: "deviceId already bound to another key" };
    }
    for (const row of this.rows.values()) {
      if (row.accountId === accountId && row.devicePubHex === devicePubHex && row.deviceId !== deviceId) {
        return { ok: false as const, reason: "device key already bound to another deviceId" };
      }
    }
    this.rows.set(this.key(accountId, deviceId), { ...rec, accountId, deviceId, devicePubHex });
    return { ok: true as const };
  }
  async get(accountId: string, deviceId: string) {
    const row = this.rows.get(this.key(accountId, deviceId));
    return row ? { ...row } : undefined;
  }
  async getByPub(accountId: string, devicePubHex: string) {
    const account = accountId.toLowerCase();
    const pub = devicePubHex.toLowerCase();
    const row = [...this.rows.values()].find((item) => item.accountId === account && item.devicePubHex === pub);
    return row ? { ...row } : undefined;
  }
  async listForAccount(accountId: string) {
    const account = accountId.toLowerCase();
    return [...this.rows.values()]
      .filter((row) => row.accountId === account)
      .sort((a, b) => a.createdAt - b.createdAt || a.deviceId.localeCompare(b.deviceId))
      .map((row) => ({ ...row }));
  }
  async touch(accountId: string, deviceId: string, at: number) {
    const row = this.rows.get(this.key(accountId, deviceId));
    if (!row) return false;
    row.lastSeenAt = at;
    return true;
  }
  async revoke(accountId: string, deviceId: string, at: number) {
    const row = this.rows.get(this.key(accountId, deviceId));
    if (!row) return false;
    row.revokedAt = at;
    return true;
  }
}

abstract class InMemoryProfileStorage<T extends AccountProfileRecord> {
  protected rows = new Map<string, T>();
  protected abstract key(rec: Pick<T, "accountId">): string;
  protected clone(rec: T): T { return { ...rec }; }
  protected async putRecord(rec: T, expectedRevision: number) {
    const key = this.key(rec);
    const current = this.rows.get(key);
    if ((current?.revision ?? 0) !== expectedRevision || rec.revision !== expectedRevision + 1) {
      return { ok: false as const, reason: "revision-conflict" as const };
    }
    const stored = this.clone({ ...rec, accountId: rec.accountId.toLowerCase() });
    this.rows.set(key, stored);
    return { ok: true as const, record: this.clone(stored) };
  }
  async purgeForAccount(accountId: string): Promise<number> {
    const account = accountId.toLowerCase();
    let removed = 0;
    for (const [key, row] of [...this.rows.entries()]) {
      if (row.accountId.toLowerCase() !== account) continue;
      this.rows.delete(key);
      removed += 1;
    }
    return removed;
  }
}

export class InMemoryAccountProfileStorage
  extends InMemoryProfileStorage<AccountProfileRecord>
  implements AccountProfileStorage {
  protected key(rec: Pick<AccountProfileRecord, "accountId">) { return rec.accountId.toLowerCase(); }
  async get(accountId: string) {
    const row = this.rows.get(accountId.toLowerCase());
    return row ? this.clone(row) : undefined;
  }
  async put(rec: AccountProfileRecord, expectedRevision: number) { return this.putRecord(rec, expectedRevision); }
}

abstract class InMemoryDeviceProfileStorage<T extends DeviceSelfProfileRecord>
  extends InMemoryProfileStorage<T> {
  protected key(rec: Pick<T, "accountId"> & { deviceId?: string }) {
    return `${rec.accountId.toLowerCase()}|${rec.deviceId ?? ""}`;
  }
  async get(accountId: string, deviceId: string) {
    const row = this.rows.get(`${accountId.toLowerCase()}|${deviceId}`);
    return row ? this.clone(row) : undefined;
  }
  async listForAccount(accountId: string) {
    const prefix = `${accountId.toLowerCase()}|`;
    return [...this.rows.entries()].filter(([key]) => key.startsWith(prefix)).map(([, row]) => this.clone(row));
  }
}

export class InMemoryDeviceSelfProfileStorage
  extends InMemoryDeviceProfileStorage<DeviceSelfProfileRecord>
  implements DeviceSelfProfileStorage {
  async put(rec: DeviceSelfProfileRecord, expectedRevision: number) { return this.putRecord(rec, expectedRevision); }
}

export class InMemoryDeviceManagedProfileStorage
  extends InMemoryDeviceProfileStorage<DeviceManagedProfileRecord>
  implements DeviceManagedProfileStorage {
  async put(rec: DeviceManagedProfileRecord, expectedRevision: number) { return this.putRecord(rec, expectedRevision); }
  async delete(accountId: string, deviceId: string, expectedRevision: number) {
    const key = `${accountId.toLowerCase()}|${deviceId}`;
    const current = this.rows.get(key);
    if (!current || current.revision !== expectedRevision) return false;
    return this.rows.delete(key);
  }
}

export class InMemoryAccountDirectoryKeyGrantStorage
  implements AccountDirectoryKeyGrantStorage {
  private rows = new Map<string, AccountDirectoryKeyGrantRecord>();
  async purgeForAccount(accountId: string): Promise<number> {
    const account = accountId.toLowerCase();
    let removed = 0;
    for (const [key, row] of [...this.rows.entries()]) {
      if (row.accountId.toLowerCase() !== account) continue;
      this.rows.delete(key);
      removed += 1;
    }
    return removed;
  }
  async put(rec: AccountDirectoryKeyGrantRecord) {
    if (this.rows.has(rec.grantId)) return { ok: false as const, reason: "duplicate grant id" };
    this.rows.set(rec.grantId, {
      ...rec,
      accountId: rec.accountId.toLowerCase(),
      recipientDeviceId: rec.recipientDeviceId.toLowerCase(),
    });
    return { ok: true as const };
  }
  async get(grantId: string) {
    const row = this.rows.get(grantId);
    return row ? { ...row } : undefined;
  }
  async listActiveForDevice(accountId: string, deviceId: string, now: number) {
    const account = accountId.toLowerCase();
    const device = deviceId.toLowerCase();
    return [...this.rows.values()]
      .filter((row) => row.accountId === account && row.recipientDeviceId === device && row.revokedAt === null && row.expiresAt > now)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .map((row) => ({ ...row }));
  }
  async revoke(grantId: string, at: number) {
    const row = this.rows.get(grantId);
    if (!row) return false;
    row.revokedAt = at;
    return true;
  }
}

export class InMemoryLlmPromoStorage implements LlmPromoStorage {
  private daily = new Map<string, LlmPromoUsageRecord>();
  private lifetime = new Map<string, LlmPromoLifetimeRecord>();
  private dailyKey(u: string, d: number) { return `${u}|${d}`; }
  async getDaily(u: string, d: number) { const r = this.daily.get(this.dailyKey(u, d)); return r ? { ...r } : undefined; }
  async bumpDaily(u: string, d: number, i: number, o: number): Promise<LlmPromoUsageRecord> {
    const k = this.dailyKey(u, d);
    const cur = this.daily.get(k) ?? { username: u, day: d, dailyCount: 0, dailyInputTokens: 0, dailyOutputTokens: 0 };
    const next = { ...cur, dailyCount: cur.dailyCount + 1, dailyInputTokens: cur.dailyInputTokens + i, dailyOutputTokens: cur.dailyOutputTokens + o };
    this.daily.set(k, next);
    return { ...next };
  }
  async getLifetime(u: string) { const r = this.lifetime.get(u); return r ? { ...r } : undefined; }
  async bumpLifetime(u: string, i: number, o: number, now: number): Promise<LlmPromoLifetimeRecord> {
    const cur = this.lifetime.get(u) ?? { username: u, lifetimeCount: 0, lifetimeInputTokens: 0, lifetimeOutputTokens: 0, updatedAt: now };
    const next = { ...cur, lifetimeCount: cur.lifetimeCount + 1, lifetimeInputTokens: cur.lifetimeInputTokens + i, lifetimeOutputTokens: cur.lifetimeOutputTokens + o, updatedAt: now };
    this.lifetime.set(u, next);
    return { ...next };
  }
  async recordMeteredUsage(u: string, d: number, i: number, o: number, now: number): Promise<void> {
    const dk = this.dailyKey(u, d);
    const dcur = this.daily.get(dk) ?? { username: u, day: d, dailyCount: 0, dailyInputTokens: 0, dailyOutputTokens: 0 };
    this.daily.set(dk, { ...dcur, dailyInputTokens: dcur.dailyInputTokens + i, dailyOutputTokens: dcur.dailyOutputTokens + o });
    const lcur = this.lifetime.get(u) ?? { username: u, lifetimeCount: 0, lifetimeInputTokens: 0, lifetimeOutputTokens: 0, updatedAt: now };
    this.lifetime.set(u, { ...lcur, lifetimeInputTokens: lcur.lifetimeInputTokens + i, lifetimeOutputTokens: lcur.lifetimeOutputTokens + o, updatedAt: now });
  }
}

export class InMemoryDemoLlmLedgerStorage implements DemoLlmLedgerStorage {
  private byUser = new Map<string, { grantedAt: number; tokens: number }[]>();
  async append(username: string, grantedAt: number, tokens: number, pruneBefore: number) {
    const rows = this.byUser.get(username) ?? [];
    rows.push({ grantedAt, tokens });
    this.byUser.set(username, rows.filter((r) => r.grantedAt >= pruneBefore));
  }
  async sumSince(username: string, sinceMs: number) {
    const rows = this.byUser.get(username) ?? [];
    return rows.reduce((s, r) => (r.grantedAt >= sinceMs ? s + r.tokens : s), 0);
  }
}

export class InMemoryTierStorage implements TierStorage {
  private byUser = new Map<string, TierSubscriptionRecord>();
  async get(u: string) { const r = this.byUser.get(u); return r ? { ...r } : undefined; }
  async put(r: TierSubscriptionRecord): Promise<void> { this.byUser.set(r.username, { ...r }); }
  async getMany(us: string[]): Promise<Map<string, TierSubscriptionRecord>> {
    const out = new Map<string, TierSubscriptionRecord>();
    for (const u of us) {
      const r = this.byUser.get(u);
      if (r) out.set(u, { ...r });
    }
    return out;
  }
}

/** Metering counters (D1 twin: D1MeterStorage): the core's in-memory store. */
export { InMemoryMeterStore as InMemoryMeterStorage } from "@ibisllc/billing-metering";

export class InMemoryEntitlementRevocationStorage implements EntitlementRevocationStorage {
  private byUser = new Map<string, EntitlementRevocationListRecord>();
  async putIfNewer(rec: EntitlementRevocationListRecord) {
    const existing = this.byUser.get(rec.username);
    if (existing && rec.issuedAt <= existing.issuedAt) {
      return { stored: { ...existing }, accepted: false };
    }
    this.byUser.set(rec.username, { ...rec });
    return { stored: { ...rec }, accepted: true };
  }
  async get(username: string) {
    const r = this.byUser.get(username);
    return r ? { ...r } : undefined;
  }
}

export class InMemoryAutoUnlockLeaseStorage implements AutoUnlockLeaseStorage {
  // Composite key: `${serverDomain} ${leaseId}`
  private rows = new Map<string, AutoUnlockLeaseRecord>();
  private k(server: string, lease: string): string {
    return `${server} ${lease}`;
  }

  async put(rec: AutoUnlockLeaseRecord): Promise<void> {
    this.rows.set(this.k(rec.serverDomain, rec.leaseId), { ...rec });
  }

  async consume(
    serverDomain: string,
    now: number,
  ): Promise<AutoUnlockLeaseRecord | undefined> {
    // Find the most-recently-deposited non-expired lease for this
    // server. Multiple devices may have signed leases concurrently;
    // we return the freshest. Expired rows are GC'd opportunistically.
    let best: AutoUnlockLeaseRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.serverDomain !== serverDomain) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.depositedAt > best.depositedAt) best = r;
    }
    for (const k of expired) this.rows.delete(k);
    if (!best) return undefined;
    if (!best.multiUse) {
      this.rows.delete(this.k(best.serverDomain, best.leaseId));
    }
    return { ...best };
  }

  async revoke(serverDomain: string, leaseId: string): Promise<boolean> {
    return this.rows.delete(this.k(serverDomain, leaseId));
  }

  async list(
    serverDomain: string,
    now: number,
  ): Promise<AutoUnlockLeaseRecord[]> {
    const out: AutoUnlockLeaseRecord[] = [];
    for (const r of this.rows.values()) {
      if (r.serverDomain !== serverDomain) continue;
      if (r.expiresAt <= now) continue;
      out.push({ ...r });
    }
    return out.sort((a, b) => b.depositedAt - a.depositedAt);
  }
}

export class InMemorySecretMailboxStorage implements SecretMailboxStorage {
  // Composite key: `${serverDomain} ${requestNonceHex}`.
  private rows = new Map<string, SecretMailboxRecord>();
  private k(server: string, nonce: string): string {
    return `${server} ${nonce}`;
  }

  async putRequest(rec: SecretMailboxRecord) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, { ...rec });
    return { ok: true as const };
  }

  async getRequest(serverDomain: string, requestNonceHex: string) {
    const r = this.rows.get(this.k(serverDomain, requestNonceHex));
    return r ? { ...r } : undefined;
  }

  async listPendingForUser(username: string, now: number, limit = 50) {
    const u = username.toLowerCase();
    const out: SecretMailboxRecord[] = [];
    for (const r of this.rows.values()) {
      if (r.username.toLowerCase() !== u) continue;
      if (r.expiresAt <= now) continue;
      if (r.responseSealedHex !== null) continue;
      if (r.consumedAt !== null) continue;
      out.push({ ...r });
    }
    out.sort((a, b) => b.postedAt - a.postedAt);
    return out.slice(0, Math.max(0, limit));
  }

  async touchLastPushAt(serverDomain: string, requestNonceHex: string, at: number) {
    const r = this.rows.get(this.k(serverDomain, requestNonceHex));
    if (r) r.lastPushAt = at;
  }

  async refreshExpiry(serverDomain: string, requestNonceHex: string, expiresAt: number) {
    const r = this.rows.get(this.k(serverDomain, requestNonceHex));
    if (r) r.expiresAt = expiresAt;
  }

  async putResponse(
    serverDomain: string,
    requestNonceHex: string,
    responseSealedHex: string,
    responseIssuedAt: number,
    now: number,
  ) {
    const r = this.rows.get(this.k(serverDomain, requestNonceHex));
    if (!r || r.expiresAt <= now) {
      return { ok: false as const, reason: "unknown request" };
    }
    if (r.responseSealedHex !== null) {
      return { ok: false as const, reason: "already answered" };
    }
    r.responseSealedHex = responseSealedHex;
    r.responseIssuedAt = responseIssuedAt;
    r.respondedAt = now;
    return { ok: true as const };
  }

  async consumeResponse(serverDomain: string, requestNonceHex: string, now: number) {
    const key = this.k(serverDomain, requestNonceHex);
    const r = this.rows.get(key);
    if (!r) return undefined;
    if (r.expiresAt <= now) {
      this.rows.delete(key);
      return undefined;
    }
    if (r.responseSealedHex === null) return undefined;
    if (r.consumedAt !== null) return undefined;
    r.consumedAt = now;
    return { ...r };
  }

  // ── Deposit-on-unlock pairing lane (purpose:"pairing") ────────────────
  // Phone-deposited box-sealed blob; the box consumes-once by domain. Stored
  // as a same-table row whose `responseSealedHex` holds the blob, so it never
  // appears in `listPendingForUser` (that filters responseSealedHex !== null).

  async putPairingDeposit(rec: PairingDepositRecord) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, {
      serverDomain: rec.serverDomain,
      username: rec.username,
      requestNonceHex: rec.requestNonceHex,
      stkPubHex: rec.stkPubHex,
      purpose: "pairing",
      requestIssuedAt: rec.issuedAt,
      requestSignatureHex: "",
      deviceInfoJson: null,
      postedAt: rec.issuedAt,
      expiresAt: rec.expiresAt,
      lastPushAt: 0,
      responseSealedHex: rec.sealedHex,
      responseIssuedAt: rec.issuedAt,
      respondedAt: rec.issuedAt,
      consumedAt: null,
    });
    return { ok: true as const };
  }

  async consumePairingDeposit(serverDomain: string, now: number) {
    let bestKey: string | undefined;
    let best: SecretMailboxRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.purpose !== "pairing") continue;
      if (r.serverDomain !== serverDomain) continue;
      if (r.consumedAt !== null) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.postedAt > best.postedAt) {
        best = r;
        bestKey = k;
      }
    }
    for (const k of expired) this.rows.delete(k);
    if (!best || !bestKey || best.responseSealedHex === null) return undefined;
    best.consumedAt = now;
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
    };
  }

  async putEntitlementDeposit(rec: PairingDepositRecord) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, {
      serverDomain: rec.serverDomain,
      username: rec.username,
      requestNonceHex: rec.requestNonceHex,
      stkPubHex: rec.stkPubHex,
      purpose: "entitlement-deposit",
      requestIssuedAt: rec.issuedAt,
      requestSignatureHex: "",
      deviceInfoJson: null,
      postedAt: rec.issuedAt,
      expiresAt: rec.expiresAt,
      lastPushAt: 0,
      // PUBLIC IRK-signed entitlement carrier (not sealed) — see types.ts.
      responseSealedHex: rec.sealedHex,
      responseIssuedAt: rec.issuedAt,
      respondedAt: rec.issuedAt,
      consumedAt: null,
    });
    return { ok: true as const };
  }

  async consumeEntitlementDeposit(serverDomain: string, now: number) {
    let bestKey: string | undefined;
    let best: SecretMailboxRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.purpose !== "entitlement-deposit") continue;
      if (r.serverDomain !== serverDomain) continue;
      if (r.consumedAt !== null) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.postedAt > best.postedAt) {
        best = r;
        bestKey = k;
      }
    }
    for (const k of expired) this.rows.delete(k);
    if (!best || !bestKey || best.responseSealedHex === null) return undefined;
    best.consumedAt = now;
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
    };
  }

  async putSelfDeleteDeposit(rec: PairingDepositRecord) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, {
      serverDomain: rec.serverDomain,
      username: rec.username,
      requestNonceHex: rec.requestNonceHex,
      stkPubHex: rec.stkPubHex,
      purpose: "self-delete",
      requestIssuedAt: rec.issuedAt,
      requestSignatureHex: "",
      deviceInfoJson: null,
      postedAt: rec.issuedAt,
      expiresAt: rec.expiresAt,
      lastPushAt: 0,
      // PUBLIC owner-IRK-signed servers-self-delete order carrier (not sealed).
      responseSealedHex: rec.sealedHex,
      responseIssuedAt: rec.issuedAt,
      respondedAt: rec.issuedAt,
      consumedAt: null,
    });
    return { ok: true as const };
  }

  async getSelfDeleteDeposit(serverDomain: string, stkPubHex: string, now: number) {
    let best: SecretMailboxRecord | undefined;
    for (const r of this.rows.values()) {
      if (r.purpose !== "self-delete" || r.serverDomain !== serverDomain) continue;
      if (r.stkPubHex.toLowerCase() !== stkPubHex.toLowerCase() || r.expiresAt <= now) continue;
      if (r.responseSealedHex === null) continue;
      if (!best || r.postedAt > best.postedAt) best = r;
    }
    if (!best || best.responseSealedHex === null) return undefined;
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
    };
  }

  async consumeSelfDeleteDeposit(serverDomain: string, now: number) {
    let bestKey: string | undefined;
    let best: SecretMailboxRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.purpose !== "self-delete") continue;
      if (r.serverDomain !== serverDomain) continue;
      if (r.consumedAt !== null) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.postedAt > best.postedAt) {
        best = r;
        bestKey = k;
      }
    }
    for (const k of expired) this.rows.delete(k);
    if (!best || !bestKey || best.responseSealedHex === null) return undefined;
    best.consumedAt = now;
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
    };
  }

  // ── Secret-free-recipe SWK delivery lane (purpose:"swk") ──────────────
  async putSwkDeposit(rec: PairingDepositRecord) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, {
      serverDomain: rec.serverDomain,
      username: rec.username,
      requestNonceHex: rec.requestNonceHex,
      stkPubHex: rec.stkPubHex,
      purpose: "swk",
      requestIssuedAt: rec.issuedAt,
      requestSignatureHex: "",
      deviceInfoJson: null,
      postedAt: rec.issuedAt,
      expiresAt: rec.expiresAt,
      lastPushAt: 0,
      // SEALED SWK-delivery carrier (the box unseals it with its identity key).
      responseSealedHex: rec.sealedHex,
      responseIssuedAt: rec.issuedAt,
      respondedAt: rec.issuedAt,
      consumedAt: null,
    });
    return { ok: true as const };
  }

  async pendingDepositPurposes(serverDomain: string, now: number): Promise<string[]> {
    const lanes = new Set(["pairing", "entitlement-deposit", "swk", "cgk", "update", "self-delete", "rekey"]);
    const out = new Set<string>();
    for (const r of this.rows.values()) {
      if (r.serverDomain !== serverDomain || !lanes.has(r.purpose)) continue;
      if (r.expiresAt <= now || r.responseSealedHex === null) continue;
      if (r.consumedAt !== null && r.purpose !== "self-delete") continue;
      out.add(r.purpose);
    }
    return [...out].sort();
  }

  async consumeSwkDeposit(serverDomain: string, now: number) {
    let bestKey: string | undefined;
    let best: SecretMailboxRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.purpose !== "swk") continue;
      if (r.serverDomain !== serverDomain) continue;
      if (r.consumedAt !== null) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.postedAt > best.postedAt) {
        best = r;
        bestKey = k;
      }
    }
    for (const k of expired) this.rows.delete(k);
    if (!best || !bestKey || best.responseSealedHex === null) return undefined;
    best.consumedAt = now;
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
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

  // Shared deposit-lane helpers (the SWK/cgk/update lanes are identical
  // store-and-forward shapes; factored so a new lane is one purpose string).
  private putGenericDeposit(rec: PairingDepositRecord, purpose: SecretMailboxPurpose) {
    const key = this.k(rec.serverDomain, rec.requestNonceHex);
    if (this.rows.has(key)) {
      return { ok: false as const, reason: "duplicate nonce" };
    }
    this.rows.set(key, {
      serverDomain: rec.serverDomain,
      username: rec.username,
      requestNonceHex: rec.requestNonceHex,
      stkPubHex: rec.stkPubHex,
      purpose,
      requestIssuedAt: rec.issuedAt,
      requestSignatureHex: "",
      deviceInfoJson: null,
      postedAt: rec.issuedAt,
      expiresAt: rec.expiresAt,
      lastPushAt: 0,
      responseSealedHex: rec.sealedHex,
      responseIssuedAt: rec.issuedAt,
      respondedAt: rec.issuedAt,
      consumedAt: null,
    });
    return { ok: true as const };
  }

  private consumeGenericDeposit(
    serverDomain: string,
    now: number,
    purpose: SecretMailboxPurpose,
  ): PairingDepositRecord | undefined {
    let bestKey: string | undefined;
    let best: SecretMailboxRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.purpose !== purpose) continue;
      if (r.serverDomain !== serverDomain) continue;
      if (r.consumedAt !== null) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      if (!best || r.postedAt > best.postedAt) {
        best = r;
        bestKey = k;
      }
    }
    for (const k of expired) this.rows.delete(k);
    if (!best || !bestKey || best.responseSealedHex === null) return undefined;
    best.consumedAt = now;
    if (purpose === "update") {
      // An older order is one the owner superseded; left in the lane it would be
      // served next and could apply after a rollback.
      for (const r of this.rows.values()) {
        if (r.purpose === purpose && r.serverDomain === serverDomain && r.consumedAt === null) {
          r.consumedAt = now;
        }
      }
    }
    return {
      serverDomain: best.serverDomain,
      username: best.username,
      requestNonceHex: best.requestNonceHex,
      stkPubHex: best.stkPubHex,
      sealedHex: best.responseSealedHex,
      issuedAt: best.requestIssuedAt,
      expiresAt: best.expiresAt,
    };
  }
}

export class InMemoryServerTransferStorage implements ServerTransferStorage {
  // Keyed by serverDomain — one offer per box (a new offer replaces).
  private rows = new Map<string, ServerTransferRecord>();

  async putOffer(rec: ServerTransferRecord): Promise<void> {
    this.rows.set(rec.serverDomain, { ...rec });
  }

  async getOffer(serverDomain: string, now: number): Promise<ServerTransferRecord | undefined> {
    const r = this.rows.get(serverDomain);
    if (!r) return undefined;
    // GC an unclaimed offer past its TTL; keep a claimed row so the giver's
    // phone can still complete the re-seal after expiry.
    if (r.claimedAt === null && r.expiresAt <= now) {
      this.rows.delete(serverDomain);
      return undefined;
    }
    return { ...r };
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
    const r = this.rows.get(serverDomain);
    if (!r) return { ok: false as const, reason: "no offer" };
    if (r.claimedAt !== null) return { ok: false as const, reason: "already claimed" };
    if (r.expiresAt <= now) return { ok: false as const, reason: "expired" };
    if (r.transferNonce !== transferNonce) return { ok: false as const, reason: "nonce mismatch" };
    r.claimedAt = now;
    r.acquirerUsername = acquirerUsername;
    r.acquirerIrkPubHex = acquirerIrkPubHex;
    r.acquirerAdminRootPubHex = acquirerAdminRootPubHex.toLowerCase();
    r.claimIssuedAt = claimIssuedAt;
    r.claimSignatureHex = claimSignatureHex;
    return { ok: true as const, record: { ...r } };
  }

  async putDiskKeyHandoff(
    serverDomain: string,
    diskKeyHandoffHex: string,
    now: number,
  ): Promise<boolean> {
    const r = this.rows.get(serverDomain);
    if (!r || r.claimedAt === null) return false;
    r.diskKeyHandoffHex = diskKeyHandoffHex;
    r.diskKeyHandoffAt = now;
    return true;
  }

  async putAdminHandoff(
    serverDomain: string,
    handoff: { oldRootHex: string; newRootHex: string; issuedAt: number; sigHex: string },
  ): Promise<boolean> {
    const r = this.rows.get(serverDomain);
    if (!r || r.claimedAt === null) return false;
    r.adminHandoffOldRootHex = handoff.oldRootHex.toLowerCase();
    r.adminHandoffNewRootHex = handoff.newRootHex.toLowerCase();
    r.adminHandoffIssuedAt = handoff.issuedAt;
    r.adminHandoffSigHex = handoff.sigHex.toLowerCase();
    return true;
  }

  async putRehomeAuth(
    serverDomain: string,
    auth: { issuedAt: number; sigHex: string },
  ): Promise<boolean> {
    const r = this.rows.get(serverDomain);
    if (!r || r.claimedAt === null) return false;
    r.rehomeAuthIssuedAt = auth.issuedAt;
    r.rehomeAuthSigHex = auth.sigHex.toLowerCase();
    return true;
  }

  async remove(serverDomain: string): Promise<void> {
    this.rows.delete(serverDomain);
  }
}

export class InMemoryServerEvictionStorage implements ServerEvictionStorage {
  // Composite key: `${podCanonical} ${retiredStkPubHex}` — one row per
  // retired instance under a pod FQDN.
  private rows = new Map<string, ServerEvictionRecord>();
  private k(pod: string, stk: string): string {
    return `${pod.toLowerCase()} ${stk.toLowerCase()}`;
  }

  async recordEviction(rec: ServerEvictionRecord): Promise<void> {
    // Upsert on (podCanonical, retiredStkPubHex) — re-issuing the same order
    // replaces. Store hex lowercase.
    this.rows.set(this.k(rec.podCanonical, rec.retiredStkPubHex), {
      ...rec,
      podCanonical: rec.podCanonical.toLowerCase(),
      retiredStkPubHex: rec.retiredStkPubHex.toLowerCase(),
      orderSignatureHex: rec.orderSignatureHex.toLowerCase(),
    });
  }

  async getEviction(
    podCanonical: string,
    retiredStkPubHex: string,
  ): Promise<ServerEvictionRecord | undefined> {
    const r = this.rows.get(this.k(podCanonical, retiredStkPubHex));
    return r ? { ...r } : undefined;
  }

  async listEvictions(podCanonical: string): Promise<ServerEvictionRecord[]> {
    const pod = podCanonical.toLowerCase();
    const out: ServerEvictionRecord[] = [];
    for (const r of this.rows.values()) {
      if (r.podCanonical === pod) out.push({ ...r });
    }
    // The full chain, ordered by issuedAt asc.
    return out.sort((a, b) => a.issuedAt - b.issuedAt);
  }

  async markOldAcked(
    podCanonical: string,
    retiredStkPubHex: string,
    now: number,
  ): Promise<boolean> {
    const r = this.rows.get(this.k(podCanonical, retiredStkPubHex));
    if (!r) return false;
    r.oldAckedAt = now;
    return true;
  }

  async markNewAcked(podCanonical: string, now: number): Promise<number> {
    const pod = podCanonical.toLowerCase();
    let count = 0;
    for (const r of this.rows.values()) {
      if (r.podCanonical !== pod) continue;
      r.newAckedAt = now;
      count += 1;
    }
    return count;
  }

  async markEpochComplete(
    podCanonical: string,
    retiredStkPubHex: string,
    now: number,
  ): Promise<boolean> {
    const r = this.rows.get(this.k(podCanonical, retiredStkPubHex));
    if (!r) return false;
    r.epochCompleteAt = now;
    return true;
  }

  async gcEvictions(now: number, ttlMs: number): Promise<number> {
    const cutoff = now - ttlMs;
    let count = 0;
    for (const [k, r] of this.rows) {
      if (r.newAckedAt !== null && r.newAckedAt <= cutoff && evictionDisposition(r.orderJson) === "keep") {
        this.rows.delete(k);
        count += 1;
      }
    }
    return count;
  }

  async deleteEviction(podCanonical: string, retiredStkPubHex: string): Promise<boolean> {
    return this.rows.delete(this.k(podCanonical, retiredStkPubHex));
  }
}

export class InMemoryServerMigrationStorage implements ServerMigrationStorage {
  // One row per migrating FQDN (v1: at most one session per name at a time;
  // the handler gates when replacing a terminal session is legal).
  private rows = new Map<string, ServerMigrationRecord>();

  async putSession(rec: ServerMigrationRecord): Promise<void> {
    this.rows.set(rec.serverDomain.toLowerCase(), {
      ...rec,
      serverDomain: rec.serverDomain.toLowerCase(),
      username: rec.username.toLowerCase(),
      oldStkPubHex: rec.oldStkPubHex.toLowerCase(),
      orderSignatureHex: rec.orderSignatureHex.toLowerCase(),
      newServerDomain: rec.newServerDomain?.toLowerCase() ?? null,
      newStkPubHex: rec.newStkPubHex?.toLowerCase() ?? null,
    });
  }

  async getSession(serverDomain: string): Promise<ServerMigrationRecord | undefined> {
    const r = this.rows.get(serverDomain.toLowerCase());
    return r ? { ...r } : undefined;
  }

  async listForUser(username: string): Promise<ServerMigrationRecord[]> {
    const u = username.toLowerCase();
    const out: ServerMigrationRecord[] = [];
    for (const r of this.rows.values()) {
      if (r.username === u) out.push({ ...r });
    }
    return out.sort((a, b) => a.initiatedAt - b.initiatedAt);
  }

  async attachNewBox(
    serverDomain: string,
    newServerDomain: string,
    newStkPubHex: string,
    at: number,
  ): Promise<boolean> {
    const r = this.rows.get(serverDomain.toLowerCase());
    if (!r) return false;
    r.newServerDomain = newServerDomain.toLowerCase();
    r.newStkPubHex = newStkPubHex.toLowerCase();
    r.attachedAt = at;
    r.phase = "provisioned";
    return true;
  }

  private stamp(
    serverDomain: string,
    phase: ServerMigrationPhase,
    field: "preSeededAt" | "readyAt" | "freezeAt" | "takenOverAt" | "abortedAt",
    at: number,
  ): boolean {
    const r = this.rows.get(serverDomain.toLowerCase());
    if (!r) return false;
    r[field] = at;
    r.phase = phase;
    return true;
  }

  async markPreSeeded(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "pre-seeded", "preSeededAt", at);
  }
  async markReady(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "ready", "readyAt", at);
  }
  async markFreeze(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "freezing", "freezeAt", at);
  }
  async markTakenOver(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "taken-over", "takenOverAt", at);
  }
  async markAborted(serverDomain: string, at: number): Promise<boolean> {
    return this.stamp(serverDomain, "aborted", "abortedAt", at);
  }
}

export class InMemoryAdminRootRotationStorage implements AdminRootRotationStorage {
  // Per-account ordered chain. Slice D §5 (recovery admin-root rotation).
  private byUser = new Map<string, AdminRootRotationRecord[]>();

  async append(rec: Omit<AdminRootRotationRecord, "seq">): Promise<number> {
    const u = rec.username.toLowerCase();
    const chain = this.byUser.get(u) ?? [];
    const seq = (chain[chain.length - 1]?.seq ?? 0) + 1;
    chain.push({
      username: u,
      seq,
      oldAdminRootPubHex: rec.oldAdminRootPubHex.toLowerCase(),
      newAdminRootPubHex: rec.newAdminRootPubHex.toLowerCase(),
      issuedAt: rec.issuedAt,
      signatureHex: rec.signatureHex.toLowerCase(),
      ...(rec.pqJson ? { pqJson: rec.pqJson } : {}),
    });
    this.byUser.set(u, chain);
    return seq;
  }

  async list(username: string): Promise<AdminRootRotationRecord[]> {
    const chain = this.byUser.get(username.toLowerCase()) ?? [];
    // Ordered by seq asc; return copies so callers can't mutate our rows.
    return chain.map((r) => ({ ...r })).sort((a, b) => a.seq - b.seq);
  }
}

export class InMemoryBootSuspensionStorage implements BootSuspensionStorage {
  private rows = new Map<string, BootSuspensionState>();

  async get(serverDomain: string): Promise<BootSuspensionState | undefined> {
    const r = this.rows.get(serverDomain);
    return r ? { ...r } : undefined;
  }

  async apply(order: BootSuspensionOrder, signatureHex: string, now: number): Promise<SuspensionOutcome> {
    const out = applyBootSuspension(this.rows.get(order.serverDomain) ?? null, order, signatureHex, now);
    if (out.ok && out.changed) this.rows.set(order.serverDomain, { ...out.state });
    return out.ok ? { ...out, state: { ...out.state } } : out;
  }
}

export class InMemoryWatchBootKeyStorage implements WatchBootKeyStorage {
  private rows = new Map<string, WatchBootKeyRecord>();

  constructor(private readonly suspensions?: BootSuspensionStorage) {}
  private k(server: string, delegate: string): string {
    return `${server.toLowerCase()} ${delegate.toLowerCase()}`;
  }

  async put(rec: WatchBootKeyRecord): Promise<void> {
    this.rows.set(this.k(rec.serverDomain, rec.delegatePubHex), { ...rec, serverDomain: rec.serverDomain.toLowerCase(), delegatePubHex: rec.delegatePubHex.toLowerCase() });
  }

  async release(serverDomain: string, delegatePubHex: string, now: number): Promise<WatchBootKeyRecord | undefined> {
    if (this.suspensions) {
      try {
        const s = await this.suspensions.get(serverDomain);
        if (s?.suspended) return undefined;
      } catch {
        return undefined;
      }
    }
    const key = this.k(serverDomain, delegatePubHex);
    const r = this.rows.get(key);
    if (!r) return undefined;
    if (r.expiresAt <= now) {
      this.rows.delete(key);
      return undefined;
    }
    return { ...r };
  }

  async list(serverDomain: string, now: number): Promise<WatchBootKeyRecord[]> {
    return [...this.rows.values()].filter((r) => r.serverDomain === serverDomain.toLowerCase() && r.expiresAt > now).map((r) => ({ ...r }));
  }

  async revoke(serverDomain: string, delegatePubHex?: string): Promise<number> {
    let n = 0;
    for (const [k, r] of this.rows) {
      if (r.serverDomain === serverDomain.toLowerCase() && (!delegatePubHex || r.delegatePubHex === delegatePubHex.toLowerCase())) {
        this.rows.delete(k);
        n++;
      }
    }
    return n;
  }
}

export class InMemoryBoxSealedLeaseStorage implements BoxSealedLeaseStorage {
  // Composite key: `${serverDomain} ${leaseId}`.
  private rows = new Map<string, BoxSealedLeaseRecord>();

  /** Wired to the same suspension record `release` must honour. Unset only in isolated unit tests. */
  constructor(private readonly suspensions?: BootSuspensionStorage) {}
  private k(server: string, lease: string): string {
    return `${server} ${lease}`;
  }

  async put(rec: BoxSealedLeaseRecord): Promise<void> {
    this.rows.set(this.k(rec.serverDomain, rec.leaseId), { ...rec });
  }

  async release(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord | undefined> {
    // A suspended server releases nothing; a record we cannot read counts as suspended.
    if (this.suspensions) {
      try {
        const s = await this.suspensions.get(serverDomain);
        if (s?.suspended) return undefined;
      } catch {
        return undefined;
      }
    }
    let best: BoxSealedLeaseRecord | undefined;
    const expired: string[] = [];
    for (const [k, r] of this.rows) {
      if (r.serverDomain !== serverDomain) continue;
      if (r.expiresAt <= now) {
        expired.push(k);
        continue;
      }
      // Skip exhausted leases — they're as good as gone.
      if (r.maxUses !== null && r.usesConsumed >= r.maxUses) {
        expired.push(k);
        continue;
      }
      if (!best || r.depositedAt > best.depositedAt) best = r;
    }
    for (const k of expired) this.rows.delete(k);
    if (!best) return undefined;
    best.usesConsumed += 1;
    const snapshot = { ...best };
    if (best.maxUses !== null && best.usesConsumed >= best.maxUses) {
      this.rows.delete(this.k(best.serverDomain, best.leaseId));
    }
    return snapshot;
  }

  async revoke(serverDomain: string, leaseId: string): Promise<boolean> {
    return this.rows.delete(this.k(serverDomain, leaseId));
  }

  async revokeAll(serverDomain: string): Promise<number> {
    let n = 0;
    for (const [k, r] of this.rows) {
      if (r.serverDomain === serverDomain) {
        this.rows.delete(k);
        n++;
      }
    }
    return n;
  }

  async list(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord[]> {
    const out: BoxSealedLeaseRecord[] = [];
    for (const r of this.rows.values()) {
      if (r.serverDomain !== serverDomain) continue;
      if (r.expiresAt <= now) continue;
      if (r.maxUses !== null && r.usesConsumed >= r.maxUses) continue;
      out.push({ ...r });
    }
    return out.sort((a, b) => b.depositedAt - a.depositedAt);
  }
}

export class InMemoryWebauthnRecoveryStorage implements WebauthnRecoveryStorage {
  private rows = new Map<string, WebauthnRecoveryRecord>();
  private k(u: string): string { return u.toLowerCase(); }
  async upsert(rec: WebauthnRecoveryRecord): Promise<void> {
    this.rows.set(this.k(rec.username), { ...rec });
  }
  async get(username: string): Promise<WebauthnRecoveryRecord | undefined> {
    const r = this.rows.get(this.k(username));
    return r ? { ...r } : undefined;
  }
  async delete(username: string): Promise<boolean> {
    return this.rows.delete(this.k(username));
  }
  async replaceIfDigest(rec: WebauthnRecoveryRecord, expectedPriorDigest: string): Promise<boolean> {
    const cur = this.rows.get(this.k(rec.username));
    const held = cur === undefined ? "genesis" : cur.signed?.digestHex ?? "legacy";
    if (held !== expectedPriorDigest) return false;
    this.rows.set(this.k(rec.username), { ...rec });
    return true;
  }
  async deleteIfDigest(username: string, expectedDigest: string): Promise<boolean> {
    const cur = this.rows.get(this.k(username));
    if (!cur || (cur.signed?.digestHex ?? "legacy") !== expectedDigest) return false;
    return this.rows.delete(this.k(username));
  }
  private usedChallenges = new Map<string, number>();
  async consumeChallenge(nonceHex: string, expiresAt: number, now: number): Promise<boolean> {
    for (const [n, at] of this.usedChallenges) if (at < now) this.usedChallenges.delete(n);
    if (this.usedChallenges.has(nonceHex)) return false;
    this.usedChallenges.set(nonceHex, expiresAt);
    return true;
  }
}

export class InMemoryServerHealthStorage implements ServerHealthStorage {
  private rows = new Map<string, ServerHealthRecord>();
  async put(rec: ServerHealthRecord) {
    this.rows.set(rec.serverDomain.toLowerCase(), { ...rec, serverDomain: rec.serverDomain.toLowerCase() });
  }
  async get(serverDomain: string) {
    const r = this.rows.get(serverDomain.toLowerCase());
    return r ? { ...r } : undefined;
  }
  async delete(serverDomain: string) {
    this.rows.delete(serverDomain.toLowerCase());
  }
}

export class InMemoryDaemonStatusStorage implements DaemonStatusStorage {
  private rows = new Map<string, DaemonStatusRecord>();
  async put(rec: DaemonStatusRecord) {
    // Normalize the optional signed-report fields to explicit nulls so the
    // read shape matches the D1 adapter (SELECT returns NULL, not absent).
    this.rows.set(rec.serverDomain.toLowerCase(), {
      ...rec,
      reportJson: rec.reportJson ?? null,
      signatureHex: rec.signatureHex ?? null,
    });
  }
  async get(serverDomain: string) {
    const r = this.rows.get(serverDomain.toLowerCase());
    return r ? { ...r } : undefined;
  }
  async listForUser(username: string, serverFilter?: (sd: string) => boolean) {
    const u = username.toLowerCase();
    const out: DaemonStatusRecord[] = [];
    for (const r of this.rows.values()) {
      // Heuristic for tests: serverDomain is "<server>.<username>.flagship.services".
      const parts = r.serverDomain.toLowerCase().split(".");
      if (parts.length < 4 || parts[1] !== u) continue;
      if (serverFilter && !serverFilter(r.serverDomain)) continue;
      out.push({ ...r });
    }
    return out;
  }
}

export class InMemoryAuditEventStorage implements AuditEventStorage {
  private rows: AuditEventRecord[] = [];
  private nextSeq = 1;
  async append(rec: Omit<AuditEventRecord, "seq">): Promise<AuditEventRecord> {
    const full: AuditEventRecord = { ...rec, seq: this.nextSeq++ };
    this.rows.push(full);
    return { ...full };
  }
  async list(username: string, sinceSeq: number, limit: number): Promise<AuditEventRecord[]> {
    const u = username.toLowerCase();
    return this.rows
      .filter((r) => r.username.toLowerCase() === u && r.seq > sinceSeq)
      .sort((a, b) => b.seq - a.seq)
      .slice(0, limit)
      .map((r) => ({ ...r }));
  }
}

export class InMemoryUserServiceAliasStorage implements UserServiceAliasStorage {
  private rows = new Map<string, UserServiceAliasRecord>();
  private key(u: string, app: string) { return `${u.toLowerCase()}|${app}`; }
  async upsert(rec: UserServiceAliasRecord): Promise<void> {
    this.rows.set(this.key(rec.username, rec.serviceId), { ...rec, username: rec.username.toLowerCase() });
  }
  async get(username: string, serviceId: string) {
    const r = this.rows.get(this.key(username, serviceId));
    return r ? { ...r } : undefined;
  }
  async listForUser(username: string) {
    const u = username.toLowerCase();
    return [...this.rows.values()].filter((r) => r.username === u).map((r) => ({ ...r }));
  }
  async delete(username: string, serviceId: string) {
    return this.rows.delete(this.key(username, serviceId));
  }
}

/** Codes: `code` rows of the shared names registry. */
export class InMemoryVoiciLinkStorage implements VoiciLinkStorage {
  constructor(readonly names: InMemoryNameRegistryStorage = new InMemoryNameRegistryStorage()) {}
  private static rec(r: NameRecord): VoiciLinkRecord {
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
  async insert(rec: VoiciLinkRecord) {
    const claimed = this.names.claim({
      name: rec.code,
      kind: "code",
      owner: rec.username.toLowerCase(),
      serviceId: rec.serviceId ?? null,
      target: rec.targetUrl,
      expiresAt: rec.expiresAt ?? null,
      at: rec.createdAt,
    });
    return claimed.ok ? { ok: true as const } : { ok: false as const, reason: "code already taken" };
  }
  async get(code: string) {
    const r = this.names.live("code").find((x) => x.name === code);
    return r ? InMemoryVoiciLinkStorage.rec(r) : undefined;
  }
  async getByService(username: string, serviceId: string) {
    const u = username.toLowerCase();
    // Most-recently created wins on (defensively) duplicate rows.
    let pick: NameRecord | undefined;
    for (const r of this.names.live("code")) {
      if (r.owner === u && r.serviceId === serviceId && r.status === "active" && (!pick || r.createdAt >= pick.createdAt)) pick = r;
    }
    return pick ? InMemoryVoiciLinkStorage.rec(pick) : undefined;
  }
  private retireWhere(at: number, reason: string, pred: (r: NameRecord) => boolean) {
    let n = 0;
    for (const r of this.names.live("code")) {
      if (r.status === "active" && pred(r)) {
        Object.assign(r, { status: "retired", reason, statusChangedAt: at });
        n++;
      }
    }
    return n;
  }
  async retireByService(username: string, serviceId: string, at: number) {
    const u = username.toLowerCase();
    return this.retireWhere(at, "deleted", (r) => r.owner === u && r.serviceId === serviceId);
  }
  async retireAllForUser(username: string, at: number) {
    const u = username.toLowerCase();
    return this.retireWhere(at, "deleted", (r) => r.owner === u && r.serviceId !== null);
  }
  async retireExpired(before: number) {
    return this.retireWhere(before, "expired", (r) => r.expiresAt !== null && r.expiresAt <= before);
  }
}

/** Custom link names: `link` rows of the shared names registry; the change log is kept here. */
export class InMemoryVoiciNameStorage implements VoiciNameStorage {
  private changes: Array<{ username: string; serviceId: string; at: number; nonce: string; op: "set" | "clear"; counted: boolean }> = [];
  constructor(readonly names: InMemoryNameRegistryStorage = new InMemoryNameRegistryStorage()) {}
  private static rec(r: NameRecord): VoiciNameRecord {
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
  private liveRows(): NameRecord[] {
    return this.names.live("link").filter((r) => r.status === "active");
  }
  async get(name: string) {
    const r = this.names.live("link").find((x) => x.name === name);
    return r ? InMemoryVoiciNameStorage.rec(r) : undefined;
  }
  async getLiveByService(username: string, serviceId: string) {
    const u = username.toLowerCase();
    const r = this.liveRows().find((x) => x.owner === u && x.serviceId === serviceId);
    return r ? InMemoryVoiciNameStorage.rec(r) : undefined;
  }
  async listLive(username: string) {
    const u = username.toLowerCase();
    return this.liveRows()
      .filter((r) => r.owner === u)
      .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id)
      .map(InMemoryVoiciNameStorage.rec);
  }
  async countLive(username: string) {
    return (await this.listLive(username)).length;
  }
  async claim(rec: VoiciNameRecord, opts: { maxLive?: number } = {}) {
    if (opts.maxLive !== undefined) {
      const u = rec.username.toLowerCase();
      const others = this.liveRows().filter((r) => r.owner === u && r.serviceId !== rec.serviceId).length;
      if (others >= opts.maxLive) return { ok: false as const, reason: "limit" as const };
    }
    const claimed = this.names.claim({
      name: rec.display.toLowerCase(),
      kind: "link",
      owner: rec.username.toLowerCase(),
      serviceId: rec.serviceId,
      lastActiveAt: rec.lastActiveAt,
      at: rec.setAt,
    });
    return claimed.ok ? { ok: true as const } : { ok: false as const, reason: "taken" as const };
  }
  async release(username: string, serviceId: string, reason: VoiciNameReleaseReason, at: number, key?: string) {
    const u = username.toLowerCase();
    const r = this.liveRows().find((x) => x.owner === u && x.serviceId === serviceId && (key === undefined || x.name === key));
    if (!r) return undefined;
    Object.assign(r, { status: "retired", reason, statusChangedAt: at });
    return InMemoryVoiciNameStorage.rec(r);
  }
  async releaseAllForUser(username: string, reason: VoiciNameReleaseReason, at: number) {
    const u = username.toLowerCase();
    let n = 0;
    for (const r of this.liveRows()) {
      if (r.owner === u) {
        Object.assign(r, { status: "retired", reason, statusChangedAt: at });
        n++;
      }
    }
    return n;
  }
  async listLivePage(offset: number, limit: number) {
    return this.liveRows()
      .sort((a, b) => (a.name < b.name ? -1 : 1))
      .slice(offset, offset + limit)
      .map(InMemoryVoiciNameStorage.rec);
  }
  async countAllLive() {
    return this.liveRows().length;
  }
  async markActive(key: string, at: number) {
    const r = this.liveRows().find((x) => x.name === key);
    if (r) Object.assign(r, { lastActiveAt: at, warned: 0 });
  }
  async setWarned(key: string, warned: number) {
    const r = this.liveRows().find((x) => x.name === key);
    if (r) r.warned = warned;
  }
  async recordChange(username: string, serviceId: string, at: number, nonce: string, kind: VoiciNameChangeKind = { op: "set", counted: true }) {
    this.changes.push({ username: username.toLowerCase(), serviceId, at, nonce, op: kind.op, counted: kind.counted });
  }
  async nonceUsed(nonce: string) {
    return this.changes.some((c) => c.nonce === nonce);
  }
  async changesForService(username: string, serviceId: string, since: number) {
    const u = username.toLowerCase();
    return this.changes
      .filter((c) => c.username === u && c.serviceId === serviceId && c.at >= since && c.counted)
      .map((c) => c.at)
      .sort((a, b) => a - b);
  }
  async lastChangeForService(username: string, serviceId: string) {
    const u = username.toLowerCase();
    let last: (typeof this.changes)[number] | undefined;
    for (const c of this.changes) if (c.username === u && c.serviceId === serviceId && (!last || c.at >= last.at)) last = c;
    return last ? { at: last.at, op: last.op, counted: last.counted } : undefined;
  }
  async claimsForUser(username: string, since: number) {
    const u = username.toLowerCase();
    return this.changes.filter((c) => c.username === u && c.op === "set" && c.at >= since).map((c) => c.at).sort((a, b) => a - b);
  }
  async countChangesForUser(username: string, since: number) {
    const u = username.toLowerCase();
    return this.changes.filter((c) => c.username === u && c.at >= since).length;
  }
  async pruneChanges(before: number) {
    const keep = this.changes.filter((c) => c.at >= before);
    const n = this.changes.length - keep.length;
    this.changes = keep;
    return n;
  }
}

export class InMemoryCustomDomainOrderStorage implements CustomDomainOrderStorage {
  private byKey = new Map<string, CustomDomainOrderRecord>();
  private k(userId: string, serviceId: string) {
    return `${userId.toLowerCase()} ${serviceId}`;
  }
  async get(userId: string, serviceId: string) {
    const r = this.byKey.get(this.k(userId, serviceId));
    return r ? { ...r } : undefined;
  }
  async upsert(rec: CustomDomainOrderRecord) {
    const stored: CustomDomainOrderRecord = { ...rec, userId: rec.userId.toLowerCase() };
    this.byKey.set(this.k(stored.userId, stored.serviceId), stored);
    return { ...stored };
  }
  async setStatus(
    userId: string,
    serviceId: string,
    fqdn: string,
    status: CustomDomainOrderRecord["status"],
    at: number,
  ) {
    const r = this.byKey.get(this.k(userId, serviceId));
    if (!r || r.fqdn !== fqdn) return false;
    r.status = status;
    r.updatedAt = at;
    if (status === "failed") r.failCount += 1;
    return true;
  }
  async listActive() {
    return this.listByStatus("active");
  }
  async listByStatus(status: CustomDomainOrderRecord["status"]) {
    return [...this.byKey.values()].filter((r) => r.status === status).map((r) => ({ ...r }));
  }
}

export class InMemoryInstallPolicyFanoutStorage
  implements InstallPolicyFanoutStorage
{
  private byServer = new Map<string, InstallPolicyFanoutRecord>();
  async recordOnce(rec: InstallPolicyFanoutRecord) {
    if (this.byServer.has(rec.serverDomain)) return false;
    this.byServer.set(rec.serverDomain, { ...rec });
    return true;
  }
  async get(serverDomain: string) {
    const r = this.byServer.get(serverDomain);
    return r ? { ...r } : undefined;
  }
}

const ACTIVE_DEMO_STATES = new Set<DemoUserState>([
  "provisioning",
  "ready",
  "idle-pending-teardown",
]);

export class InMemoryDemoUsersStorage implements DemoUsersStorage {
  private byUsername = new Map<string, DemoUserRecord>();
  private key(name: string) {
    return name.toLowerCase();
  }
  async insert(rec: DemoUserRecord) {
    const k = this.key(rec.username);
    if (this.byUsername.has(k)) {
      return { ok: false as const, reason: "demo username already exists" };
    }
    this.byUsername.set(k, { ...rec, username: k });
    return { ok: true as const };
  }
  async get(username: string) {
    const r = this.byUsername.get(this.key(username));
    return r ? { ...r } : undefined;
  }
  async list() {
    return [...this.byUsername.values()].map((r) => ({ ...r }));
  }
  async update(username: string, patch: Partial<DemoUserRecord>) {
    const k = this.key(username);
    const r = this.byUsername.get(k);
    if (!r) return;
    this.byUsername.set(k, { ...r, ...patch, username: k });
  }
  async delete(username: string) {
    this.byUsername.delete(this.key(username));
  }
  async transition(
    username: string,
    from: DemoUserState,
    to: DemoUserState,
    patch?: Partial<DemoUserRecord>,
  ) {
    const k = this.key(username);
    const r = this.byUsername.get(k);
    if (!r) return null;
    if (r.state !== from) return null;
    const next: DemoUserRecord = { ...r, ...patch, state: to, username: k };
    this.byUsername.set(k, next);
    return { ...next };
  }
  async findIdle(cutoffMs: number) {
    return [...this.byUsername.values()]
      .filter(
        (r) =>
          (r.state === "ready" ||
            r.state === "provisioning" ||
            r.state === "idle-pending-teardown") &&
          r.lastActivityAt < cutoffMs,
      )
      .sort((a, b) => a.lastActivityAt - b.lastActivityAt)
      .slice(0, 50)
      .map((r) => ({ ...r }));
  }
  async countActive() {
    let n = 0;
    for (const r of this.byUsername.values()) {
      if (ACTIVE_DEMO_STATES.has(r.state)) n++;
    }
    return n;
  }
  async setProvisionPhase(
    username: string,
    phase: string,
    error: string | null,
    at: number,
  ) {
    const k = this.key(username);
    const r = this.byUsername.get(k);
    if (!r) return null;
    const next: DemoUserRecord = {
      ...r,
      provisionPhase: phase,
      provisionPhaseAt: at,
      provisionLastError: error,
      username: k,
    };
    this.byUsername.set(k, next);
    return { ...next };
  }
}

export class InMemoryAccountProvisioningStorage implements AccountProvisioningStorage {
  constructor(
    private readonly usernames: UsernameStorage,
    private readonly identities: DeviceIdentityStorage,
    private readonly grants: DeviceCapabilityGrantStorage,
    private readonly accountProfiles: AccountProfileStorage,
    private readonly deviceProfiles: DeviceSelfProfileStorage,
  ) {}

  async initialize(input: AccountInitialization): Promise<AccountInitializationResult> {
    const username = input.username.username.toLowerCase();
    const existing = await this.usernames.get(username);
    if (existing) {
      // Matching IRK + admin root IS the proof of ownership — the same proof
      // every other account operation rests on. Anyone else presenting this
      // name fails here and gets the generic "unavailable".
      const authorized = existing.irkPubHex.toLowerCase() === input.username.irkPubHex.toLowerCase() &&
        existing.adminRootPubHex?.toLowerCase() === input.username.adminRootPubHex?.toLowerCase();
      if (!authorized) return { ok: false, reason: "username-unavailable" };
      const identity = await this.identities.get(username, input.primaryDevice.deviceId);
      if (identity) {
        if (identity.devicePubHex.toLowerCase() !== input.primaryDevice.devicePubHex.toLowerCase()) {
          return { ok: false, reason: "username-unavailable" };
        }
        const grant = await this.grants.get(input.primaryGrant.grantId);
        const account = await this.accountProfiles.get(username);
        const profile = await this.deviceProfiles.get(username, input.primaryDevice.deviceId);
        return grant && account && profile
          ? { ok: true, created: false }
          : { ok: false, reason: "initialization-conflict" };
      }
      // The account exists but has no device layer — the state a clean-schema
      // cutover leaves behind. Re-establish it rather than stranding the owner
      // with a name they can never use again. Only records that are actually
      // missing are written, so this can never clobber a surviving profile.
      const reIdentity = await this.identities.put({ ...input.primaryDevice, accountId: username });
      if (!reIdentity.ok) return { ok: false, reason: "initialization-conflict" };
      const reGrant = await this.grants.get(input.primaryGrant.grantId)
        ? { ok: true as const }
        : await this.grants.put({ ...input.primaryGrant, username });
      const reAccount = await this.accountProfiles.get(username)
        ? { ok: true as const }
        : await this.accountProfiles.put({ ...input.accountProfile, accountId: username }, 0);
      const reProfile = await this.deviceProfiles.get(username, input.primaryDevice.deviceId)
        ? { ok: true as const }
        : await this.deviceProfiles.put({ ...input.primaryDeviceProfile, accountId: username }, 0);
      return reGrant.ok && reAccount.ok && reProfile.ok
        ? { ok: true, created: true }
        : { ok: false, reason: "initialization-conflict" };
    }
    const claimed = await this.usernames.put({ ...input.username, username });
    if (!claimed.ok) return { ok: false, reason: "username-unavailable" };
    const identity = await this.identities.put({ ...input.primaryDevice, accountId: username });
    const grant = await this.grants.put({ ...input.primaryGrant, username });
    const account = await this.accountProfiles.put({ ...input.accountProfile, accountId: username }, 0);
    const profile = await this.deviceProfiles.put({ ...input.primaryDeviceProfile, accountId: username }, 0);
    return identity.ok && grant.ok && account.ok && profile.ok
      ? { ok: true, created: true }
      : { ok: false, reason: "initialization-conflict" };
  }
}

export class InMemoryDemoAccountProvisioningStorage implements DemoAccountProvisioningStorage {
  constructor(
    private readonly usernames: UsernameStorage,
    private readonly identities: DeviceIdentityStorage,
    private readonly grants: DeviceCapabilityGrantStorage,
    private readonly accountProfiles: AccountProfileStorage,
    private readonly selfProfiles: DeviceSelfProfileStorage,
    private readonly authCodes: AuthCodeStorage,
    private readonly demos: DemoUsersStorage,
  ) {}
  async initialize(input: DemoAccountInitialization): Promise<DemoAccountInitializationResult> {
    const existingDemo = await this.demos.get(input.demo.username);
    if (existingDemo) {
      return existingDemo.idempotencyKey === input.demo.idempotencyKey
        ? { ok: true, created: false, record: existingDemo }
        : { ok: false, reason: "idempotency-conflict" };
    }
    if (await this.usernames.get(input.username.username)) return { ok: false, reason: "username-unavailable" };
    const [identityBefore, grantBefore, accountBefore, profileBefore, authCodeBefore] = await Promise.all([
      this.identities.get(input.primaryDevice.accountId, input.primaryDevice.deviceId),
      this.grants.get(input.primaryGrant.grantId),
      this.accountProfiles.get(input.accountProfile.accountId),
      this.selfProfiles.get(input.primaryDeviceProfile.accountId, input.primaryDeviceProfile.deviceId),
      this.authCodes.get(input.authCode.serial),
    ]);
    if (identityBefore || grantBefore || accountBefore || profileBefore || authCodeBefore) {
      return { ok: false, reason: "initialization-conflict" };
    }
    const claim = await this.usernames.put(input.username);
    const identity = await this.identities.put(input.primaryDevice);
    const grant = await this.grants.put(input.primaryGrant);
    const account = await this.accountProfiles.put(input.accountProfile, 0);
    const profile = await this.selfProfiles.put(input.primaryDeviceProfile, 0);
    const authCode = await this.authCodes.put(input.authCode);
    const demo = await this.demos.insert(input.demo);
    if (!claim.ok || !identity.ok || !grant.ok || !account.ok || !profile.ok || !authCode.ok || !demo.ok) {
      return { ok: false, reason: "initialization-conflict" };
    }
    return { ok: true, created: true, record: input.demo };
  }
  async cleanup(username: string, idempotencyKey: string) {
    const row = await this.demos.get(username);
    if (!row || row.idempotencyKey !== idempotencyKey) return false;
    await this.demos.delete(username);
    if (this.usernames instanceof InMemoryUsernameStorage) this.usernames.demoGone(username);
    else await this.usernames.delete(username);
    return true;
  }
}

export class InMemoryDeviceCapabilityGrantStorage
  implements DeviceCapabilityGrantStorage
{
  // Two indexes share the underlying record map. Records are cloned
  // on every read/write so callers can mutate the returned object
  // without poisoning the store.
  private byId = new Map<string, DeviceCapabilityGrantRecord>();
  private clone(r: DeviceCapabilityGrantRecord): DeviceCapabilityGrantRecord {
    return { ...r };
  }
  async put(rec: DeviceCapabilityGrantRecord) {
    // Duplicate-active guard mirrors the D1 unique partial index. A
    // tombstoned (revoked_at !== null) row never blocks a new active
    // grant — that's the re-issuance flow.
    if (rec.revokedAt === null) {
      const u = rec.username.toLowerCase();
      const l = rec.deviceId.toLowerCase();
      for (const other of this.byId.values()) {
        if (
          other.grantId !== rec.grantId &&
          other.revokedAt === null &&
          other.username.toLowerCase() === u &&
          other.deviceId.toLowerCase() === l
        ) {
          return {
            ok: false as const,
            reason: "duplicate active grant for (username, device_id)",
          };
        }
      }
    }
    // Slice D — normalize signer_root to the column DEFAULT ('membership')
    // on absence, so reads match the D1 adapter (which COALESCEs on SELECT).
    this.byId.set(rec.grantId, this.clone({
      ...rec,
      signerRoot: rec.signerRoot ?? "membership",
    }));
    return { ok: true as const };
  }
  async get(grantId: string) {
    const r = this.byId.get(grantId);
    return r ? this.clone(r) : undefined;
  }
  async listForUser(username: string) {
    const u = username.toLowerCase();
    const out: DeviceCapabilityGrantRecord[] = [];
    for (const r of this.byId.values()) {
      if (r.username.toLowerCase() === u) out.push(this.clone(r));
    }
    out.sort((a, b) => b.issuedAt - a.issuedAt);
    return out;
  }
  async getActiveForUserDevice(username: string, deviceId: string) {
    const u = username.toLowerCase();
    const l = deviceId.toLowerCase();
    const matches: DeviceCapabilityGrantRecord[] = [];
    for (const r of this.byId.values()) {
      if (
        r.revokedAt === null &&
        r.username.toLowerCase() === u &&
        r.deviceId.toLowerCase() === l
      ) {
        matches.push(r);
      }
    }
    if (matches.length > 1) {
      // Defensive — the put-time guard should make this unreachable.
      throw new Error(
        `getActiveForUserDevice: more than one active grant for ${u}/${l}`,
      );
    }
    return matches[0] ? this.clone(matches[0]) : undefined;
  }
  async getByDevicePub(devicePubHex: string) {
    const p = devicePubHex.toLowerCase();
    // Most-recent ACTIVE grant for the pubkey. Re-labeling a device
    // produces two grants sharing the same devicePubHex; the active
    // one (newest by issuedAt) is what callers actually care about.
    let best: DeviceCapabilityGrantRecord | undefined;
    for (const r of this.byId.values()) {
      if (r.revokedAt !== null) continue;
      if (r.devicePubHex.toLowerCase() !== p) continue;
      if (!best || r.issuedAt > best.issuedAt) best = r;
    }
    return best ? this.clone(best) : undefined;
  }
  async setPqSignature(grantId: string, pqSignatureJson: string) {
    const r = this.byId.get(grantId);
    if (!r || r.pqSignatureJson) return false;
    this.byId.set(grantId, { ...r, pqSignatureJson });
    return true;
  }
  async revoke(grantId: string, revokedAt: number) {
    const r = this.byId.get(grantId);
    if (!r) throw new Error("unknown grantId");
    r.revokedAt = revokedAt;
  }
}

export class InMemoryStorage implements Storage {
  names = new InMemoryNameRegistryStorage();
  syncCrowns = new InMemorySyncCrownStorage();
  demoUsers = new InMemoryDemoUsersStorage();
  usernames = new InMemoryUsernameStorage(this.names, this.demoUsers);
  schemaVersion = new InMemorySchemaVersionStorage();
  suggestionQueue = new InMemorySuggestionQueueStorage();
  suggestThrottle = new InMemorySuggestThrottleStorage();
  usernameOffers = new InMemoryUsernameOfferStorage();
  nameDibsClaims = new InMemoryNameDibsClaimStorage();
  nameChanges = new InMemoryNameChangeStorage(this.usernames);
  usernameAliases = new InMemoryUsernameAliasStorage();
  daemonStatus = new InMemoryDaemonStatusStorage();
  serverHealth = new InMemoryServerHealthStorage();
  authCodes = new InMemoryAuthCodeStorage();
  servers = new InMemoryServerStorage();
  routing = new InMemoryRoutingStorage();
  installEvents = new InMemoryInstallEventStorage();
  provisionStatus = new InMemoryProvisionStatusStorage();
  auditEvents = new InMemoryAuditEventStorage();
  luksKeys = new InMemoryLuksKeyStorage();
  autoUnlockLeases = new InMemoryAutoUnlockLeaseStorage();
  secretMailbox = new InMemorySecretMailboxStorage();
  serverTransfers = new InMemoryServerTransferStorage();
  serverEvictions = new InMemoryServerEvictionStorage();
  serverMigrations = new InMemoryServerMigrationStorage();
  adminRootRotations = new InMemoryAdminRootRotationStorage();
  bootSuspensions = new InMemoryBootSuspensionStorage();
  boxSealedLeases = new InMemoryBoxSealedLeaseStorage(this.bootSuspensions);
  watchBootKeys = new InMemoryWatchBootKeyStorage(this.bootSuspensions);
  pendingRePairs = new InMemoryPendingRePairStorage();
  webauthnRecovery = new InMemoryWebauthnRecoveryStorage();
  marketplace = new InMemoryMarketplaceStorage();
  pushTokens = new InMemoryPushTokenStorage();
  deviceIdentities = new InMemoryDeviceIdentityStorage();
  accountProfiles = new InMemoryAccountProfileStorage();
  deviceSelfProfiles = new InMemoryDeviceSelfProfileStorage();
  deviceManagedProfiles = new InMemoryDeviceManagedProfileStorage();
  accountDirectoryKeyGrants = new InMemoryAccountDirectoryKeyGrantStorage();
  llmPromo = new InMemoryLlmPromoStorage();
  tiers = new InMemoryTierStorage();
  entitlementRevocations = new InMemoryEntitlementRevocationStorage();
  userServiceAliases = new InMemoryUserServiceAliasStorage();
  voiciLinks = new InMemoryVoiciLinkStorage(this.names);
  voiciNames = new InMemoryVoiciNameStorage(this.names);
  customDomainOrders = new InMemoryCustomDomainOrderStorage();
  demoLlmLedger = new InMemoryDemoLlmLedgerStorage();
  installPolicyFanout = new InMemoryInstallPolicyFanoutStorage();
  deviceCapabilityGrants = new InMemoryDeviceCapabilityGrantStorage();
  accountProvisioning = new InMemoryAccountProvisioningStorage(
    this.usernames,
    this.deviceIdentities,
    this.deviceCapabilityGrants,
    this.accountProfiles,
    this.deviceSelfProfiles,
  );
  watchDelegates = new InMemoryWatchDelegateStorage();
  mintReservations = new InMemoryMintReservationStorage();
  acmeAccountKeyGrants = new InMemoryAcmeAccountKeyGrantStorage();
  acmeAccountKeyDelivery = new InMemoryAcmeAccountKeyDeliveryStorage();
  ctAlerts = new InMemoryCtAlertStorage();
  trustExceptions = new InMemoryTrustExceptionStorage();
  serviceInvites = new InMemoryServiceInviteStorage();
  namespace = new InMemoryNamespaceStorage();
  peerBackupManifests = new InMemoryPeerBackupManifestStorage();
  serverShares = new InMemoryServerShareStorage();
  adminRootRecoveries = new InMemoryAdminRootRecoveryStorage();
  recoveryTotp = new InMemoryRecoveryTotpStorage();
  serverOrders = new InMemoryServerOrderStorage();
  serverBootKeys = new InMemoryServerBootKeyStorage();
  pqTrust = new InMemoryPqTrustStorage();
  voici = new InMemoryVoiciStorage();
  relayHealth = new InMemoryRelayHealthStorage();
  boxProxyLane = new InMemoryBoxProxyLaneStorage();
  directAccess = new InMemoryDirectAccessStorage();
  accountKeyRotations = new InMemoryAccountKeyRotationStorage({
    usernames: this.usernames,
    identities: this.deviceIdentities,
    grants: this.deviceCapabilityGrants,
    pushTokens: this.pushTokens,
    pendingRePairs: this.pendingRePairs,
    webauthnRecovery: this.webauthnRecovery,
    accountProfiles: this.accountProfiles,
    selfProfiles: this.deviceSelfProfiles,
    managedProfiles: this.deviceManagedProfiles,
    directoryKeyGrants: this.accountDirectoryKeyGrants,
    auditEvents: this.auditEvents,
  });
  demoAccountProvisioning = new InMemoryDemoAccountProvisioningStorage(
    this.usernames,
    this.deviceIdentities,
    this.deviceCapabilityGrants,
    this.accountProfiles,
    this.deviceSelfProfiles,
    this.authCodes,
    this.demoUsers,
  );
}

/**
 * In-memory PeerBackupManifestStorage — one row per server, latest-wins
 * by the box-signed `generation` (a replayed older deposit can never
 * roll the recovery root back). Reads are non-consuming (recovery root).
 */
export class InMemoryPeerBackupManifestStorage implements PeerBackupManifestStorage {
  private byDomain = new Map<string, PeerBackupManifestRecord>();

  async put(rec: PeerBackupManifestRecord) {
    const key = rec.serverDomain.toLowerCase();
    const existing = this.byDomain.get(key);
    if (existing && rec.generation <= existing.generation) {
      return { ok: false as const, reason: "stale generation" };
    }
    this.byDomain.set(key, { ...rec, serverDomain: key });
    return { ok: true as const };
  }

  async get(serverDomain: string) {
    const r = this.byDomain.get(serverDomain.toLowerCase());
    return r ? { ...r } : undefined;
  }

  async delete(serverDomain: string) {
    return this.byDomain.delete(serverDomain.toLowerCase());
  }
}

/**
 * In-memory MintReservationStorage — the dead-lead-safe CAS lease that
 * serializes per-user cert minting (per-user-cert design). One row per user;
 * acquire wins iff none is live (no row / expired) or you already hold it.
 */
export class InMemoryMintReservationStorage implements MintReservationStorage {
  private byUser = new Map<string, MintReservationRecord>();

  async tryAcquire(args: {
    username: string;
    holderPubHex: string;
    expiresAt: number;
    now: number;
  }): Promise<{ acquired: boolean; holder: MintReservationRecord }> {
    const u = args.username.toLowerCase();
    const holder = args.holderPubHex.toLowerCase();
    const existing = this.byUser.get(u);
    const live = existing !== undefined && existing.expiresAt > args.now;
    // Win iff nothing live, OR you already hold the live lease (extend it).
    if (!live || existing!.holderPubHex === holder) {
      const rec: MintReservationRecord = {
        username: u,
        holderPubHex: holder,
        // Stamp acquiredAt to `now` on EVERY win — including a same-holder
        // re-acquire of a live lease. The D1 adapter's `ON CONFLICT … DO
        // UPDATE SET acquired_at = excluded.acquired_at` rewrites it
        // unconditionally when the WHERE matches (which it does on a
        // same-holder re-acquire), so InMemory must mirror that or the two
        // adapters diverge on the acquiredAt observable. (`expiresAt` is the
        // lease's lifetime/reclaim clock; `acquiredAt` is observational
        // metadata for "when the current holder last took it".)
        acquiredAt: args.now,
        expiresAt: args.expiresAt,
      };
      this.byUser.set(u, rec);
      return { acquired: true, holder: rec };
    }
    // Someone else holds a live lease — back off.
    return { acquired: false, holder: existing! };
  }

  async get(username: string): Promise<MintReservationRecord | undefined> {
    return this.byUser.get(username.toLowerCase());
  }

  async release(username: string, holderPubHex: string): Promise<void> {
    const u = username.toLowerCase();
    const existing = this.byUser.get(u);
    if (existing && existing.holderPubHex === holderPubHex.toLowerCase()) {
      this.byUser.delete(u);
    }
  }
}

/**
 * In-memory WatchDelegateStorage — opt-in Watch quick-approve delegate keys
 * (docs/watch-delegate-key-design.md). Map keyed by grantId; the
 * one-active-delegate-per-user invariant is enforced in put().
 */
export class InMemoryWatchDelegateStorage implements WatchDelegateStorage {
  private byId = new Map<string, WatchDelegateRecord>();

  async put(rec: WatchDelegateRecord): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (rec.revokedAt === null) {
      for (const r of this.byId.values()) {
        if (r.revokedAt === null && r.username.toLowerCase() === rec.username.toLowerCase()) {
          return { ok: false, reason: "duplicate active watch delegate for user" };
        }
      }
    }
    this.byId.set(rec.grantId, { ...rec });
    return { ok: true };
  }

  async get(grantId: string): Promise<WatchDelegateRecord | undefined> {
    const r = this.byId.get(grantId);
    return r ? { ...r } : undefined;
  }

  async listForUser(username: string): Promise<WatchDelegateRecord[]> {
    const u = username.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.username.toLowerCase() === u)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .map((r) => ({ ...r }));
  }

  async getActiveForUser(username: string): Promise<WatchDelegateRecord | undefined> {
    const u = username.toLowerCase();
    const active = [...this.byId.values()].filter(
      (r) => r.revokedAt === null && r.username.toLowerCase() === u,
    );
    if (active.length > 1) {
      throw new Error(`getActiveForUser: more than one active watch delegate for ${username}`);
    }
    return active[0] ? { ...active[0] } : undefined;
  }

  async getActiveByDelegatePub(delegatePubHex: string): Promise<WatchDelegateRecord | undefined> {
    const p = delegatePubHex.toLowerCase();
    const active = [...this.byId.values()]
      .filter((r) => r.revokedAt === null && r.delegatePubHex.toLowerCase() === p)
      .sort((a, b) => b.issuedAt - a.issuedAt);
    return active[0] ? { ...active[0] } : undefined;
  }

  async revoke(grantId: string, revokedAt: number): Promise<void> {
    const r = this.byId.get(grantId);
    if (!r) throw new Error("unknown grantId");
    r.revokedAt = revokedAt;
  }
}

/**
 * In-memory SchemaVersionStorage (OPS-2) — the migration ledger. The
 * first `record` for a version wins; re-recording preserves the original
 * appliedAt.
 */
export class InMemorySchemaVersionStorage implements SchemaVersionStorage {
  private byVersion = new Map<string, SchemaVersionRecord>();
  async record(version: string, at: number): Promise<boolean> {
    if (this.byVersion.has(version)) return false;
    this.byVersion.set(version, { version, appliedAt: at });
    return true;
  }
  async list(): Promise<SchemaVersionRecord[]> {
    return [...this.byVersion.values()]
      .sort((a, b) => a.version.localeCompare(b.version))
      .map((r) => ({ ...r }));
  }
  async has(version: string): Promise<boolean> {
    return this.byVersion.has(version);
  }
}

/**
 * In-memory username suggestion queue. Pop order = (enqueuedAt ASC, name ASC)
 * so it matches the D1 index ordering exactly (parity).
 */
export class InMemorySuggestionQueueStorage implements SuggestionQueueStorage {
  private byName = new Map<string, number>();
  async enqueue(names: string[], at: number): Promise<number> {
    let added = 0;
    for (const raw of names) {
      const name = raw.toLowerCase();
      if (this.byName.has(name)) continue;
      this.byName.set(name, at);
      added += 1;
    }
    return added;
  }
  private ordered(): string[] {
    return [...this.byName.entries()]
      .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))
      .map(([name]) => name);
  }
  async popOldest(): Promise<string | null> {
    const first = this.ordered()[0];
    if (first === undefined) return null;
    this.byName.delete(first);
    return first;
  }
  async count(): Promise<number> {
    return this.byName.size;
  }
  async list(): Promise<string[]> {
    return this.ordered();
  }
}

/** In-memory recently-offered-handles roster (claim gate). */
export class InMemoryUsernameOfferStorage implements UsernameOfferStorage {
  private byName = new Map<string, { deviceKey: string; offeredAt: number }>();
  async record(name: string, deviceKey: string, at: number): Promise<void> {
    this.byName.set(name.toLowerCase(), { deviceKey, offeredAt: at });
  }
  async isOffered(name: string, notBefore: number): Promise<boolean> {
    const r = this.byName.get(name.toLowerCase());
    return r !== undefined && r.offeredAt >= notBefore;
  }
  async consume(name: string): Promise<void> {
    this.byName.delete(name.toLowerCase());
  }
  async prune(olderThan: number): Promise<number> {
    let removed = 0;
    for (const [k, v] of [...this.byName.entries()]) {
      if (v.offeredAt < olderThan) {
        this.byName.delete(k);
        removed += 1;
      }
    }
    return removed;
  }
}

/** In-memory name changes. Moves only the username record (the in-memory
 *  stores are test fixtures; the D1 adapter moves every account table). */
export class InMemoryNameChangeStorage implements NameChangeStorage {
  private rows: NameChangeRecord[] = [];
  constructor(private readonly usernames: UsernameStorage) {}
  async renameAccount(rec: NameChangeRecord): Promise<{ ok: true } | { ok: false; reason: string }> {
    const oldName = rec.oldUsername.toLowerCase();
    const newName = rec.newUsername.toLowerCase();
    if (this.usernames instanceof InMemoryUsernameStorage) {
      const r = await this.usernames.rename(oldName, newName, rec.at, rec.oldNameHoldMs ?? NAME_HOLD_MS);
      if (!r.ok) return r;
    } else {
      const prev = await this.usernames.get(oldName);
      if (!prev) return { ok: false, reason: "account not found" };
      if (await this.usernames.get(newName)) return { ok: false, reason: "name already taken" };
      const put = await this.usernames.put({ ...prev, username: newName });
      if (!put.ok) return { ok: false, reason: put.reason };
      await this.usernames.delete(oldName);
    }
    const { oldNameHoldMs: _hold, ...kept } = rec;
    this.rows.push({ ...kept, oldUsername: oldName, newUsername: newName });
    return { ok: true };
  }
  async countSince(aidPubHex: string, since: number): Promise<number> {
    return this.rows.filter((r) => r.aidPubHex === aidPubHex.toLowerCase() && r.at >= since).length;
  }
  async history(aidPubHex: string): Promise<NameChangeRecord[]> {
    return this.rows.filter((r) => r.aidPubHex === aidPubHex.toLowerCase()).map((r) => ({ ...r }));
  }
  async fromName(oldUsername: string): Promise<NameChangeRecord[]> {
    const n = oldUsername.toLowerCase();
    return this.rows.filter((r) => r.oldUsername === n).reverse().slice(0, 8).map((r) => ({ ...r }));
  }
}

/** In-memory vouchers (standalone, like D1VoucherStorage). Single-use redeem +
 *  release mirror the D1 adapter. */
export class InMemoryVoucherStorage implements VoucherStorage {
  private rows = new Map<string, VoucherRecord>();
  async create(rec: VoucherRecord): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (this.rows.has(rec.codeHash)) return { ok: false, reason: "voucher code already exists" };
    this.rows.set(rec.codeHash, { ...rec, kind: rec.kind ?? "tier" });
    return { ok: true };
  }
  async get(codeHash: string): Promise<VoucherRecord | undefined> {
    const r = this.rows.get(codeHash);
    return r ? { ...r } : undefined;
  }
  async redeem(codeHash: string, username: string, now: number): Promise<boolean> {
    const r = this.rows.get(codeHash);
    if (!r || r.redeemedAt !== undefined) return false;
    r.redeemedAt = now;
    r.redeemedBy = username;
    return true;
  }
  async release(codeHash: string, username: string): Promise<boolean> {
    const r = this.rows.get(codeHash);
    if (!r || r.redeemedBy !== username) return false;
    delete r.redeemedAt;
    delete r.redeemedBy;
    return true;
  }
  async delete(codeHash: string): Promise<boolean> {
    return this.rows.delete(codeHash);
  }
}

/** In-memory name-dibs claims. Mirrors the D1 store's one-verified-per-name rule. */
export class InMemoryNameDibsClaimStorage implements NameDibsClaimStorage {
  private rows = new Map<string, NameDibsClaimRecord>();
  private starts: Array<{ username: string; at: number }> = [];
  private key(name: string, username: string): string {
    return `${name.toLowerCase()}\u0000${username.toLowerCase()}`;
  }
  async start(rec: { name: string; username: string; irkPubHex: string; nonce: string; createdAt: number }): Promise<NameDibsClaimRecord> {
    const k = this.key(rec.name, rec.username);
    this.starts.push({ username: rec.username.toLowerCase(), at: rec.createdAt });
    const prev = this.rows.get(k);
    if (prev?.verifiedAt !== undefined) return { ...prev };
    const row: NameDibsClaimRecord = {
      name: rec.name.toLowerCase(),
      username: rec.username.toLowerCase(),
      irkPubHex: rec.irkPubHex.toLowerCase(),
      nonce: rec.nonce.toLowerCase(),
      createdAt: rec.createdAt,
      attempts: (prev?.attempts ?? 0) + 1,
    };
    this.rows.set(k, row);
    return { ...row };
  }
  async get(name: string, username: string): Promise<NameDibsClaimRecord | undefined> {
    const r = this.rows.get(this.key(name, username));
    return r ? { ...r } : undefined;
  }
  async winner(name: string): Promise<NameDibsClaimRecord | undefined> {
    for (const r of this.rows.values()) {
      if (r.name === name.toLowerCase() && r.verifiedAt !== undefined) return { ...r };
    }
    return undefined;
  }
  async markVerified(name: string, username: string, method: "dns" | "http", at: number): Promise<{ ok: true } | { ok: false; reason: "taken" | "missing" }> {
    const r = this.rows.get(this.key(name, username));
    if (!r) return { ok: false, reason: "missing" };
    const w = await this.winner(name);
    if (w && w.username !== r.username) return { ok: false, reason: "taken" };
    if (r.verifiedAt === undefined) {
      r.verifiedAt = at;
      r.method = method;
    }
    return { ok: true };
  }
  async markConsumed(name: string, username: string, at: number): Promise<boolean> {
    const r = this.rows.get(this.key(name, username));
    if (!r || r.verifiedAt === undefined || r.consumedAt !== undefined) return false;
    r.consumedAt = at;
    return true;
  }
  async countStartsSince(username: string, since: number): Promise<number> {
    const u = username.toLowerCase();
    return this.starts.filter((x) => x.username === u && x.at >= since).length;
  }
}

/** In-memory per-device regenerate throttle (dumb CRUD). */
export class InMemorySuggestThrottleStorage implements SuggestThrottleStorage {
  private byKey = new Map<string, SuggestThrottleRecord>();
  async get(deviceKey: string): Promise<SuggestThrottleRecord | undefined> {
    const r = this.byKey.get(deviceKey);
    return r ? { ...r } : undefined;
  }
  async upsert(rec: SuggestThrottleRecord): Promise<void> {
    this.byKey.set(rec.deviceKey, { ...rec });
  }
  async prune(olderThan: number): Promise<number> {
    let removed = 0;
    for (const [k, v] of [...this.byKey.entries()]) {
      if (v.lastAt < olderThan) {
        this.byKey.delete(k);
        removed += 1;
      }
    }
    return removed;
  }
}

/**
 * In-memory CtAlertStorage — owner-push dedup ledger for the CT watcher.
 * Keyed by `<username>|<certSha256>`; the first claimAlertSlot wins.
 */
export class InMemoryCtAlertStorage implements CtAlertStorage {
  private byKey = new Map<string, CtAlertRecord>();
  private key(u: string, sha: string) {
    return `${u.toLowerCase()}|${sha.toLowerCase()}`;
  }
  async claimAlertSlot(username: string, certSha256: string, now: number) {
    const k = this.key(username, certSha256);
    if (this.byKey.has(k)) return false;
    this.byKey.set(k, {
      username: username.toLowerCase(),
      certSha256: certSha256.toLowerCase(),
      alertedAt: now,
    });
    return true;
  }
  async has(username: string, certSha256: string) {
    return this.byKey.has(this.key(username, certSha256));
  }
}

/**
 * In-memory TrustExceptionStorage — owner-signed, per-cert maintainer-trust
 * overrides. Keyed by (username, certHash): one acceptance per cert; a
 * re-sync of the same cert replaces the row (last-writer, replay-safe).
 */
export class InMemoryTrustExceptionStorage implements TrustExceptionStorage {
  private byKey = new Map<string, TrustExceptionRecord>();
  private key(u: string, certHash: string) {
    return `${u.toLowerCase()}|${certHash.toLowerCase()}`;
  }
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
    this.byKey.set(this.key(username, exc.certHash), {
      username: username.toLowerCase(),
      certClass: exc.certClass,
      certHash: exc.certHash.toLowerCase(),
      grantedAt: exc.grantedAt,
      grantedByDevicePub: exc.grantedByDevicePub.toLowerCase(),
      envelopeJson: JSON.stringify(exc),
      storedAt: now,
    });
  }
  async listForUser(username: string): Promise<TrustExceptionRecord[]> {
    const u = username.toLowerCase();
    return [...this.byKey.values()]
      .filter((r) => r.username === u)
      .sort((a, b) => b.grantedAt - a.grantedAt)
      .map((r) => ({ ...r }));
  }
  async get(
    username: string,
    certHash: string,
  ): Promise<TrustExceptionRecord | undefined> {
    const r = this.byKey.get(this.key(username, certHash));
    return r ? { ...r } : undefined;
  }
}

/**
 * In-memory AcmeAccountKeyGrantStorage — sealed ACME account keys handed to
 * admin devices (per-user-cert design). Map keyed by grantId. Unlike watch
 * delegates, MANY active grants per user coexist (one per admin device), so
 * `put` only rejects a duplicate grantId. `revokeByAccountKeyId` tombstones
 * every active copy of a rotated key.
 */
export class InMemoryAcmeAccountKeyGrantStorage implements AcmeAccountKeyGrantStorage {
  private byId = new Map<string, AcmeAccountKeyGrantRecord>();

  async put(
    rec: AcmeAccountKeyGrantRecord,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (this.byId.has(rec.grantId)) {
      return { ok: false, reason: "duplicate acme account key grant id" };
    }
    this.byId.set(rec.grantId, { ...rec });
    return { ok: true };
  }

  async get(grantId: string): Promise<AcmeAccountKeyGrantRecord | undefined> {
    const r = this.byId.get(grantId);
    return r ? { ...r } : undefined;
  }

  async listForUser(username: string): Promise<AcmeAccountKeyGrantRecord[]> {
    const u = username.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.username.toLowerCase() === u)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .map((r) => ({ ...r }));
  }

  async getActiveForUser(username: string): Promise<AcmeAccountKeyGrantRecord[]> {
    const u = username.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.revokedAt === null && r.username.toLowerCase() === u)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .map((r) => ({ ...r }));
  }

  async getActiveByRecipient(recipientPubHex: string): Promise<AcmeAccountKeyGrantRecord[]> {
    const p = recipientPubHex.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.revokedAt === null && r.recipientPubHex.toLowerCase() === p)
      .sort((a, b) => b.issuedAt - a.issuedAt)
      .map((r) => ({ ...r }));
  }

  async revoke(grantId: string, revokedAt: number): Promise<void> {
    const r = this.byId.get(grantId);
    if (!r) throw new Error("unknown grantId");
    r.revokedAt = revokedAt;
  }

  async revokeByAccountKeyId(accountKeyId: string, revokedAt: number): Promise<number> {
    let n = 0;
    for (const r of this.byId.values()) {
      if (r.revokedAt === null && r.accountKeyId === accountKeyId) {
        r.revokedAt = revokedAt;
        n++;
      }
    }
    return n;
  }
}

/**
 * In-memory AcmeAccountKeyDeliveryStorage — seal-to-box delivery of the shared
 * ACME account key (#28 Option B). ONE slot per serverDomain (the map key), so
 * `put` overwrites a prior deposit. `deleteByAccountKeyId` drops every slot of
 * a rotated key (the rotation hook). Mirrors InMemoryBoxSealedLeaseStorage.
 */
export class InMemoryAcmeAccountKeyDeliveryStorage
  implements AcmeAccountKeyDeliveryStorage
{
  private byDomain = new Map<string, AcmeAccountKeyDeliveryRecord>();

  async put(rec: AcmeAccountKeyDeliveryRecord): Promise<void> {
    this.byDomain.set(rec.serverDomain, { ...rec });
  }

  async getByDomain(serverDomain: string): Promise<AcmeAccountKeyDeliveryRecord | undefined> {
    const r = this.byDomain.get(serverDomain);
    return r ? { ...r } : undefined;
  }

  async deleteByDomain(serverDomain: string): Promise<void> {
    this.byDomain.delete(serverDomain);
  }

  async deleteByAccountKeyId(accountKeyId: string): Promise<number> {
    let n = 0;
    for (const [k, r] of this.byDomain) {
      if (r.accountKeyId === accountKeyId) {
        this.byDomain.delete(k);
        n++;
      }
    }
    return n;
  }
}

/**
 * In-memory NamespaceStorage — the merged per-user leftmost-label uniqueness
 * invariant (§3.4; per-user-cert design). Keyed by `<username> <label>`
 * with BOTH components lower-cased, so the map key IS the case-insensitive
 * (username, label) uniqueness — exactly what the D1 unique index enforces.
 * `claim` admits an identical (kind, refId) re-claim and rejects a different
 * one with the shared reason `"name taken"`.
 */
export class InMemoryNamespaceStorage implements NamespaceStorage {
  private byKey = new Map<string, NameClaimRecord>();

  private key(username: string, label: string): string {
    return `${username.toLowerCase()} ${label.toLowerCase()}`;
  }

  async claim(
    rec: NameClaimRecord,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    const k = this.key(rec.username, rec.label);
    const existing = this.byKey.get(k);
    if (existing) {
      // An identical (kind, refId) re-claim is idempotent — keep the
      // original claimedAt. Any other (kind, refId) is the collision the
      // invariant exists to reject.
      if (existing.kind === rec.kind && existing.refId === rec.refId) {
        return { ok: true };
      }
      return { ok: false, reason: "name taken" };
    }
    this.byKey.set(k, {
      ...rec,
      username: rec.username.toLowerCase(),
      label: rec.label.toLowerCase(),
    });
    return { ok: true };
  }

  async release(username: string, label: string): Promise<void> {
    this.byKey.delete(this.key(username, label));
  }

  async resolve(username: string, label: string): Promise<NameClaimRecord | undefined> {
    const r = this.byKey.get(this.key(username, label));
    return r ? { ...r } : undefined;
  }

  async listForUser(username: string): Promise<NameClaimRecord[]> {
    const u = username.toLowerCase();
    return [...this.byKey.values()]
      .filter((r) => r.username.toLowerCase() === u)
      .sort((a, b) => a.claimedAt - b.claimedAt)
      .map((r) => ({ ...r }));
  }
}

/**
 * In-memory ServiceInviteStorage — bearer-link service-access capability
 * invites bound to the redeemer's stable AID (docs/service-access-gating.md).
 * Keyed by `inviteId`; `secretHash` + `authorAID` are lower-cased so lookups
 * match the D1 adapter's `lower()` index semantics. `redeem` is the first-bind
 * / same-AID-idempotent / reject-different-AID primitive that the D1 adapter
 * mirrors with a conditional UPDATE.
 */
export class InMemoryServiceInviteStorage implements ServiceInviteStorage {
  private byId = new Map<string, ServiceInviteRecord>();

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
    const sh = rec.secretHash.toLowerCase();
    const existing = this.byId.get(rec.inviteId);
    if (existing) {
      // Idempotent only on a byte-identical re-create of the same id.
      if (
        existing.authorAID === rec.authorAID.toLowerCase() &&
        existing.serviceRef === rec.serviceRef &&
        existing.secretHash === sh
      ) {
        return { ok: true };
      }
      return { ok: false, reason: "duplicate inviteId" };
    }
    // Mirror the D1 UNIQUE(secret_hash) index: a DIFFERENT invite reusing a
    // secret already in use is rejected (a hash clash is a bug, not a feature).
    for (const r of this.byId.values()) {
      if (r.secretHash === sh) return { ok: false, reason: "duplicate secret" };
    }
    this.byId.set(rec.inviteId, {
      inviteId: rec.inviteId,
      authorAID: rec.authorAID.toLowerCase(),
      serviceRef: rec.serviceRef,
      encryptedBundle: rec.encryptedBundle,
      secretHash: rec.secretHash.toLowerCase(),
      boundAID: null,
      boundAt: null,
      createdAt: rec.createdAt,
      revokedAt: null,
      createSig: rec.createSig ?? null,
      createIssuedAt: rec.createIssuedAt ?? null,
      maxRedemptions: rec.maxRedemptions ?? null,
      expiresAt: rec.expiresAt ?? null,
      redemptions: 0,
      approvalMode: rec.approvalMode ?? "auto",
      boundAIDs: [],
      creatorTier: rec.creatorTier ?? null,
      creatorPubHex: rec.creatorPubHex?.toLowerCase() ?? null,
      creatorDeviceId: rec.creatorDeviceId ?? null,
      revokeSig: null,
      revokeIssuedAt: null,
      revokeSignerPubHex: null,
    });
    return { ok: true };
  }

  async redeem(
    secretHash: string,
    visitorAID: string,
    now: number,
  ): Promise<ServiceInviteRedeemResult> {
    const sh = secretHash.toLowerCase();
    const aid = visitorAID.toLowerCase();
    const rec = [...this.byId.values()].find((r) => r.secretHash === sh);
    if (!rec) return { ok: false, reason: "unknown secret" };
    if (rec.revokedAt !== null) return { ok: false, reason: "revoked" };
    if (rec.expiresAt !== null && now > rec.expiresAt) {
      return { ok: false, reason: "expired" };
    }
    // Already bound to this AID ⇒ idempotent (personal AND group).
    if (rec.boundAIDs.includes(aid)) {
      return { ok: true, firstBind: false, record: { ...rec, boundAIDs: [...rec.boundAIDs] } };
    }
    // A NEW AID. Single-use (maxRedemptions null) with an existing bind ⇒
    // already bound to someone else. Group ⇒ enforce the cap (0 = unlimited).
    if (rec.maxRedemptions === null) {
      if (rec.boundAIDs.length > 0) return { ok: false, reason: "already bound" };
    } else if (rec.maxRedemptions > 0 && rec.boundAIDs.length >= rec.maxRedemptions) {
      return { ok: false, reason: "max redemptions reached" };
    }
    rec.boundAIDs.push(aid);
    rec.redemptions = rec.boundAIDs.length;
    // The main row's boundAID/boundAt stay the FIRST bind (v1-compatible reads).
    if (rec.boundAID === null) {
      rec.boundAID = aid;
      rec.boundAt = now;
    }
    return { ok: true, firstBind: true, record: { ...rec, boundAIDs: [...rec.boundAIDs] } };
  }

  async revoke(inviteId: string, now: number, proof?: ServiceInviteRevokeProof): Promise<boolean> {
    const rec = this.byId.get(inviteId);
    if (!rec) return false;
    if (rec.revokedAt === null) {
      rec.revokedAt = now;
      rec.revokeSig = proof?.signature.toLowerCase() ?? null;
      rec.revokeIssuedAt = proof?.issuedAt ?? null;
      rec.revokeSignerPubHex = proof?.signerPubHex.toLowerCase() ?? null;
    }
    return true;
  }

  async get(inviteId: string): Promise<ServiceInviteRecord | undefined> {
    const r = this.byId.get(inviteId);
    return r ? { ...r, boundAIDs: [...r.boundAIDs] } : undefined;
  }

  async getBySecretHash(secretHash: string): Promise<ServiceInviteRecord | undefined> {
    const sh = secretHash.toLowerCase();
    const r = [...this.byId.values()].find((x) => x.secretHash === sh);
    return r ? { ...r, boundAIDs: [...r.boundAIDs] } : undefined;
  }

  async listForAuthor(authorAID: string): Promise<ServiceInviteRecord[]> {
    const a = authorAID.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.authorAID === a)
      .sort((x, y) => y.createdAt - x.createdAt)
      .map((r) => ({ ...r, boundAIDs: [...r.boundAIDs] }));
  }

  async revokedSince(authorAID: string, cursor: number): Promise<RevokedInviteRecord[]> {
    const a = authorAID.toLowerCase();
    return [...this.byId.values()]
      .filter((r) => r.authorAID === a && r.revokedAt !== null && r.revokedAt > cursor)
      .sort((x, y) => (x.revokedAt ?? 0) - (y.revokedAt ?? 0))
      .map((r) => ({
        inviteId: r.inviteId,
        serviceRef: r.serviceRef,
        boundAIDs: [...r.boundAIDs],
        revokedAt: r.revokedAt!,
        revokeSig: r.revokeSig,
        revokeIssuedAt: r.revokeIssuedAt,
        revokeSignerPubHex: r.revokeSignerPubHex,
      }));
  }
}

/** A wipe order outlives the eviction GC; see D1ServerEvictionStorage.gcEvictions. */
function evictionDisposition(orderJson: string): string {
  try {
    const d = (JSON.parse(orderJson) as { diskDisposition?: unknown }).diskDisposition;
    return typeof d === "string" ? d : "keep";
  } catch {
    return "keep";
  }
}
