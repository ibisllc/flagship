import type { NameRegistryStorage } from "./names.js";
/**
 * Pure interfaces for the .com control-plane stores. Two implementations:
 *   - InMemory (this package), used by tests and for dev runs.
 *   - D1 (this package), used in production by the Cloudflare Worker.
 *
 * The shapes mirror the in-memory record types previously defined in the
 * apps/web routes; they're hoisted here so both runtimes can share them
 * without depending on Fastify, Workers, or any HTTP framework.
 */

import type { MeterBatchEntry, MeterBatchResult, MeterCounter, MeterStore } from "@ibisllc/billing-metering";
import type { BootSuspensionOrder, BootSuspensionState, SuspensionOutcome } from "@flagship/protocol";
import type { ServerShareStorage } from "./serverShares.js";
import type { AdminRootRecoveryStorage } from "./adminRootRecoveries.js";
import type { RecoveryTotpStorage } from "./recoveryTotp.js";
import type { ServerOrderStorage } from "./serverOrders.js";
import type { DirectAccessStorage } from "./directAccess.js";
import type { VoiciStorage } from "./voici.js";
import type { ServerBootKeyStorage } from "./serverBootKeys.js";
import type { PqTrustStorage } from "./pqTrust.js";
import type { RelayHealthStorage } from "./relayHealth.js";
import type { SyncCrownStorage } from "./syncCrowns.js";
import type { BoxProxyLaneStorage } from "./boxProxyLane.js";

/**
 * v1.2 security cascade — account-type discriminator. See
 * docs/v1.2-security-cascade.md. The `demo` value is included for
 * downstream-code completeness; Plan A's demo_users rows live in
 * their OWN table (`demo_users`) and never get `accountType='demo'`
 * stored on `usernames` in practice. The union exists so audit-log
 * + push-fanout code can match all three account modes exhaustively
 * without forgetting demo.
 */
export type AccountType = "single" | "multi" | "demo";

/**
 * v2.1 — per-cloud recovery-wipe policy. Selected at cloud creation
 * (default `'graceful'`); honored by the re-pair completion handler:
 *
 *   - `'strict'`   — every existing DeviceCapabilityGrant for the
 *                    username is revoked at swap time. The new admin
 *                    must re-mint grants for every device that needs
 *                    continued access. Corporate default — the forced
 *                    re-onboarding is the point.
 *   - `'graceful'` — the /complete RPC body carries `refreshedGrants`
 *                    signed by the NEW IRK; the handler validates each
 *                    under the new IRK pub, confirms each `devicePubKey`
 *                    matches an existing active grant (scopes MUST be
 *                    a subset — no inflation), and atomically swaps the
 *                    old grants for the new. Family default — non-admin
 *                    devices keep working without re-onboarding.
 *
 * See docs/v1.2-security-cascade.md §"Recovery wipe policy".
 */
export type RecoveryWipePolicy = "strict" | "graceful";

export interface UsernameRecord {
  username: string;
  irkPubHex: string;
  claimedAt: number;
  /**
   * Demo account (task #84). A real claim with real keys, but login
   * returns a platform-signed directive telling the client to route
   * the *recovery* ceremony through the Mock (Apple Review can't
   * exercise a real WebAuthn-PRF passkey). Everything else stays
   * live. Absent / false = a normal account. Set only by the
   * operator-gated provisionDemoUser path, never by the claim flow.
   */
  isDemo?: boolean;
  /**
   * v1.2 — account-type discriminator. Defaults to 'single' for
   * every pre-migration row via the column DEFAULT; opting into
   * 'multi' requires TOTP enrollment (Phase 3). Stored as TEXT in
   * D1; the storage adapter narrows it to AccountType on read.
   * Absent on records returned from pre-migration writes — readers
   * should treat undefined as 'single'.
   */
  accountType?: AccountType;
  /**
   * v1.2 — TOTP secret encrypted with a Worker-side KEK
   * (FLAGSHIP_TOTP_KEK; Phase 3 secret). Null until enrollment.
   * Bytes are opaque to this layer.
   */
  totpSecretEncrypted?: string;
  /**
   * v1.2 — JSON array of argon2id-hashed recovery codes. Each code
   * is single-use; the array is rewritten atomically on consume so
   * a consumed code can't be reused. Null until enrollment; rotated
   * on a fresh enroll-confirm.
   */
  recoveryCodesHashesJson?: string;
  /** v1.2 — wall-clock ms of the successful enroll-confirm. Null until enrolled. */
  totpEnrolledAt?: number;
  /**
   * A secret `enroll-begin` staged and `enroll-confirm` has not taken yet
   * (migration 0160). Never a credential: re-pair and verify read only
   * `totpSecretEncrypted`, which confirm fills from this. Stale after an hour.
   */
  totpPendingSecretEncrypted?: string;
  /** Wall-clock ms the pending secret was staged. */
  totpPendingAt?: number;
  /**
   * v2.1 — per-cloud recovery-wipe policy. Defaults to `'graceful'`
   * at the handler boundary so pre-migration rows behave gracefully.
   * Stored as TEXT in D1; the storage adapter narrows it to
   * RecoveryWipePolicy on read.
   */
  recoveryWipePolicy?: RecoveryWipePolicy;
  /**
   * Service-access gating v2 — the account's STABLE Account Identity Key
   * (AID) pubkey, hex (`deriveAccountId(UMK)`; demo: `deriveDemoUserAid`).
   * Registered alongside the IRK so `.com` can verify AID-signed
   * service-invite create/revoke against it (dual-accept with the IRK
   * during the client transition — docs/service-access-gating.md v2). The
   * AID never rotates (unlike the versioned IRK), so it is the right
   * principal for the box-as-authority create signature. Absent on pre-v2
   * rows ⇒ `.com` falls back to IRK-verify only.
   */
  aidPubHex?: string;
  /**
   * Account-deletion / name-reclaim (migration 0058) — coarse "account
   * last seen" epoch-ms, bumped (idempotently, ~once/day) on any
   * authenticated/owner-IRK-signed read path. Drives the sysadmin
   * username-reclaim tool (free a name inactive ≥ 90 days;
   * docs/account-deletion-and-name-reclaim.md §3). Absent on pre-0058
   * rows; readers treat undefined as "no recorded activity" and fall
   * back to `claimedAt`.
   */
  lastActive?: number;
  /**
   * Slice D — device admin tier (migration 0064). The account's pinned ADMIN
   * MASTER ROOT pubkey (hex). Distinct from `irkPubHex` (the UMK-derived
   * MEMBERSHIP root): the admin root is a fresh RANDOM Ed25519 keypair minted
   * at account creation, held only by admin devices, NOT UMK-derived — the
   * AUTHORITY root that gates every sensitive/destructive op. Recorded next to
   * `irkPubHex` at claim when the client supplies it. Absent on pre-0064 rows
   * (and on any account that hasn't sent one yet); readers treat undefined as
   * "no admin root" and deny sensitive ops. See docs/device-admin-tier-spec.md.
   */
  adminRootPubHex?: string;
  /**
   * The account's key epoch (migration 0164): 0 until the first account master-key rotation, then the
   * `toEpoch` of the last hop applied (docs/account-key-rotation.md). Absent on pre-0164 reads means 0.
   */
  keyEpoch?: number;
  /**
   * The signed `flagship/admin-root-attestation/v1` (migration 0165): the account key vouching for the admin
   * root, so a device without an admin-root pin can pin it (docs/account-key-rotation.md). JSON, as received.
   */
  adminRootAttestationJson?: string;
}

export type AuthCodeStatus = "active" | "used" | "revoked";

export interface AuthCodeRecord {
  serial: string;
  username: string;
  serverName: string;
  serverDomain: string;
  delegatedPubKeyHex: string;
  userPubKeyHex: string;
  userSignatureHex: string;
  issuedAt: number;
  expiresAt: number;
  status: AuthCodeStatus;
  recordedAt: number;
  usedAt?: number;
  revokedAt?: number;
  /**
   * Slice D (docs/device-admin-tier-spec.md §D-1 / spine deviation #5) — the
   * account's pinned ADMIN MASTER ROOT pubkey (hex) that the phone folded into
   * the signed `AuthCode` (`AuthCode.adminRootPubKey`, signature-covered). Persist
   * it so `/api/server/register` can reconstruct the EXACT signed AuthCode (incl.
   * the admin anchor) for signature re-verification, and so the box receives the
   * anchor it pins as `ServerConfig.adminRootPub`. Optional + backward-compatible:
   * a pre-0065 row / an AuthCode minted WITHOUT it decodes as undefined, and the
   * canonical bytes are byte-identical when it is absent (old signatures verify).
   * Migration 0065.
   */
  adminRootPubKeyHex?: string;
}

export interface ServerRecord {
  serverDomain: string;
  username: string;
  identityPubKeyHex: string;
  registeredAt: number;
  revokedAt?: number;
  revocationReason?: string;
}

export interface RoutingRecord {
  subdomain: string;
  username: string;
  rckPubKeyHex: string;
  /** The server identity currently receiving traffic for this subdomain.
   *  Empty string until the first server registers. */
  currentTargetHex: string;
  registeredAt: number;
  lastTargetUpdate: number;
  /** Highest nonce seen in a SetRoutingTarget — replay protection. */
  lastTargetNonce: string;
}

export type Result<T = void> =
  | ({ ok: true } & ({} extends T ? unknown : { value: T }))
  | { ok: false; reason: string };

export interface UsernameAliasRecord {
  oldUsername: string;
  newUsername: string;
  effectiveAt: number;
  signatureHex: string;
}

export interface UsernameAliasStorage {
  /** Insert a permanent alias mapping old → new. Idempotent on
   *  identical inserts; rejects if oldUsername already aliases to
   *  someone different. */
  put(rec: UsernameAliasRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Resolve an alias chain: returns the current name + the path
   *  walked. Caps at 8 hops to defeat any pathological loops. */
  resolve(username: string): Promise<{ current: string; chain: string[] }>;
  /** Has this name ever been used (current or historical alias)?
   *  Used by the rename handler to refuse re-issuance of consumed names. */
  isConsumed(username: string): Promise<boolean>;
}

export interface UsernameStorage {
  /**
   * Claim (or re-claim, same IRK) the account name. The name's `username` row in the names registry is inserted in
   * the same transaction (docs/voici-namespace-spec.md): `{ ok: false, reason: "taken" }` when its safety key is
   * already blocked (another account, a link name, a code, a reserved word, a held name) or the name belongs to
   * another IRK.
   */
  put(rec: UsernameRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(username: string): Promise<UsernameRecord | undefined>;
  list(): Promise<UsernameRecord[]>;
  /**
   * Atomically swap the IRK pubkey for an existing username. Used by
   * the recovery re-pair flow (J.3) after the 24h grace expires
   * without an objection. Returns false if the username doesn't
   * exist or if the supplied `expectedOldIrkPubHex` doesn't match
   * the stored value (concurrent rotation defense).
   */
  swapIrkPub(
    username: string,
    expectedOldIrkPubHex: string,
    newIrkPubHex: string,
    at: number,
  ): Promise<boolean>;
  /**
   * Slice D — recovery admin-root rotation (docs/device-admin-tier-spec.md §5).
   * Atomically compare-and-set the account's pinned ADMIN MASTER ROOT
   * (`admin_root_pub_hex`): swaps to `newAdminRootPubHex` ONLY when the current
   * value equals `expectedOldAdminRootPubHex` (case-insensitive). Returns false
   * when the username doesn't exist, has no admin root pinned, or the expected
   * old value doesn't match the stored one (concurrent-rotation / stale-proof
   * defense). The apply handler pairs this with an append to the served rotation
   * lane. Distinct from `swapIrkPub` (the UMK-derived MEMBERSHIP root) — this
   * moves only the AUTHORITY anchor.
   */
  swapAdminRootPub(
    username: string,
    expectedOldAdminRootPubHex: string,
    newAdminRootPubHex: string,
  ): Promise<boolean>;
  /**
   * Flip the demo flag on an existing claim (task #84). Returns false
   * if the username doesn't exist. The claim flow never calls this;
   * only the operator-gated provision/decommission tooling does. The
   * `put` path must preserve an already-set flag (a benign re-claim
   * must not silently un-demo an account).
   */
  setDemo(username: string, isDemo: boolean): Promise<boolean>;
  /**
   * Keep the account's admin-root attestation, only while the row still has the account key, admin root and key
   * epoch it was checked against. False when the row moved on (or the username is unknown).
   */
  setAdminRootAttestation(
    username: string,
    json: string,
    expect: { irkPubHex: string; adminRootPubHex: string; keyEpoch: number },
  ): Promise<boolean>;
  /**
   * Code protection enroll-begin: stage a new secret in the PENDING columns
   * (migration 0160), replacing any earlier pending one. The live secret is
   * never touched, and an account that is already enrolled is left alone
   * (returns false, as for an unknown username).
   */
  setTotpPendingSecret(
    username: string,
    encrypted: string,
    at: number,
  ): Promise<boolean>;
  /**
   * Code protection enroll-confirm, ONE write: moves the pending secret into
   * `totp_secret_encrypted`, sets `totp_enrolled_at = at`, flips
   * `account_type = 'multi'`, writes the fresh recovery-code hashes and
   * clears the pending columns. Applies only while the account is not
   * enrolled and its pending secret is still `pendingSecretEncrypted` (a
   * second begin in between makes this return false).
   */
  finalizeTotpEnrollment(
    username: string,
    at: number,
    recoveryCodesHashesJson: string,
    pendingSecretEncrypted: string,
  ): Promise<boolean>;
  /** Drops a pending secret (expired, or begun again). */
  clearTotpPending(username: string): Promise<boolean>;
  /**
   * v1.2 Phase 3 — disable: drops `totp_secret_encrypted`,
   * `recovery_codes_hashes_json`, `totp_enrolled_at`, any pending secret,
   * and flips `account_type` back to `'single'`. ONE write. Returns false on
   * unknown username.
   */
  clearTotp(username: string): Promise<boolean>;
  /**
   * v1.2 Phase 3 — atomic compare-and-set on
   * `recovery_codes_hashes_json` for single-use recovery-code
   * consumption. Updates the column iff its current value equals
   * `expectedJson` (string equality). Returns true on success; false
   * when the row doesn't exist OR another concurrent consumer
   * already swapped the column. The handler that lost the race
   * MUST treat its candidate code as already-consumed and reject
   * the re-pair / verify call.
   */
  casRecoveryCodes(
    username: string,
    expectedJson: string,
    newJson: string,
  ): Promise<boolean>;
  /**
   * Account-deletion / name-reclaim (migration 0058) — coarse, idempotent
   * "account last seen" bump. Sets `last_active = atMs`. Returns false on
   * unknown username. Callers should rate-limit (only bump when the stored
   * value is older than ~1 day) so an authenticated read path doesn't
   * hot-write the row on every call.
   */
  touchLastActive(username: string, atMs: number): Promise<boolean>;
  /**
   * Account-deletion (§1) — delete the username row and, in the same transaction, hold the account's names in the
   * registry for GRACE (30 days: nobody can claim them, the old owner included) and retire its link names and codes
   * for good. Idempotent: deleting an absent row returns false. The caller (handleAccountSelfDelete) tears down the
   * account's servers + purges related records around this call.
   */
  delete(username: string, at?: number): Promise<boolean>;
}

export interface AuthCodeStorage {
  put(rec: AuthCodeRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(serial: string): Promise<AuthCodeRecord | undefined>;
  /** Atomic active+now<=expiresAt → used. Returns the post-state. */
  markUsed(serial: string, now: number): Promise<{ ok: true } | { ok: false; reason: string }>;
  markRevoked(serial: string, now: number): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Every still-`active` auth-code that reserves `serverDomain`. Used by
   * the "cancel the server / free the name" release path to revoke each
   * outstanding ticket pinning a name (a name can accumulate >1 active
   * code across retries, since auth-codes are keyed by serial, not
   * domain). Returns an empty array when none are active.
   */
  listActiveByServerDomain(serverDomain: string): Promise<AuthCodeRecord[]>;
  /**
   * The single most-recently-recorded auth-code reserving `serverDomain`,
   * regardless of status. Unlike `listActiveByServerDomain` (active codes
   * only), this includes `used` codes — a REGISTERED server's code is `used`,
   * so the /pods liveness bridge needs a used-inclusive latest-by-domain
   * lookup to join a registered server back to its order's provision-status
   * serial. Returns undefined when no code ever reserved the domain.
   */
  latestByServerDomain(serverDomain: string): Promise<AuthCodeRecord | undefined>;
  /**
   * Every OUTSTANDING auth-code for a username — `status='active'` AND not
   * yet expired (`expiresAt > now`). These are the user's in-flight install
   * orders: a recipe was minted but the box hasn't registered (which would
   * mark the code `used`) and the user hasn't cancelled it (`revoked`).
   *
   * Drives `POST /api/users/:u/outstanding-orders`, the authority the phone
   * reconciles its local pending-server cache against: an order present here
   * is a real in-flight install (surface it); one absent from BOTH this list
   * and the registered `/pods` inventory is a ghost (drop it).
   */
  listOutstandingByUsername(username: string, now: number): Promise<AuthCodeRecord[]>;
}

export interface ServerStorage {
  put(rec: ServerRecord): Promise<void>;
  get(serverDomain: string): Promise<ServerRecord | undefined>;
  listForUser(username: string): Promise<ServerRecord[]>;
  /**
   * Every non-revoked server. Used by operational tooling — e.g. the
   * DNS re-publisher that rewrites A/AAAA after a passthrough-IP move.
   */
  listAll(): Promise<ServerRecord[]>;
  revoke(serverDomain: string, reason: string, at: number): Promise<boolean>;
  /** Clear a revocation. False when the record is missing or not revoked. */
  unrevoke(serverDomain: string): Promise<boolean>;
}

export interface InstallEvent {
  serial: string;
  seq: number;
  eventName: string;
  detail: string;
  postedAt: number;
}

export interface InstallEventStorage {
  /** Append a new event. Implementations cap the per-serial history at
   *  `maxPerSerial` (default 100); older events get dropped. */
  put(rec: Omit<InstallEvent, "seq">): Promise<{ ok: true; seq: number } | { ok: false; reason: string }>;
  list(serial: string, sinceSeq?: number): Promise<InstallEvent[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Provisioning-status channel (per-order install progress — migration 0038)
//
// Keyed by the auth-code SERIAL (the order id). The phone knows it from
// the order it created; the installer has it in the recipe. The box POSTs
// named PHASE checkpoints; the phone polls the latest phase + the
// append-only history so it can render a live install timeline. Distinct
// from `install_events` (a generic seq'd event log) and from
// `demo_users.provision_phase` (the demo-row latest-phase mirror): this is
// the canonical per-order channel for the real install path.
// ──────────────────────────────────────────────────────────────────────

/** One entry in a provision-status row's append-only history. */
export interface ProvisionStatusHistoryEntry {
  phase: string;
  detail?: string;
  ts: number;
}

export interface ProvisionStatusRecord {
  serial: string;
  serverDomain?: string;
  /** The latest reported phase. */
  phase: string;
  /** Free-form latest detail (error text, percentage, etc.). */
  detail?: string;
  /** Wall-clock ms of the latest report. */
  updatedAt: number;
  /** Append-only history of every phase report, oldest first. */
  history: ProvisionStatusHistoryEntry[];
  /**
   * What Studio read on the console of a VM it hosts for this order: the server's key and Studio's
   * MAC over it (`flagship/server-code-seen/v1`), newest last, a few at most. `.com` cannot check the
   * MAC (it lacks the key); the phone does.
   */
  serverSeen?: ServerSeenEntry[];
}

export interface ServerSeenEntry {
  stkPubHex: string;
  macHex: string;
  at: number;
}

export interface ProvisionStatusStorage {
  /**
   * Upsert the row keyed by `serial`: set the latest phase/detail/
   * updated_at AND append `{phase, detail, ts}` to the history. A first
   * report for an unseen serial inserts the row with a one-element
   * history; subsequent reports update the latest fields and grow the
   * history.
   */
  putProvisionStatus(
    serial: string,
    entry: { serverDomain?: string; phase: string; detail?: string; ts: number },
  ): Promise<void>;
  /** Read the full record (latest fields + history), or null when absent. */
  getProvisionStatus(serial: string): Promise<ProvisionStatusRecord | null>;
  /** Keep one Studio report beside the order's status (the newest `max`, a repeat replaces itself). False when the order has no status yet. */
  addServerSeen(serial: string, entry: ServerSeenEntry, max: number): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Audit events (account-level: disconnect, replace, wipe, etc.)
// ──────────────────────────────────────────────────────────────────────

/** Controlled vocabulary surfaced verbatim to the client UI. */
export type AuditEventKind =
  | "device-disconnected"
  | "device-replaced"        // IRK rotation (Replace device)
  | "device-added"           // new push-token registered
  // A device registered itself with the account key alone (a key-file sign-in or cloud recovery's instant path:
  // POST /api/users/:u/device-grants, account-key signed, for a device id `.com` never held). The other devices
  // get a content-free `device-signed-in` push.
  | "device-signed-in"
  | "wipe-restart"           // v1.1 — full UMK + passkey rotation
  | "recovery-set-up"
  | "recovery-rotated"
  | "recovery-totp-on"       // an admin turned on the code check on the cloud-recovery download
  | "recovery-totp-off"      // an admin turned it off
  | "app-renamed"            // V2 — voi.ci-aware Replace stem
  | "voici-name-set"         // a service got (or swapped) its custom voi.ci name
  | "voici-name-cleared"      // the owner went back to the random code
  | "voici-name-released"     // a custom name was released (idle 60 days, or the account went)
  | "voici-name-warning"      // a custom name will be released unless a server runs the app (detail: name|releasesAt)
  | "server-created"         // a box registered to the account for the first time
  | "server-online"          // a box reported live (cert serving) for the first time
  | "server-migration-started"     // owner started moving a server to a new machine / VM
  | "server-migration-taken-over"  // the new box took over the name; the old one is retired
  | "server-migration-aborted"     // the owner cancelled before take-over
  // Plan A — demo-user lifecycle (docs/sample-users.md §13). Stored
  // under the demo username so the regular /api/users/:u/audit feed
  // surfaces them; never emitted for non-demo accounts.
  | "demo-user-created"
  | "demo-user-deleted"
  | "demo-user-cancelled"
  | "demo-vps-provisioned"
  | "demo-vps-destroyed"
  | "demo-vps-idle-reaped"
  | "demo-connect-attempt-rate-limited"
  | "demo-vps-stuck"
  // Plan B Phase 5 — v1.2 security cascade audit kinds. The first
  // four track the multi-device toggle; recovery-code-consumed
  // logs single-use recovery-code spend; quarantine-blocked-revoke
  // flags a freshly-admitted-quarantined device trying to kick
  // siblings; totp-failed-rate marks the >5-in-15min failure burst
  // that also fires a push to all the user's trusted devices.
  | "totp-enrolled"
  | "totp-disabled"
  | "account-type-changed-single-to-multi"
  | "account-type-changed-multi-to-single"
  | "recovery-code-consumed"
  | "quarantine-blocked-revoke"
  | "totp-failed-rate"
  // #52 follow-up — single-device re-pair hardening. The first marked
  // a grace-only recovery initiate on an account with NO enrolled
  // second factor. That initiate is now REFUSED outright (recovery is
  // credential-only), so the kind is retained for historical rows and
  // is no longer emitted; `re-pair-refused-no-credential` records the
  // refusal instead. `re-pair-expired` marks a stale pending re-pair
  // swept because its completion window (RE_PAIR_COMPLETE_WINDOW_MS
  // past completes_at) elapsed without a /complete.
  | "re-pair-initiated-no-credential"
  | "re-pair-refused-no-credential"
  // Every accepted recovery initiate, with the credential it was
  // authorized by (`recovery_method`). The owner's Activity feed is
  // where a recovery they did not start becomes visible to them.
  | "re-pair-initiated"
  | "re-pair-expired"
  | "re-pair-vetoed"
  // P13 — IRK-signed user-initiated server revocation
  // (POST /api/server-registry/revoke). Reason ∈ {lost, stolen,
  // decommissioned}. Cascades through every active boot-unlock lease
  // on the server so the box bricks on the next reboot.
  | "server-revoked"
  // POST /api/server-registry/unrevoke — the owner undid a lost/stolen/
  // decommissioned revoke; the same box may connect and unlock again.
  | "server-unrevoked"
  // Account deletion / username reclaim
  // (docs/account-deletion-and-name-reclaim.md). `account-deleted` logs
  // the owner-IRK last-device self-delete (the username row is hard-
  // deleted right after). `servers-self-delete-issued` logs the opt-in
  // content-wipe order being recorded/forwarded to the account's boxes
  // (only ever bundled with account-deleted — §5 invariant).
  // `username-reclaimed` logs the admin-gated reclaim of a ≥90-day-
  // inactive name.
  | "account-deleted"
  | "servers-self-delete-issued"
  | "username-reclaimed"
  // Paid name change / dibs claim (docs/naming-recovery-and-name-change.md §5):
  // the account moved to a new name; detail names old → new.
  | "account-renamed"
  // Transfer-a-box (docs/account-deletion-and-name-reclaim.md §4) — a
  // cross-account ownership handoff. `server-transfer-offered` logs the
  // giver depositing the one-time offer; `server-transfer-claimed` logs
  // the acquirer claiming it + the namespace migration (logged on BOTH the
  // giver's and the acquirer's account feed).
  | "server-transfer-offered"
  | "server-transfer-claimed"
  // CT monitoring (server-side, defense-in-depth). Logged for EVERY
  // CT-observed cert under the user's names that isn't accounted for
  // by a daemon-reported baseline cert. When a baseline exists and the
  // observed cert is newer than the baseline, this row is ALSO paired
  // with an owner push — a possible rogue / mis-issued certificate.
  | "ct-unexpected-cert"
  // Who can invite (docs/service-access-gating.md): a non-admin device of the
  // account invited someone to an app (at Member). Content-free: no app,
  // person or device name.
  | "invite-created"
  // The account's master key was changed by an admin device: the lane moved one epoch; removed and
  // not-kept devices were revoked in the same step. Content-free (no device names).
  | "account-key-rotated"
  // An admin-key recovery after the device holding the admin root was lost (docs/account-key-rotation.md):
  // asked, vetoed by an admin, cancelled by the asker, the escrowed root released after the wait.
  | "admin-key-recovery-started"
  | "admin-key-recovery-vetoed"
  | "admin-key-recovery-cancelled"
  | "admin-key-recovery-released";

/**
 * Plan B Phase 5 — recovery-method tag stored next to a re-pair
 * audit row so the Activity feed can render "Recovered via TOTP" /
 * "Recovered via recovery code" / "Recovered without 2FA". Mirrors
 * the `RePairInitiate.totpProof.method` discriminator.
 */
export type AuditRecoveryMethod =
  | "totp"
  | "recovery-code"
  /** Cloud-recovery passphrase + passkey, proved via the gated wrapped-UMK fetch. */
  | "recovery-credential"
  /** A signature by the account's registered IRK (key-file / device-pair route). */
  | "registered-key"
  | "none";

export interface AuditEventRecord {
  seq: number;
  username: string;
  eventKind: AuditEventKind;
  /** Short free-form description rendered next to the icon. */
  detail: string;
  /** Token-prefix of the device involved (empty when not device-scoped). */
  devicePrefix: string;
  postedAt: number;
  /**
   * Plan B Phase 5 — snapshot of `usernames.account_type` AT THE
   * TIME the event was recorded. Stored on the row because the
   * type can change later (totp-disabled flips `multi` → `single`
   * but the row must remember the user was multi-device when the
   * disable fired). Absent on pre-v1.2 rows.
   */
  accountTypeAtEvent?: AccountType;
  /**
   * Plan B Phase 5 — set when the row reflects a device admission
   * event that landed under a quarantine window (most commonly the
   * `device-added` row that lands during a re-pair completion).
   * Wall-clock ms; absent / undefined otherwise.
   */
  quarantineUntil?: number;
  /**
   * Plan B Phase 5 — set on re-pair completion / recovery-code
   * consumption rows so the UI can render the method used.
   */
  recoveryMethod?: AuditRecoveryMethod;
}

export interface AuditEventStorage {
  /** Insert one audit event. `seq` is assigned by the storage layer
   *  and returned so callers can surface it to the user immediately. */
  append(rec: Omit<AuditEventRecord, "seq">): Promise<AuditEventRecord>;
  /** List the last N events for a user, descending by seq. `sinceSeq`
   *  is exclusive lower bound; pass 0 to read from the start. */
  list(username: string, sinceSeq: number, limit: number): Promise<AuditEventRecord[]>;
}

export interface RoutingStorage {
  /** Register a fresh RCK for a subdomain. Errors if the subdomain is taken
   *  by a different RCK; idempotent for the same RCK pubkey. */
  register(rec: RoutingRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(subdomain: string): Promise<RoutingRecord | undefined>;
  /**
   * Swap the RCK of a record that no box has activated yet, in ONE atomic
   * step: only when the record belongs to `username`, still has an empty
   * routing target and a different RCK. Returns false (and changes nothing)
   * otherwise, e.g. when a box set the target between the caller's read and
   * this write. Never a read-then-release: that could delete a target set in
   * between.
   */
  replaceUnactivatedRck(
    subdomain: string,
    username: string,
    newRckPubKeyHex: string,
    at: number,
  ): Promise<boolean>;
  setTarget(
    subdomain: string,
    newTargetHex: string,
    nonce: string,
    at: number,
  ): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Release the routing record for `subdomain` so the leftmost `<server>`
   * label is free to be claimed again (a fresh RCK can `register()` it).
   * This is what actually un-loses a name after a failed install — the
   * RCK record is the thing `register()` refuses to overwrite with a
   * different key. Idempotent: deleting an absent record is success
   * (`{ ok: true }`). Returns `{ ok: true }` when the record was removed
   * or already gone.
   */
  release(subdomain: string): Promise<{ ok: true } | { ok: false; reason: string }>;
}

export interface SealedLuksKeyRecord {
  serverDomain: string;
  /** The keyslot generation the box's manifest names (§31.2 R2). */
  keyslotGen: number;
  /** `keyId(0x0002, stk)` of the server (pq-suites.md §26.4). */
  serverId: string;
  accountId: string;
  umkEpoch: number;
  /** The `flagship/disk-backup/v3` wire (§31.2), as the server sent it. */
  wireJson: string;
  /** The box-signed `flagship/disk-backup-manifest/v1` (§31.2 R2) for that copy. */
  manifestJson: string;
  storedAt: number;
}

/** keyd's newest verified `flagship/disk-keyslot/v1` report for a server (§31.2 R2 evidence). */
export interface DiskKeyslotRecord {
  serverDomain: string;
  keyslotGen: number;
  reportJson: string;
  reportedAt: number;
}

/** Why a copy was not kept: an older generation than one on file, or an older umkEpoch within the same generation. */
export type PutSealedOutcome = "kept" | "older-generation" | "older-epoch";

/** The disk-key backups `.com` keeps per server (pq-suites.md §31.2, D1 0190 `disk_backups`, `disk_keyslots`). */
export interface LuksKeyStorage {
  /** Keeps the copy for its generation and drops every generation older than the previous one. */
  putSealed(rec: SealedLuksKeyRecord): Promise<PutSealedOutcome>;
  /** The copies on file, newest generation first (at most two). */
  listSealed(serverDomain: string): Promise<SealedLuksKeyRecord[]>;
  /** Drops every copy and the keyslot report (server release, revoke, account deletion). Idempotent. */
  deleteSealed(serverDomain: string): Promise<void>;
  /** Keeps a keyslot report unless one with a higher generation is on file. */
  putKeyslot(rec: DiskKeyslotRecord): Promise<void>;
  getKeyslot(serverDomain: string): Promise<DiskKeyslotRecord | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Webapp cloud-shard recovery records (WebAuthn PRF)
// ──────────────────────────────────────────────────────────────────────

export interface WebauthnRecoveryRecord {
  username: string;
  credentialIdHex: string;
  /** Opaque AES-GCM ciphertext (base64). `.com` cannot decrypt — only the user's passkey can. */
  wrappedUmkB64: string;
  /**
   * Per-user-cert (#28): the ACME ACCOUNT key, escrowed as opaque ciphertext
   * (base64) wrapped to the SAME recovery credential as the UMK. The account
   * key is admin-held (not UMK-derived), so losing every admin device would
   * otherwise brick cert issuance forever — escrowing it here makes it
   * recoverable independently of any surviving device. `.com` only ever sees
   * ciphertext. Optional + backward-compatible: legacy rows / accounts
   * without a minted account key leave it unset.
   */
  wrappedAcmeAccountKeyB64?: string;
  /**
   * Slice D (D-3, docs/device-admin-tier-spec.md §5.3): the ADMIN MASTER ROOT,
   * escrowed as opaque ciphertext (base64) wrapped to the SAME recovery
   * credential as the UMK. The admin root is admin-held (NOT UMK-derived), so
   * losing every admin device would otherwise make admin authority
   * unrecoverable — escrowing it here lets credential recovery unwrap the old
   * root, mint a new one, and sign the rotation proof boxes re-pin on. `.com`
   * only ever sees ciphertext. Optional + backward-compatible: legacy rows /
   * accounts without an admin root leave it unset.
   */
  wrappedAdminRootB64?: string;
  irkPubHex: string;
  /**
   * N03 — the signed v2 envelope this row was written under. Absent on a v1 (legacy) row, whose
   * escrow fields carry no signature. `signedClaimJson` is the claim exactly as signed.
   */
  signed?: {
    digestHex: string;
    generation: number;
    signedClaimJson: string;
    signatureHex: string;
  };
  /**
   * SEC-REPAIR-001 — the recovery passkey's public key (its COSE_Key, hex) and COSE algorithm,
   * read from the attestation object at enrolment. `.com` requires a passkey assertion over its
   * own challenge before releasing the ciphertext. Absent only on rows enrolled before the check,
   * which are never released (0.5: "set up cloud recovery again").
   */
  passkey?: { coseHex: string; alg: number };
  createdAt: number;
  updatedAt: number;
}

export interface WebauthnRecoveryStorage {
  /** Insert or replace. Caller has already verified the IRK signature. */
  upsert(rec: WebauthnRecoveryRecord): Promise<void>;
  /**
   * Compare-and-swap for signed v2 writes: store `rec` only if the row's chain link is still
   * `expectedPriorDigest` (`genesis` = no row, `legacy` = a row with no digest). False when
   * another writer got there first.
   */
  replaceIfDigest(rec: WebauthnRecoveryRecord, expectedPriorDigest: string): Promise<boolean>;
  /** Delete only if the row's chain link is still `expectedDigest` (`legacy` = no digest). */
  deleteIfDigest(username: string, expectedDigest: string): Promise<boolean>;
  /** Public read by username; ciphertext-only so disclosure is safe. */
  get(username: string): Promise<WebauthnRecoveryRecord | undefined>;
  /** Delete by username (kill switch — also requires sig verification at handler). */
  delete(username: string): Promise<boolean>;
  /**
   * Spend a recovery passkey challenge (its nonce, hex) once: true the first time, false ever after,
   * so a captured assertion cannot be replayed within the challenge's few minutes.
   */
  consumeChallenge(nonceHex: string, expiresAt: number, now: number): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Pending re-pair (recovery J.3 — IRK takeover after lost-UMK recovery)
// ──────────────────────────────────────────────────────────────────────

export interface PendingRePairRecord {
  username: string;
  newIrkPubHex: string;
  oldIrkPubHex: string;
  initiatedAt: number;
  /** Wall-clock ms after which `complete` will swap if no objection. */
  completesAt: number;
  /** Set when an objection is filed; blocks completion. */
  objectedAt?: number;
  /**
   * v1.2 — grace duration captured EXPLICITLY on the row in seconds.
   * Set to 3 days (259_200) for single-device accounts and 24h
   * (86_400) for multi-device. Stored on the row (rather than
   * recomputed from account_type at completion time) so a row that
   * crossed the migration boundary keeps its original grace even if
   * the account's type changes mid-flow. Defaults to 86_400 on legacy
   * rows.
   */
  graceSeconds?: number;
  /**
   * v1.2 — true iff the account was multi-device at initiation time,
   * meaning the RePairInitiate must include a valid TOTP or
   * recovery-code proof. Phase 2 rejects re-pair attempts that lack
   * the proof; this flag preserves the requirement on the row for
   * the eventual /complete step.
   */
  totpRequired?: boolean;
  /**
   * v1.2 — true once the TOTP/recovery proof has been verified for
   * this pending row. Belt-and-braces guard so /complete can refuse
   * to swap an unverified row even if the require-flag was set.
   */
  totpProofConsumed?: boolean;
  /**
   * v1.2 Phase 2 — bitfield tracking which scheduled push alerts
   * have ALREADY fired for this pending row. See migration
   * 0029_re_pair_alerts.sql for the bit layout. The scheduler MUST
   * treat a power-of-2 increment as the only legal mutation
   * (OR-in a single bit); repeated fires of the same offset are
   * no-ops (the bit's already set). Absent / 0 = nothing fired yet.
   *
   *   bit 0 = T+0       (fired on initiate)
   *   bit 1 = ~⅓-grace  (first intermediate objection reminder, single-device)
   *   bit 2 = ~⅔-grace  (second intermediate objection reminder, single-device)
   *   bit 3 = (reserved; retired 7d-only rung, kept for bitmap stability)
   *   bit 4 = urgent    (~1h before completesAt; both flows)
   *
   * The intermediate rungs are now FRACTIONS of the row's grace
   * window (the single-device grace shrank 7d→3d) rather than fixed
   * day offsets; the numeric bit values are unchanged. See
   * rePairAlerts.ts.
   */
  alertsFiredBitmap?: number;
  /**
   * The signatures the initiate carried, served to the account's boxes so
   * they can verify the re-pair themselves instead of trusting `.com`.
   * `oldIrkSignature` exists only for the registered-key routes.
   */
  proof?: { issuedAt: number; newIrkSignature: string; oldIrkSignature?: string };
  /** Set by the atomic claim that starts the key swap; a veto after this fails. */
  completingAt?: number;
  /** Admin key that vetoed the attempt; absent for a self-cancel. */
  vetoedByHex?: string;
  vetoSignatureHex?: string;
  /** Offline-alert threshold frozen at initiation (the wait is at least twice this). */
  offlineAlertMs?: number;
}

export interface PendingRePairStorage {
  /**
   * Initiate a re-pair. Returns ok=false if a pending row already
   * exists (caller should object the old one before re-initiating).
   */
  initiate(rec: PendingRePairRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(username: string): Promise<PendingRePairRecord | undefined>;
  /** Mark the row as objected; no-op if no row exists. Returns whether the row existed. */
  object(username: string, at: number): Promise<boolean>;
  /**
   * An active admin's veto. Succeeds only while the row is neither objected nor
   * already claimed for completion; returns whether THIS call won.
   */
  veto(username: string, at: number, byHex: string, signatureHex: string): Promise<boolean>;
  /**
   * The one atomic step before the key swap. Succeeds only if no objection or
   * veto landed first; returns whether THIS call won.
   */
  claimCompletion(username: string, at: number): Promise<boolean>;
  /** Delete the row (called after `complete` succeeds). */
  delete(username: string): Promise<boolean>;
  /**
   * v1.2 Phase 2 — walk every non-objected pending row, capped at
   * `limit` (default 100). Used by the cron-driven alert scheduler
   * (`schedulePendingRePairAlerts`) so it can OR-in the next-due
   * bit on each row crossing a T+1d/T+3d/T+6d/T+7d threshold.
   * Returns rows in initiation-ascending order so the scheduler
   * processes the oldest pendings first.
   */
  listActive(limit?: number): Promise<PendingRePairRecord[]>;
  /**
   * v1.2 Phase 2 — OR a single new bit into `alerts_fired_bitmap`
   * for the given username. Returns the post-write bitmap so the
   * caller can confirm idempotency. No-op (returns the existing
   * value) if the bit was already set.
   */
  orInAlertsFiredBit(username: string, bit: number): Promise<number>;
  /**
   * Single use for an accepted initiate (security report F3): records `digestHex` (the
   * SHA-256 of the initiate's canonical bytes, or of a credential it spent) until
   * `expiresAt`. Returns false when it was already recorded. Rows past their expiry are
   * swept on each call. Table `re_pair_initiates_used` (migration 0161).
   */
  claimInitiate(digestHex: string, expiresAt: number, now: number): Promise<boolean>;
  /**
   * After an admin veto, refuse that new key until `until` (security report F3). Table
   * `re_pair_vetoed_keys` (migration 0161); a later veto of the same key moves `until`.
   */
  blockVetoedKey(username: string, newIrkPubHex: string, until: number): Promise<void>;
  /** When the veto block on this account's new key ends, if it is still in force at `now`. */
  vetoedKeyBlockedUntil(username: string, newIrkPubHex: string, now: number): Promise<number | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Auto-unlock leases
// ──────────────────────────────────────────────────────────────────────

/** Persisted shape mirrors the IRK-signed AutoUnlockLease envelope. */
export interface AutoUnlockLeaseRecord {
  serverDomain: string;
  leaseId: string;
  unlockKeyHex: string;
  multiUse: boolean;
  depositedAt: number;
  expiresAt: number;
}

export interface AutoUnlockLeaseStorage {
  /** Insert or replace a lease (keyed by serverDomain + leaseId). */
  put(rec: AutoUnlockLeaseRecord): Promise<void>;
  /**
   * Boot stage's /consume path. Returns the most-recently-deposited
   * non-expired lease for the server, deleting it iff it's one-shot
   * (multiUse=false). Multi-use leases are returned without delete
   * so subsequent boots reuse them until expiry. Expired rows are
   * cleaned up opportunistically when seen.
   */
  consume(serverDomain: string, now: number): Promise<AutoUnlockLeaseRecord | undefined>;
  /** Per-device kill switch. Returns true iff a row was actually deleted. */
  revoke(serverDomain: string, leaseId: string): Promise<boolean>;
  /** Snapshot of active (non-expired) leases for a server (UI listing). */
  list(serverDomain: string, now: number): Promise<AutoUnlockLeaseRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Secret mailbox (phone-as-unlock-endpoint RELAY model)
//
// docs/security-phone-as-unlock-endpoint.md §4 + §9. A per-user blind
// store-and-forward mailbox: the box POSTs an STK-signed SecretRequest;
// `.com` parks the pending row (keyed by the request's 32-byte nonce),
// fires a push, and serves it back to the phone; the phone POSTs a
// SealedSecretResponse (or signed RootEntitlement) which `.com` stores
// against the nonce and releases ONCE to the polling box. `.com` only
// ever holds ciphertext (the sealed response) and public-signed blobs
// (the request) — invariant I1. The request's `stkPubHex` was verified
// against the directory's bound STK at the handler boundary, so the
// phone seals only for the user-confirmed box (I2/I3).
// ──────────────────────────────────────────────────────────────────────

export type SecretMailboxPurpose =
  | "unlock-key"
  | "entitlement"
  | "pairing"
  | "entitlement-deposit"
  | "self-delete"
  | "swk"
  | "cgk"
  | "update"
  | "rekey";

/**
 * Deposit-on-unlock pairing — a phone-deposited, box-sealed blob carrying an
 * `add-paired-session` order so the box comes online ALREADY paired (no
 * separate "Pair this server" tap). Reuses the `secret_mailbox` table as a
 * dedicated `purpose:"pairing"` lane: the PHONE writes the row directly (no
 * box request first), the box does ONE public, domain-scoped, consume-once
 * read at startup. The blob is sealed FOR the box STK, so a public read leaks
 * nothing (mirrors the box-sealed-lease release posture). The sealed payload is
 * the `{request,signature}` envelope of an owner-IRK-signed `add-paired-session`
 * order — `.com` never sees the token (I1); the daemon unseals + verifies it.
 */
export interface PairingDepositRecord {
  /** Box FQDN the deposit is for. */
  serverDomain: string;
  /** Account that owns the box (the box's registered username). */
  username: string;
  /** 32-byte deposit nonce, hex — the row key the phone picks. */
  requestNonceHex: string;
  /** Box STK pubkey, hex — the seal recipient (the directory-bound STK). */
  stkPubHex: string;
  /** The sealed `add-paired-session` envelope, hex. NEVER plaintext (I1). */
  sealedHex: string;
  /** issuedAt from the phone's deposit (ms). */
  issuedAt: number;
  /** Row TTL — `.com` refuses to serve / GCs past this (ms). */
  expiresAt: number;
}

export interface SecretMailboxRecord {
  /** Box FQDN the request is for. */
  serverDomain: string;
  /** Account that owns the mailbox (the box's registered username). */
  username: string;
  /** 32-byte request nonce, hex — the row key. The phone binds its
   *  reply to this; the box re-derives the same nonce to fetch it. */
  requestNonceHex: string;
  /** Box STK pubkey, hex — the request was verified against this. */
  stkPubHex: string;
  purpose: SecretMailboxPurpose;
  /** issuedAt from the signed SecretRequest (ms). */
  requestIssuedAt: number;
  /** Box's STK signature over the canonical SecretRequest, hex. Stored
   *  so the phone can re-verify the request against the directory STK
   *  it independently looks up — `.com` is not the trust anchor. */
  requestSignatureHex: string;
  /**
   * Box-supplied display hint (ip/region/os) the app shows for the
   * "is this my box?" confirm. NOT signed and NOT the security
   * boundary — the user's visual confirm + the STK→directory binding
   * are. JSON object stringified; opaque to this layer. NULL when the
   * box sent none.
   */
  deviceInfoJson: string | null;
  /** When the box posted the request (ms). */
  postedAt: number;
  /** Row TTL — `.com` GCs / refuses to serve past this (ms). */
  expiresAt: number;
  /** Wall-clock ms of the last push fan-out for this row, or 0. */
  lastPushAt: number;
  /**
   * The phone's reply, sealed for `stkPubHex` (SealedSecretResponse.sealed)
   * OR — for the entitlement purpose — the phone-signed RootEntitlement
   * carrier JSON. Hex of the wire bytes. NULL until the phone replies.
   * NEVER plaintext (I1).
   */
  responseSealedHex: string | null;
  /** issuedAt from the phone's SealedSecretResponse (ms), or null. */
  responseIssuedAt: number | null;
  /** When the phone posted the reply (ms), or null. */
  respondedAt: number | null;
  /** Set when the box consumes the reply — single-use release. */
  consumedAt: number | null;
}

export interface SecretMailboxStorage {
  /**
   * Box posts a fresh request. Keyed by (serverDomain, requestNonceHex).
   * Returns `ok:false` with reason `'duplicate nonce'` when a row with
   * the same nonce already exists for the server (single-use nonce —
   * the box must mint a fresh nonce per request).
   */
  putRequest(rec: SecretMailboxRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Box-side fetch of one request by its nonce (for the response poll
   *  + freshness/expiry checks). */
  getRequest(serverDomain: string, requestNonceHex: string): Promise<SecretMailboxRecord | undefined>;
  /**
   * Phone-side mailbox listing: every pending (un-consumed, un-expired,
   * un-answered) request for the user's account. Sorted postedAt DESC.
   * Capped at `limit` (default 50).
   */
  listPendingForUser(username: string, now: number, limit?: number): Promise<SecretMailboxRecord[]>;
  /** Confirm a push fired for a row (writes lastPushAt). */
  touchLastPushAt(serverDomain: string, requestNonceHex: string, at: number): Promise<void>;
  /**
   * Extend a parked request's TTL. Called on every (re-)announce so a
   * heartbeat re-POST keeps a waiting box's row alive; when the box powers
   * off the heartbeats stop and the row lapses (the "box stopped" signal).
   * No-op when no matching row exists.
   */
  refreshExpiry(serverDomain: string, requestNonceHex: string, expiresAt: number): Promise<void>;
  /**
   * Phone stores its sealed reply against an existing request. Returns
   * `ok:false` with `'unknown request'` when no matching un-expired row
   * exists, or `'already answered'` when a reply is already on file
   * (replies are write-once — a second device can't overwrite). The
   * caller has already verified the phone owns the mailbox.
   */
  putResponse(
    serverDomain: string,
    requestNonceHex: string,
    responseSealedHex: string,
    responseIssuedAt: number,
    now: number,
  ): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box polls for + atomically consumes the reply. Returns the row iff a
   * reply is present, un-expired, and not yet consumed; marks it consumed
   * (single-use release — I1/I3). Returns undefined when no reply is
   * ready yet OR it was already consumed. Expired rows are GC'd when seen.
   */
  consumeResponse(serverDomain: string, requestNonceHex: string, now: number): Promise<SecretMailboxRecord | undefined>;
  /**
   * Deposit-on-unlock pairing — the PHONE writes a box-sealed pairing blob
   * directly (no box request first). Stored as a `purpose:"pairing"` row whose
   * response is the sealed blob, so it never surfaces in `listPendingForUser`
   * (that lane is for un-answered unlock requests). Keyed by (serverDomain,
   * requestNonceHex); a duplicate nonce returns `ok:false`. The caller has
   * already verified the phone owns the mailbox (IRK mailbox-auth).
   */
  putPairingDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box-side: atomically consume the freshest un-expired pairing deposit for
   * `serverDomain` (consume-once; mirrors the box-sealed-lease release). Public
   * read at the handler — the blob is sealed for the box STK, so disclosure is
   * harmless. Returns undefined when none is pending. Expired rows are GC'd.
   */
  consumePairingDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Entitlement deposit-on-unlock — the PHONE pre-deposits an IRK-signed
   * RootEntitlement carrier for the box's STK when it approves the first-boot
   * unlock, so the box claims it WITHOUT a separate "authorize to serve" tap.
   * Stored like a pairing deposit (a `purpose:"entitlement-deposit"` row whose
   * `sealedHex` holds the carrier), EXCEPT the blob is the PUBLIC, IRK-signed
   * entitlement — not an encrypted secret (it's what the box presents at HELLO),
   * so a public consume-once read is harmless. Caller has IRK-mailbox-auth'd.
   */
  putEntitlementDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Box first-boot: atomically consume the freshest un-expired entitlement
   *  deposit for `serverDomain` (consume-once), or undefined. Expired GC'd. */
  consumeEntitlementDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Account-death content-wipe deposit — `.com` writes the owner-IRK-signed
   * `servers-self-delete` order into a `purpose:"self-delete"` lane DURING the
   * last-device account-deletion bundle commit (before teardown), one row per
   * owned server, keyed by server domain. The box polls + consumes it on its
   * heartbeat cadence, owner-IRK-verifies it, then wipes its content. Like the
   * entitlement deposit the `sealedHex` carries a PUBLIC, IRK-signed order (not a
   * secret) — the box re-verifies under the owner IRK, so a public consume-once
   * read is harmless. Caller is `handleAccountDeletionBundle` (server-side write,
   * post the §5 bundle validation — there is no phone POST endpoint for it).
   */
  putSelfDeleteDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box-side: atomically consume the freshest un-expired self-delete deposit for
   * `serverDomain` (consume-once), or undefined. Expired rows GC'd. The consume
   * endpoint that wraps this is deliberately REVOKE-TOLERANT — the deletion
   * ceremony revokes the server during teardown, so a revoked-guard would make
   * the order undeliverable; it is safe because the order is owner-IRK-signed.
   */
  consumeSelfDeleteDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /** The newest unexpired self-delete order deposited for THIS box (its STK),
   *  WITHOUT consuming it: the order is public and owner-signed, and a box that
   *  comes back much later must still find it (a consume-once read could be
   *  burnt by anyone who asks first). */
  getSelfDeleteDeposit(serverDomain: string, stkPubHex: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Secret-free-recipe SWK delivery (docs/recipe-delivery-and-remote-install.md)
   * — the PHONE seals the box's Service Workload Key to the box's OWN identity
   * (generated at first boot) and IRK-signs the wrapper, then deposits it here so
   * the box claims it on boot and turns on its service platform with NO secret in
   * the recipe. Stored like a pairing deposit (a `purpose:"swk"` row whose
   * `sealedHex` holds the SWK-delivery carrier). UNLIKE the entitlement/self-delete
   * deposits, the carrier wraps a SEALED secret — `.com` holds ciphertext only
   * (I1/I3); the box unseals it with its identity key. Caller has IRK-mailbox-auth'd.
   */
  putSwkDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box first-boot: atomically consume the freshest un-expired SWK deposit for
   * `serverDomain` (consume-once), or undefined. Expired rows GC'd. Public read
   * at the handler — the carrier is SEALED for the box identity, so disclosure is
   * harmless (mirrors the pairing-deposit release posture).
   */
  consumeSwkDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Which deposit lanes hold something a box could collect right now, without
   * collecting it: the purposes among `pairing`, `entitlement-deposit`, `swk`, `cgk`,
   * `update` and `self-delete` that have a live, answered row for `serverDomain`
   * by the same rules their consume calls use (the self-delete order is read
   * without being consumed, so a consumed one still counts). It is the box
   * doorbell's answer to "is any poll worth making?" (docs/runbooks/workers-cpu-budget.md).
   */
  pendingDepositPurposes(serverDomain: string, now: number): Promise<string[]>;
  /**
   * Cloud Gossip Key (CGK) delivery (Phase 6) — the PHONE seals the per-cloud CGK
   * to the box's identity (generated at first boot) and IRK-signs the wrapper, then
   * deposits it here so the box claims it post-boot and turns on per-service
   * leadership gossip with NO secret in the recipe. Stored like the SWK deposit (a
   * `purpose:"cgk"` row whose `sealedHex` holds the CGK-delivery carrier). The
   * carrier wraps a SEALED secret — `.com` holds ciphertext only (I1/I3); the box
   * unseals it with its identity key. Caller has IRK-mailbox-auth'd.
   */
  putCgkDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box: atomically consume the freshest un-expired CGK deposit for `serverDomain`
   * (consume-once), or undefined. Expired rows GC'd. Public read at the handler —
   * the carrier is SEALED for the box identity, so disclosure is harmless.
   */
  consumeCgkDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Admin-authorized in-place server-update order delivery
   * (docs/server-update-mechanism.md) — the PHONE deposits an admin-signed
   * `UpdateOrder` (the PUBLIC envelope, not an encrypted secret — it carries only
   * `{serverDomain, targetCommit, fromCommit, nonce, issuedAt}` + signature) so a
   * box can fetch the order addressed to it and apply the blessed update. Stored
   * like a deposit in a `purpose:"update"` row whose `sealedHex` holds the order
   * carrier; the box re-verifies under the pinned admin master root (and confirms
   * maintainer endorsement of the commit), so a public consume-once read is
   * harmless. Caller has admin-gate-authorized + verified the order before storing.
   */
  putUpdateDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Box: atomically consume the freshest un-expired update-order deposit for
   * `serverDomain` (consume-once), or undefined. Expired rows GC'd. Public read at
   * the handler — the order is admin-signed, so a public consume-once read is
   * harmless; the box re-verifies under the pinned admin authority.
   */
  consumeUpdateDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
  /**
   * Re-keys after an account-key change (docs/account-key-rotation.md "Servers"): admin-root-signed
   * CGK/SWK re-keys sealed to the box, kept until the box comes back (a long TTL). A duplicate nonce
   * is the same re-key sent twice.
   */
  putRekeyDeposit(rec: PairingDepositRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Box: consume one waiting re-key, or undefined (the handler drains them all). */
  consumeRekeyDeposit(serverDomain: string, now: number): Promise<PairingDepositRecord | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Box-sealed auto-unlock leases (AutoUnlockLeaseV2 — relay model §7a)
//
// The unattended-reboot fallback under the rogue-operator invariants:
// the LUKS key is stored SEALED for the box's STK (never plaintext —
// I1), with the recipient `stkPub` PINNED by the user's IRK signature
// (I2). On reboot the box pulls the sealed blob + unseals it itself.
// `.com` holds ciphertext only and can withhold but never read/retarget
// (I3). Distinct from `AutoUnlockLeaseStorage` (the legacy PLAINTEXT
// path, kept as a deprecated fallback this wave).
// ──────────────────────────────────────────────────────────────────────

/** Persisted shape mirrors the IRK-signed AutoUnlockLeaseV2 envelope. */
export interface BoxSealedLeaseRecord {
  serverDomain: string;
  leaseId: string;
  /** The PINNED seal recipient — box STK pubkey, hex. */
  stkPubHex: string;
  /** The LUKS key sealed for `stkPubHex`, hex. NEVER plaintext (I1). */
  sealedKeyHex: string;
  /** issuedAt from the signed lease (ms). */
  issuedAt: number;
  expiresAt: number;
  /** Optional release cap; null ⇒ unbounded until expiresAt. */
  maxUses: number | null;
  /** Releases so far — incremented on each box consume. */
  usesConsumed: number;
  /** The IRK signature over the canonical AutoUnlockLeaseV2, hex.
   *  Released to the box so it can re-verify the lease against the
   *  user IRK independently of `.com`. */
  signatureHex: string;
  depositedAt: number;
}

export interface BoxSealedLeaseStorage {
  /** Insert or replace a lease (keyed by serverDomain + leaseId). */
  put(rec: BoxSealedLeaseRecord): Promise<void>;
  /**
   * Box reboot path: return the freshest non-expired, non-exhausted
   * lease for the server and increment its `usesConsumed`. Deletes the
   * row when the increment reaches `maxUses` (one-shot leases with
   * maxUses=1 are gone after the first release). The returned record
   * carries only the SEALED key (I1). Expired rows GC'd when seen.
   */
  release(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord | undefined>;
  /** Per-device kill switch. Returns true iff a row was actually deleted. */
  revoke(serverDomain: string, leaseId: string): Promise<boolean>;
  /** Snapshot of active (non-expired) leases for a server (UI listing). */
  list(serverDomain: string, now: number): Promise<BoxSealedLeaseRecord[]>;
  /** Delete every lease for a server (a lock). Returns how many went. */
  revokeAll(serverDomain: string): Promise<number>;
}

/**
 * A server's disk key sealed to a watch delegate's boot-only decryption key, attested by the account
 * key (packages/protocol/src/watchBootDelegate.ts). One per server and delegate key.
 */
export interface WatchBootKeyRecord {
  serverDomain: string;
  delegatePubHex: string;
  decryptPubHex: string;
  sealedKeyHex: string;
  keySha256Hex: string;
  issuedAt: number;
  expiresAt: number;
  signatureHex: string;
  depositedAt: number;
}

export interface WatchBootKeyStorage {
  /** Insert or replace the copy for (server, delegate). */
  put(rec: WatchBootKeyRecord): Promise<void>;
  /**
   * The copy for (server, delegate), if it has not expired. A suspended server releases nothing, and a
   * suspension record that cannot be read counts as suspended, as for BoxSealedLeaseStorage.release.
   */
  release(serverDomain: string, delegatePubHex: string, now: number): Promise<WatchBootKeyRecord | undefined>;
  /** Copies for a server, unexpired (for the owner's list). */
  list(serverDomain: string, now: number): Promise<WatchBootKeyRecord[]>;
  /** Delete the copy for one delegate (or all of the server's when omitted). Returns how many went. */
  revoke(serverDomain: string, delegatePubHex?: string): Promise<number>;
}

/**
 * The durable boot-suspension record (SEC-LOCK-001). `release` on
 * BoxSealedLeaseStorage consults it itself, so no route can hand out a lease
 * for a suspended server by forgetting a check.
 */
export interface BootSuspensionStorage {
  /** The record, or undefined when this server has never been suspended or resumed. */
  get(serverDomain: string): Promise<BootSuspensionState | undefined>;
  /**
   * Apply an already-verified order atomically (compare-and-swap on the
   * record's epoch, seq and suspended flag). Concurrent writers retry.
   */
  apply(order: BootSuspensionOrder, signatureHex: string, now: number): Promise<SuspensionOutcome>;
}

// ──────────────────────────────────────────────────────────────────────
// Server transfer-a-box (docs/account-deletion-and-name-reclaim.md §4)
//
// A cross-account ownership handoff brokered by `.com`. The GIVER's phone
// deposits a `ServerTransferOffer` (giver-IRK-signed, names the box + a
// one-time short-TTL nonce, NOT the acquirer) keyed by server domain — one
// live offer per box, a new offer replaces. The ACQUIRER's phone POSTs a
// `ServerTransferClaim` (acquirer-IRK-signed, binds their username + IRK
// pub to the offer's nonce). On a valid claim `.com` re-homes the box's
// namespace (servers + routing + DNS) to the acquirer, marks the offer
// claimed (one-time), and records the acquirer IRK so the GIVER's phone can
// discover it on its next poll and re-seal the LUKS disk key for the new
// owner (the box never holds the giver IRK, so the re-seal is a giver-phone
// step deposited via the existing box-sealed-lease lane).
// ──────────────────────────────────────────────────────────────────────

/**
 * A pending transfer offer + (once claimed) the acquirer's binding. One row
 * per `serverDomain`; a new offer REPLACES any prior unclaimed row for the
 * same box (the giver can re-issue). Once `claimedAt` is set the row is
 * one-time spent — a second claim is rejected.
 */
export interface ServerTransferRecord {
  /** Box FQDN the offer is for (the current canonical domain). */
  serverDomain: string;
  /** The giver-account username at offer time (the CURRENT owner). */
  giverUsername: string;
  /** 32-byte one-time nonce, hex — binds offer↔claim. */
  transferNonce: string;
  /** The giver's owner-IRK pubkey, hex — the offer was verified against this. */
  giverIrkPubHex: string;
  /** issuedAt from the signed offer (ms). */
  issuedAt: number;
  /** Absolute offer expiry (ms) — a captured QR is inert past this. */
  expiresAt: number;
  /** The giver's offer signature over the canonical bytes, hex. Stored so a
   *  re-verify is possible against the giver IRK independent of `.com`. */
  offerSignatureHex: string;
  /** Set when a valid claim lands — the offer is one-time spent after this. */
  claimedAt: number | null;
  /** Acquirer account name from the claim (null until claimed). */
  acquirerUsername: string | null;
  /** Acquirer owner-IRK pubkey, hex — ownership re-binds to this (null until
   *  claimed). The giver's phone reads this to re-seal the disk key. */
  acquirerIrkPubHex: string | null;
  /** issuedAt from the acquirer's claim (ms), or null. */
  claimIssuedAt: number | null;
  /** The acquirer's claim signature, hex, or null. */
  claimSignatureHex: string | null;
  /** Slice D §9.8 — the acquirer's ADMIN MASTER ROOT pubkey from the claim
   *  (claim canonical v2, signature-covered). "" when the acquirer account has
   *  no admin root; null until claimed (and on pre-0068 legacy claims). The
   *  giver's phone reads this back to build the admin-root handoff proof. */
  acquirerAdminRootPubHex: string | null;
  /** Slice D §9.8 — the GIVER-admin-root-signed `flagship/admin-root-transfer/v1`
   *  proof (old giver root → new acquirer root, bound to this box + nonce).
   *  Deposited by the giver's phone post-claim; the box re-verifies it against
   *  its PINNED root before re-pinning — `.com` relays but cannot forge. The
   *  giver/acquirer usernames + nonce live on the row itself; only the proof's
   *  root pair + issuedAt + signature need columns. Null until deposited. */
  adminHandoffOldRootHex: string | null;
  /** "" = the acquirer has no admin root (the box UNPINS); null until deposited. */
  adminHandoffNewRootHex: string | null;
  adminHandoffIssuedAt: number | null;
  adminHandoffSigHex: string | null;
  /** Layer B — the box's LUKS disk key, RE-SEALED to the ACQUIRER IRK by the
   *  giver's phone after the claim (the giver holds the giver IRK to unseal the
   *  current blob; the box never does). Hex of a `sealForEd25519Recipient` blob;
   *  `.com` is content-blind (only the acquirer's IRK can open it). Null until
   *  the giver completes the re-seal. Consume-once on the acquirer read. */
  diskKeyHandoffHex: string | null;
  /** When the giver deposited the re-sealed disk key (ms), or null. */
  diskKeyHandoffAt: number | null;
  /** v1-sec GAP 3 — the GIVER-owner-IRK-signed `flagship/server-rehome-auth/v1`
   *  re-home authorization (the LEGACY, no-admin-root path). `issuedAt` from the
   *  signed `RehomeAuthorization`; the signature covers (oldServerDomain,
   *  newServerDomain, acquirerIrkPub, issuedAt) — all reconstructible from this
   *  row. Deposited by the giver's phone post-claim; a box with no pinned admin
   *  root re-verifies it against its pinned owner IRK before re-homing (`.com`
   *  relays but cannot forge). Null until deposited. */
  rehomeAuthIssuedAt: number | null;
  rehomeAuthSigHex: string | null;
}

export interface ServerTransferStorage {
  /**
   * Giver deposits (or re-issues) an offer for a box. Keyed by serverDomain —
   * INSERT-OR-REPLACE: a new offer overwrites any prior unclaimed row for the
   * same box. The caller has already verified the offer signature under the
   * box's CURRENT owner IRK (offer-deposit is IRK mailbox-auth).
   */
  putOffer(rec: ServerTransferRecord): Promise<void>;
  /** Read the offer row for a box (claimed or not), or undefined when none
   *  or expired-and-unclaimed (an expired-but-claimed row is still returned
   *  so the giver's phone can complete the re-seal). */
  getOffer(serverDomain: string, now: number): Promise<ServerTransferRecord | undefined>;
  /**
   * Acquirer claim: atomically bind the acquirer to a LIVE (unexpired,
   * unclaimed) offer whose nonce matches. Returns the updated record on
   * success. Returns `ok:false` with a reason when the offer is absent
   * (`no offer`), expired (`expired`), already claimed (`already claimed`),
   * or the nonce doesn't match (`nonce mismatch`). One-time: a second claim
   * after success returns `already claimed`. The caller has already verified
   * the claim signature under the acquirer's REGISTERED IRK.
   */
  claim(
    serverDomain: string,
    transferNonce: string,
    acquirerUsername: string,
    acquirerIrkPubHex: string,
    acquirerAdminRootPubHex: string,
    claimIssuedAt: number,
    claimSignatureHex: string,
    now: number,
  ): Promise<{ ok: true; record: ServerTransferRecord } | { ok: false; reason: string }>;
  /** Slice D §9.8 — the giver's phone deposits the giver-admin-root-signed
   *  handoff proof on the CLAIMED transfer row. Idempotent — a re-deposit
   *  replaces. No-op (false) if there is no claimed row for the box. */
  putAdminHandoff(
    serverDomain: string,
    handoff: {
      oldRootHex: string;
      newRootHex: string;
      issuedAt: number;
      sigHex: string;
    },
  ): Promise<boolean>;
  /** Layer B — the giver's phone deposits the disk key re-sealed to the
   *  acquirer IRK on the CLAIMED transfer row. No-op (false) if there is no
   *  claimed row for the box. */
  putDiskKeyHandoff(
    serverDomain: string,
    diskKeyHandoffHex: string,
    now: number,
  ): Promise<boolean>;
  /** v1-sec GAP 3 — the giver's phone deposits the giver-owner-IRK-signed
   *  re-home authorization on the CLAIMED transfer row. Idempotent — a
   *  re-deposit replaces. No-op (false) if there is no claimed row for the box. */
  putRehomeAuth(
    serverDomain: string,
    auth: { issuedAt: number; sigHex: string },
  ): Promise<boolean>;
  /** Delete the offer row for a box (cleanup after a completed transfer). */
  remove(serverDomain: string): Promise<void>;
}

// ──────────────────────────────────────────────────────────────────────
// server_evictions — the graceful-decommission lane (migration 0063)
// (docs/server-replacement-graceful-decommission.md §8b).
//
// One row per RETIRED box instance, keyed by (podCanonical, retiredStkPubHex).
// Each row is the owner-IRK-signed decommission order for that retired
// instance. The SAME table serves three readers: the RETIRING box fetches its
// own order by its STK (to consume + wind down), the SUCCESSOR fetches the
// full chain (every retired instance for the FQDN, to hold the revoked set),
// and the hub derives its revoked-set from the chain. GC'd after both sides
// ack (the §9 epoch barrier is recorded but does not gate GC).
// ──────────────────────────────────────────────────────────────────────

/**
 * The owner-IRK-signed decommission order for one retired box instance under
 * a pod FQDN. The chain of these (every retired instance for a `podCanonical`)
 * is the revoked-set the successor + hub consult. One row per
 * (podCanonical, retiredStkPubHex) — re-issuing the same order upserts.
 */
export interface ServerEvictionRecord {
  podCanonical: string;          // FQDN, lowercased
  retiredStkPubHex: string;      // the retired instance STK pubkey, hex lowercased
  orderJson: string;             // JSON.stringify of the ServerDecommission order
  orderSignatureHex: string;     // owner-IRK signature over the order's canonical bytes
  issuedAt: number;
  oldAckedAt: number | null;     // retiring box confirmed it consumed the order
  newAckedAt: number | null;     // successor confirmed it holds the chain
  epochCompleteAt: number | null;// retiring box reported final-backup epoch complete (the §9 barrier)
}

export interface ServerEvictionStorage {
  recordEviction(rec: ServerEvictionRecord): Promise<void>;                 // upsert on (podCanonical, retiredStkPubHex)
  getEviction(podCanonical: string, retiredStkPubHex: string): Promise<ServerEvictionRecord | undefined>;
  listEvictions(podCanonical: string): Promise<ServerEvictionRecord[]>;     // the full chain, ordered by issuedAt asc
  markOldAcked(podCanonical: string, retiredStkPubHex: string, now: number): Promise<boolean>;
  markNewAcked(podCanonical: string, now: number): Promise<number>;          // marks all rows for the pod; returns count
  markEpochComplete(podCanonical: string, retiredStkPubHex: string, now: number): Promise<boolean>;
  gcEvictions(now: number, ttlMs: number): Promise<number>;                  // delete `keep` rows where newAckedAt IS NOT NULL AND newAckedAt <= now - ttlMs (wipe orders are kept); returns count
  /**
   * Server-migration abort: neutralize a deposited-but-not-yet-honored
   * eviction so an aborted migration's decommission order is never served to
   * (or re-served after) the old box — the old box stays authoritative.
   * Returns true iff a row was deleted.
   */
  deleteEviction(podCanonical: string, retiredStkPubHex: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Server migration — same owner, same <server>.<user> name, NEW hardware
// (docs/server-migration.md). One tracked session per migrating FQDN.
// ──────────────────────────────────────────────────────────────────────

/**
 * The migration session's phase cursor. Transitions (enforced by the
 * control-plane handlers, mirrored box-side):
 *   initiated   — admin order deposited; awaiting the new box
 *   provisioned — new box registered as a same-account pod + attached
 *   pre-seeded  — new box restored the latest peer-backup
 *   ready       — admin confirmed "ready to take over"
 *   freezing    — decommission (finalBackup) deposited for the old box
 *   taken-over  — new box restored the final delta + acked; directory rebound;
 *                 the POINT OF NO RETURN (abort is rejected from here on)
 *   aborted     — terminal escape; the old box stays authoritative
 * "done" is derived, not stored: taken-over + the eviction row's oldAckedAt.
 */
export type ServerMigrationPhase =
  | "initiated"
  | "provisioned"
  | "pre-seeded"
  | "ready"
  | "freezing"
  | "taken-over"
  | "aborted";

export interface ServerMigrationRecord {
  serverDomain: string;          // the migrating pod FQDN, lowercased
  username: string;              // owning account, lowercased
  oldStkPubHex: string;          // the current (old) instance STK, hex lowercased
  orderJson: string;             // JSON.stringify of the admin-signed ServerMigrationOrder
  orderSignatureHex: string;     // signature over the order's canonical bytes
  disposition: string;           // "keep" | "wipe-after-handoff" (validated at the handler)
  phase: ServerMigrationPhase;
  initiatedAt: number;
  newServerDomain: string | null; // the new box's provisional pod FQDN (attach)
  newStkPubHex: string | null;    // the new box's registered STK (attach)
  attachedAt: number | null;
  preSeededAt: number | null;
  readyAt: number | null;
  freezeAt: number | null;
  takenOverAt: number | null;
  abortedAt: number | null;
}

export interface ServerMigrationStorage {
  /** Upsert on serverDomain (the handler gates WHEN replacing is legal). */
  putSession(rec: ServerMigrationRecord): Promise<void>;
  getSession(serverDomain: string): Promise<ServerMigrationRecord | undefined>;
  /** Every session for the account (the new box's assignment lookup filters). */
  listForUser(username: string): Promise<ServerMigrationRecord[]>;
  /** Attach the new box: stamps newServerDomain/newStkPubHex/attachedAt + phase=provisioned. */
  attachNewBox(serverDomain: string, newServerDomain: string, newStkPubHex: string, at: number): Promise<boolean>;
  markPreSeeded(serverDomain: string, at: number): Promise<boolean>;   // phase=pre-seeded
  markReady(serverDomain: string, at: number): Promise<boolean>;       // phase=ready
  markFreeze(serverDomain: string, at: number): Promise<boolean>;      // phase=freezing
  markTakenOver(serverDomain: string, at: number): Promise<boolean>;   // phase=taken-over
  markAborted(serverDomain: string, at: number): Promise<boolean>;     // phase=aborted
}

/**
 * Slice D — one signed admin-master-root rotation proof
 * (docs/device-admin-tier-spec.md §5). The account's admin authority root
 * rotated `oldAdminRootPubHex → newAdminRootPubHex`; `signatureHex` is the
 * `flagship/admin-root-rotation/v1` Ed25519 signature by the OLD root over the
 * canonical bytes. Appended to a per-account served lane on a valid apply so a
 * box that was offline across several rotations can REPLAY the chain
 * (old→…→new), verifying each hop against its pinned anchor — never trusting
 * `.com`'s reported current root. `seq` is the 1-based position in that ordered
 * chain.
 */
export interface AdminRootRotationRecord {
  username: string;              // account, lowercased
  seq: number;                   // 1-based chain position (append order)
  oldAdminRootPubHex: string;    // the root replaced, hex lowercased
  newAdminRootPubHex: string;    // the root adopted, hex lowercased
  issuedAt: number;              // ms since epoch, from the signed proof
  signatureHex: string;          // OLD-root Ed25519 sig over canonical bytes, hex lowercased
  /** The hybrid companion (`{ signature, newRootBinding }`, pq-suites.md §20) as JSON, relayed to boxes unread. */
  pqJson?: string;
}

export interface AdminRootRotationStorage {
  /**
   * Append a rotation proof to the account's chain, assigning the next `seq`
   * (max existing + 1, or 1 for the first). Returns the assigned seq. The
   * caller is responsible for having verified the proof + swapped
   * `admin_root_pub_hex` first (the apply handler does both).
   */
  append(rec: Omit<AdminRootRotationRecord, "seq">): Promise<number>;
  /** The full ordered chain for an account (seq asc). Empty if none. */
  list(username: string): Promise<AdminRootRotationRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Account master-key rotation (migration 0164, docs/account-key-rotation.md)
// ──────────────────────────────────────────────────────────────────────

export interface AccountKeyRotationRecord {
  username: string;
  fromEpoch: number;
  toEpoch: number;
  /** SHA-256 of the hop's canonical bytes: its idempotency key. */
  rotationDigestHex: string;
  /** The admin root that signed the hop (places it on the lane after that root's own rotation). */
  adminRootPubHex: string;
  oldIrkPubHex: string;
  newIrkPubHex: string;
  /** `{ rotation, signatures, pq? }` exactly as accepted, relayed to boxes and devices unread. */
  hopJson: string;
  /** `[{ deviceId, devicePubHex }]`: the kept devices the hop's digest covers. */
  keptJson: string;
  appliedAt: number;
}

export interface UmkRotationDeliveryRecord {
  username: string;
  toEpoch: number;
  deviceId: string;
  devicePubHex: string;
  sealKind: "xwing" | "ed25519";
  sealedHex: string;
  /** The admin-root-signed `UmkRotationDelivery` fields as JSON. */
  deliveryJson: string;
  signatureHex: string;
  createdAt: number;
  expiresAt: number;
  ackedAt: number | null;
}

export interface DeviceReceiveKeyRecord {
  accountId: string;
  deviceId: string;
  devicePubHex: string;
  xwingPubHex: string;
  issuedAt: number;
  signatureHex: string;
  updatedAt: number;
}

/** What happens to the cloud-recovery record in the same step. */
export type AccountKeyRotationRecovery =
  | { kind: "replace"; record: WebauthnRecoveryRecord; expectedPriorDigest: string }
  | { kind: "delete"; expectedDigest: string }
  | { kind: "absent" };

/**
 * One rotation, applied all or nothing. The swap is a compare-and-set on the account's IRK, key epoch and
 * admin root; every other write is conditioned on it, and a precondition that no longer holds at commit
 * (the recovery record or a kept device changed) fails the whole step.
 *
 * `expectedPriorDigest` / `expectedDigest`: a record's digest, `legacy` (a row without one) or `genesis`
 * (no row).
 */
export interface AccountKeyRotationApply {
  rotation: AccountKeyRotationRecord;
  expectedAdminRootPubHex: string;
  newAidPubHex: string;
  /** Kept devices: every other active identity of the account is revoked, with its grants and push tokens. */
  kept: { deviceId: string; devicePubHex: string }[];
  /** Active membership-signed grants of kept devices are revoked; these replace them (and any grant of the same device). */
  newGrants: DeviceCapabilityGrantRecord[];
  recovery: AccountKeyRotationRecovery;
  /** The re-encrypted account profile, or null to drop the old one. Self profiles and directory key grants are dropped. */
  accountProfile: AccountProfileRecord | null;
  /** Re-encrypted managed profiles of kept devices; every other managed profile is dropped. */
  managedProfiles: DeviceManagedProfileRecord[];
  deliveries: UmkRotationDeliveryRecord[];
  audit: Omit<AuditEventRecord, "seq">;
  at: number;
}

export interface AccountKeyRotationStorage {
  /** Applies the rotation. `{ ok: false }` when the compare-and-set or a precondition failed (nothing changed). */
  apply(plan: AccountKeyRotationApply): Promise<{ ok: true } | { ok: false; reason: "conflict" }>;
  /** The account's hops, epoch ascending. */
  list(username: string): Promise<AccountKeyRotationRecord[]>;
  getByDigest(rotationDigestHex: string): Promise<AccountKeyRotationRecord | undefined>;
  /** Deliveries for this device not yet acknowledged and not expired, epoch ascending. */
  listPendingDeliveries(username: string, deviceId: string, now: number): Promise<UmkRotationDeliveryRecord[]>;
  /** Marks the device's deliveries up to `toEpoch` acknowledged. Returns how many changed. */
  ackDeliveries(username: string, deviceId: string, toEpoch: number, at: number): Promise<number>;
  putReceiveKey(rec: DeviceReceiveKeyRecord): Promise<void>;
  getReceiveKey(accountId: string, deviceId: string): Promise<DeviceReceiveKeyRecord | undefined>;
  listReceiveKeys(accountId: string): Promise<DeviceReceiveKeyRecord[]>;
  /**
   * Replaces an active device's key (device-key-rotate) while it is still `oldDevicePubHex`, marks it
   * `random`, drops its receive key (signed by the old key) and swaps its grant: `revokeGrantIds` are
   * revoked and `newGrant` stored, in one step. False when the device or its key changed.
   */
  rotateDeviceKey(args: {
    accountId: string;
    deviceId: string;
    oldDevicePubHex: string;
    newDevicePubHex: string;
    revokeGrantIds: string[];
    newGrant: DeviceCapabilityGrantRecord | null;
    at: number;
  }): Promise<boolean>;
}

export interface DaemonStatusRecord {
  serverDomain: string;
  certSha256: string | null;
  certValidUntil: number | null;
  certIssuer: string | null;
  /** JSON-encoded list of canonical FQDNs the daemon currently serves. */
  servicesServedJson: string;
  lastReported: number;
  /** Verbatim STK-signed report tuple as received (JSON object), relayed on
   *  /pods so clients re-verify the cert fingerprint without trusting .com.
   *  Null on rows that predate migration 0048. */
  reportJson?: string | null;
  /** Ed25519 signature (hex) over the report's canonical bytes
   *  (flagship/daemon-status/v1), by the box identity (STK) key. */
  signatureHex?: string | null;
}

/** Latest box-signed health report (migration 0084). */
export interface ServerHealthRecord {
  serverDomain: string;
  /** The verbatim signed report JSON. */
  reportJson: string;
  /** The report's own `at` (box clock, ms). */
  reportedAt: number;
  /** When `.com` accepted it (ms). */
  receivedAt: number;
}

export interface ServerHealthStorage {
  put(rec: ServerHealthRecord): Promise<void>;
  get(serverDomain: string): Promise<ServerHealthRecord | undefined>;
  /** Drop the server's report (server Delete, account Delete). Idempotent. */
  delete(serverDomain: string): Promise<void>;
}

export interface DaemonStatusStorage {
  put(rec: DaemonStatusRecord): Promise<void>;
  get(serverDomain: string): Promise<DaemonStatusRecord | undefined>;
  listForUser(username: string, serverFilter?: (sd: string) => boolean): Promise<DaemonStatusRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Service URL aliases (voi.ci-aware rename — migration 0019)
// ──────────────────────────────────────────────────────────────────────

/** Per (username, serviceId) override of the URL stem the service
 *  surfaces at. Absent row → fall back to the slug-creator derived
 *  default. The internal `serviceId` stays stable across renames;
 *  only the user-visible `displayLabel` changes. */
export interface UserServiceAliasRecord {
  username: string;
  serviceId: string;
  /** DNS-safe label. Validated by the handler before write. */
  displayLabel: string;
  createdAt: number;
  updatedAt: number;
}

export interface UserServiceAliasStorage {
  /** Insert or update — atomic. */
  upsert(rec: UserServiceAliasRecord): Promise<void>;
  get(username: string, serviceId: string): Promise<UserServiceAliasRecord | undefined>;
  /** Every alias for the user — drives the services-list BFF join. */
  listForUser(username: string): Promise<UserServiceAliasRecord[]>;
  /** Delete by composite key. Returns whether a row existed. */
  delete(username: string, serviceId: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// voi.ci codes and custom link names: rows of the names registry (migration 0127, names.ts)
// ──────────────────────────────────────────────────────────────────────

export interface VoiciLinkRecord {
  code: string;
  username: string;
  /** Optional — when present, deleting the service's links cascades here. */
  serviceId?: string;
  targetUrl: string;
  createdAt: number;
  /** Optional soft TTL. NULL on service-bound links; set on one-offs. */
  expiresAt?: number;
  /** Set when the code was retired (its service or account deleted): it answers 410 for good and is never minted again. */
  retiredAt?: number;
}

/** A custom name is live, or retired: it answers 410 and blocks its look-alikes for good (D7). */
export type VoiciNameState = "live" | "retired";
export type VoiciNameReleaseReason = "replaced" | "cleared" | "lapsed" | "deleted";

/** A custom voi.ci name (docs/named-links.md): a `link` row of the names registry. */
export interface VoiciNameRecord {
  /** The name itself (lower case, hyphens kept), as in the URL. */
  key: string;
  /** The same as `key` (kept for the apps' wire shape). */
  display: string;
  username: string;
  serviceId: string;
  state: VoiciNameState;
  setAt: number;
  /** Last time a server of the account was seen running the app. */
  lastActiveAt: number;
  /** How many of the two release warnings went out (0, 1 or 2). */
  warned: number;
  releasedAt?: number;
  releaseReason?: VoiciNameReleaseReason;
}

export interface VoiciNameChangeKind {
  op: "set" | "clear";
  counted: boolean;
}

export interface VoiciNameChange extends VoiciNameChangeKind {
  at: number;
}

export interface VoiciNameStorage {
  /** The live or retired name, by its exact name. */
  get(name: string): Promise<VoiciNameRecord | undefined>;
  /** The live name of a service, if it has one. */
  getLiveByService(username: string, serviceId: string): Promise<VoiciNameRecord | undefined>;
  listLive(username: string): Promise<VoiciNameRecord[]>;
  countLive(username: string): Promise<number>;
  /**
   * One INSERT into the registry: "taken" when anything blocks the name's safety key. With `maxLive`, the
   * INSERT itself also checks the account holds fewer live names than that on its other services ("limit"
   * otherwise), so parallel orders can't pass a stale count (security report F4, §6).
   */
  claim(rec: VoiciNameRecord, opts?: { maxLive?: number }): Promise<{ ok: true } | { ok: false; reason: "taken" | "limit" }>;
  /** Live → retired for the service's name. Undefined when it has none. Pass `key` (the name) when the
   *  service briefly holds two live names (a replace claims the new one first). */
  release(username: string, serviceId: string, reason: VoiciNameReleaseReason, at: number, key?: string): Promise<VoiciNameRecord | undefined>;
  /** Retire every live name of the account (account deleted). */
  releaseAllForUser(username: string, reason: VoiciNameReleaseReason, at: number): Promise<number>;
  /** A page of live names in key order, for the lapse job (offset wraps in the caller). */
  listLivePage(offset: number, limit: number): Promise<VoiciNameRecord[]>;
  countAllLive(): Promise<number>;
  markActive(key: string, at: number): Promise<void>;
  setWarned(key: string, warned: number): Promise<void>;
  /** Every set, replace or clear, for the limits; the order's nonce is single use. `kind` defaults to a counted set;
   *  a correction (`counted: false`) is skipped by the per-service limits. */
  recordChange(username: string, serviceId: string, at: number, nonce: string, kind?: VoiciNameChangeKind): Promise<void>;
  nonceUsed(nonce: string): Promise<boolean>;
  /** Counted changes of one service at or after `since`, oldest first (corrections left out). */
  changesForService(username: string, serviceId: string, since: number): Promise<number[]>;
  /** The service's latest change, correction or not. */
  lastChangeForService(username: string, serviceId: string): Promise<VoiciNameChange | undefined>;
  /** Times of the account's claims (sets, corrections included) at or after `since`, oldest first. */
  claimsForUser(username: string, since: number): Promise<number[]>;
  countChangesForUser(username: string, since: number): Promise<number>;
  pruneChanges(before: number): Promise<number>;
}

export interface VoiciLinkStorage {
  /** Claim a fresh code in the registry. A taken safety key returns ok=false so the
   *  caller can mint another code. */
  insert(rec: VoiciLinkRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Redirect-path lookup. */
  get(code: string): Promise<VoiciLinkRecord | undefined>;
  /** Look up the active service-bound short link for a (user, service)
   *  pair. At most ONE row should match — handleServiceRename
   *  cascade-deletes prior rows before minting the new one. Returns the
   *  most-recently created row when more than one is present
   *  (defensive); undefined if no service-bound short link has been
   *  minted. */
  getByService(username: string, serviceId: string): Promise<VoiciLinkRecord | undefined>;
  /** The service was deleted: keep the row so the code answers 410 and is
   *  never handed out again. Returns how many rows were retired. */
  retireByService(username: string, serviceId: string, at: number): Promise<number>;
  /** The account was deleted: retire every service-bound code it holds. */
  retireAllForUser(username: string, at: number): Promise<number>;
  /** Expired one-offs are retired (never deleted: a code is never reused, D7). */
  retireExpired(before: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// Migration ledger (OPS-2 — schema_version, migration 0049)
//
// A lightweight visibility tool for the manual `.com` migration path.
// The operator records the version id (a migration filename's leading
// token, e.g. "0049") as each file is applied; `GET /api/admin/
// schema-status` reads the recorded set back and diffs it against the
// repo's known migration set to surface prod D1 drift. NOT an
// auto-migrator — recording is out-of-band.
// ──────────────────────────────────────────────────────────────────────

export interface SchemaVersionRecord {
  /** Migration version id — the filename's leading token, e.g. "0049". */
  version: string;
  /** ms since epoch — when this version was recorded as applied. */
  appliedAt: number;
}

export interface SchemaVersionStorage {
  /**
   * Record `version` as applied at `at`. Idempotent: re-recording an
   * already-present version is a no-op (the original `appliedAt` is
   * preserved — the first stamp wins). Returns whether a NEW row was
   * inserted (true) vs. the version already being present (false).
   */
  record(version: string, at: number): Promise<boolean>;
  /** Every recorded version, ascending by version id. */
  list(): Promise<SchemaVersionRecord[]>;
  /** Has this version been recorded as applied? */
  has(version: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Random username suggestion — queue + escalating per-device throttle
// (docs/username-suggestion-queue.md)
// ──────────────────────────────────────────────────────────────────────

/**
 * A pool of pre-validated, available random usernames (grammar + not-claimed +
 * not a `.com` property), kept warm by the replenish cron. A suggestion POPS the
 * oldest — so a name handed out (and then refused) is gone, defeating the
 * reject-then-predict attack. Advisory only; the authoritative reservation is
 * still `handleUsernameClaim`.
 */
export interface SuggestionQueueStorage {
  /** Insert candidates, idempotent on `name`. Returns how many NEW rows added. */
  enqueue(names: string[], at: number): Promise<number>;
  /** Remove + return the oldest queued name (FIFO, name-tiebroken), or null. */
  popOldest(): Promise<string | null>;
  /** Current queue size. */
  count(): Promise<number>;
  /** Queued names in pop order (oldest first). For diagnostics/tests. */
  list(): Promise<string[]>;
}

export interface SuggestThrottleRecord {
  deviceKey: string;
  /** Suggests in the current window (drives the escalating cooldown). */
  count: number;
  windowStart: number;
  lastAt: number;
  /** ms-epoch before which the next suggest is refused. */
  nextAllowedAt: number;
}

/**
 * Per-device regenerate throttle. Dumb CRUD — the escalating-cooldown POLICY
 * lives in control-plane (`checkSuggestThrottle`). `device_key` is a
 * client-generated ephemeral id (NOT the account IRK; that doesn't exist yet at
 * the suggestion screen).
 */
export interface SuggestThrottleStorage {
  get(deviceKey: string): Promise<SuggestThrottleRecord | undefined>;
  upsert(rec: SuggestThrottleRecord): Promise<void>;
  /** Delete rows with `lastAt < olderThan`. Returns rows removed. */
  prune(olderThan: number): Promise<number>;
}

/**
 * The "recently-offered handles" roster (docs/username-suggestion-queue.md). A
 * username is claimable ONLY if the server recently SUGGESTED it — so the
 * generator (which vets not-claimed + not-`.com` before a name can be offered)
 * is the gatekeeper for what's claimable. One row per name handed out; consumed
 * on claim, pruned on expiry.
 */
export interface UsernameOfferStorage {
  /** Upsert that `name` was offered to `deviceKey` at `at`. */
  record(name: string, deviceKey: string, at: number): Promise<void>;
  /** True iff `name` has an offer with `offeredAt >= notBefore`. */
  isOffered(name: string, notBefore: number): Promise<boolean>;
  /** Delete the offer for `name` (on a successful claim). */
  consume(name: string): Promise<void>;
  /** Delete offers with `offeredAt < olderThan`. Returns rows removed. */
  prune(olderThan: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// Peer-backup manifests (server-migration Layer 0)
//
// One row per server — the SWK-sealed shard-placement manifest a fresh
// replacement box needs before it can restore (docs/server-migration.md
// invariant 4: the SWK is deterministic, so the new box re-derives it
// and opens the blob). `.com` holds ciphertext only (content-blind);
// the deposit was STK-verified at the handler boundary. Latest-wins by
// `generation` (monotonic, signed by the box) so a replayed older
// deposit can never roll the recovery root back. Reads are non-
// consuming: the manifest is a recovery ROOT — a restore that crashes
// mid-way must be able to fetch it again.
// ──────────────────────────────────────────────────────────────────────

export interface PeerBackupManifestRecord {
  serverDomain: string;
  username: string;
  /** Box-signed monotonic counter — put() rejects generation <= stored. */
  generation: number;
  updatedAt: number;
  /** Sealed manifest bytes, hex. NEVER plaintext (content-blind). */
  ciphertextHex: string;
  /** Seal GCM nonce, hex. */
  nonceHex: string;
}

export interface PeerBackupManifestStorage {
  /** Upsert, latest-wins by generation. `{ok:false}` on a stale generation. */
  put(rec: PeerBackupManifestRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(serverDomain: string): Promise<PeerBackupManifestRecord | undefined>;
  /** Account teardown / server delete. Returns true iff a row existed. */
  delete(serverDomain: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Name dibs (docs/naming-recovery-and-name-change.md §7). One row per
// (name, claimant). A claimant proves control of `<name>.com` by publishing a
// challenge bound to their IRK + the row's nonce; the FIRST verified claim on a
// name wins (at most one verified row per name — enforced by the store).
// ──────────────────────────────────────────────────────────────────────

export interface NameDibsClaimRecord {
  name: string;
  username: string;
  irkPubHex: string;
  nonce: string;
  createdAt: number;
  /** Starts recorded for this (name, claimant) — the per-row retry counter. */
  attempts: number;
  verifiedAt?: number;
  method?: "dns" | "http";
  /** Set once the verified claim was redeemed into an actual rename. */
  consumedAt?: number;
}

export interface NameDibsClaimStorage {
  /** Begin (or restart) a claim with a fresh nonce. A row that is already
   *  verified is left untouched and returned as-is. */
  start(rec: { name: string; username: string; irkPubHex: string; nonce: string; createdAt: number }): Promise<NameDibsClaimRecord>;
  get(name: string, username: string): Promise<NameDibsClaimRecord | undefined>;
  /** The verified claim on `name`, if any. */
  winner(name: string): Promise<NameDibsClaimRecord | undefined>;
  /** Mark (name, username) verified — fails with "taken" when another
   *  claimant already verified the name, "missing" when there's no row. */
  markVerified(name: string, username: string, method: "dns" | "http", at: number): Promise<{ ok: true } | { ok: false; reason: "taken" | "missing" }>;
  markConsumed(name: string, username: string, at: number): Promise<boolean>;
  /** Claim starts by `username` at or after `since` (rate limiting). */
  countStartsSince(username: string, since: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// Paid name change (migration 0094). The rename moves every account row from
// the old username to the new one in ONE transaction (see accountRename.ts for
// which columns move) and appends to the AID-keyed history.
// ──────────────────────────────────────────────────────────────────────

export interface NameChangeRecord {
  aidPubHex: string;
  oldUsername: string;
  newUsername: string;
  at: number;
  /** How long the names registry holds the old name (redirecting to the new one); 0 releases it at once. Default:
   *  `NAME_HOLD_MS` (30 days). Not stored in the history. */
  oldNameHoldMs?: number;
  /** The data apex the account's servers live under (`<server>.<account>.<apex>`), default `flagship.services`. The
   *  rename moves every server under it to the new name. Not stored. */
  serverApex?: string;
  /** The owner's signed order (`flagship/name-change/v1` fields, JSON) and its signature (128 hex), kept so a box
   *  can verify its move itself (migration 0168). Absent on renames from before it. */
  requestJson?: string;
  signatureHex?: string;
}

/**
 * What pays for a rename, committed in the rename's own batch (0.5 runbook §10, "the rename's payment"): either all
 * of it and the rename, or none of it. Nothing to put back after a crash between paying and renaming.
 */
export interface RenamePayment {
  /** Blind vouchers: their nullifiers go in under the supply ceiling (0175), every one or the batch aborts. */
  nullifiers?: { day: string; items: ReadonlyArray<{ nullifier: string; keyId: string }> };
  /** A name grant (nameGrant.ts): must still be unredeemed; its row is deleted, so nothing marks the account. */
  grantCodeHash?: string;
  /** A single-use name-change code (voucher.ts): redeemed by the new name, only while unredeemed and of this kind. */
  code?: { codeHash: string; kind: string };
  /** The operation and its reply (0177 `voucher_spend_ops`): a retry of `op` after a lost reply reads it. */
  op?: { op: string; forWhat: string; result: string };
}

/** Why a rename with a payment rolled back, when the payment was the reason. */
export type RenamePaymentFailure = "op-exists" | "voucher-spent" | "exhausted" | "grant-used" | "code-used" | "payment-unavailable";

export interface NameChangeStorage {
  /** Atomically move the account `oldUsername` → `newUsername` and record it.
   *  Fails (changing nothing) when the old account is gone or the new name was
   *  taken in the meantime. With `payment` (only when `paymentInBatch`), the payment commits in the same batch. */
  renameAccount(
    rec: NameChangeRecord,
    payment?: RenamePayment,
  ): Promise<{ ok: true } | { ok: false; reason: string; payment?: RenamePaymentFailure; spent?: string[] }>;
  /** True when `renameAccount` takes a `payment` into its own batch (D1). Without it the caller pays first and puts
   *  the payment back on a failed rename. */
  readonly paymentInBatch?: boolean;
  /** Renames by this account since `since` (rate limiting). */
  countSince(aidPubHex: string, since: number): Promise<number>;
  /** This account's renames, oldest first. */
  history(aidPubHex: string): Promise<NameChangeRecord[]>;
  /** Every rename away from `oldUsername` (any account that once held it), newest first. */
  fromName(oldUsername: string): Promise<NameChangeRecord[]>;
  /** The newest name of a server a rename moved away from `oldDomain` (migration 0169), or null. Callers look the
   *  name up as a server first: a server registered under it always wins. */
  serverRenamedTo?(oldDomain: string): Promise<string | null>;
}

export interface Storage {
  /** The one registry of voi.ci paths (names.ts, migration 0127). */
  names: NameRegistryStorage;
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
  /** Account master-key rotation: the lane of hops, deliveries, receive keys (migration 0164). */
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
  /** Admin-key recovery requests (migration 0166). */
  adminRootRecoveries: AdminRootRecoveryStorage;
  /** The admin's optional code check on the cloud-recovery download (migration 0183). */
  recoveryTotp: RecoveryTotpStorage;
  /** The owner's server order (docs/server-order.md). */
  serverOrders: ServerOrderStorage;
  serverBootKeys: ServerBootKeyStorage;
  /** Architecture v2: hybrid key bindings and assurance policy (migration 0111). */
  pqTrust: PqTrustStorage;
  /** voi.ci pages and Messages (migration 0123). */
  voici: VoiciStorage;
  /** How proxy boxes' setup calls arrived: private relay or direct fallback (docs/outbound-proxy.md). */
  relayHealth: RelayHealthStorage;
  /** Live sync's write lease, the crown (migration 0174). */
  syncCrowns: SyncCrownStorage;
  /** The outbound proxy's fallback lane: orders left for unreachable boxes, proxy-failing reports (migration 0155). */
  boxProxyLane: BoxProxyLaneStorage;
  /** Direct access orders, box address updates and the direct-name registry (migration 0133). */
  directAccess: DirectAccessStorage;
}

// ──────────────────────────────────────────────────────────────────────
// CT (Certificate Transparency) monitoring — alert dedup ledger
// ──────────────────────────────────────────────────────────────────────

/**
 * One row per (username, certSha256) that the server-side CT watcher has
 * already raised an OWNER PUSH for. Used purely for idempotency: the
 * scan never pushes twice for the same observed cert. (Audit rows live
 * in audit_events and are separately deduped by the scan against this
 * same ledger before append.)
 *
 * certSha256 is the normalized lowercase-hex, colon-free leaf-cert
 * sha256 (the comparison form the scan uses for both CT + baseline).
 */
export interface CtAlertRecord {
  username: string;
  certSha256: string;
  /** ms since epoch — when the alert first fired. */
  alertedAt: number;
}

export interface CtAlertStorage {
  /**
   * Atomically claim the (username, certSha256) alert slot. Returns
   * true exactly once (the first caller); subsequent calls for the same
   * pair return false. The scan only pushes + audit-logs when this
   * returns true, so a cert can never re-alert across cron ticks.
   */
  claimAlertSlot(username: string, certSha256: string, now: number): Promise<boolean>;
  /** Test/inspection: has this pair already been alerted? */
  has(username: string, certSha256: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Maintainer-trust exceptions (docs/maintainer-trust-enforcement.md)
// ──────────────────────────────────────────────────────────────────────

/**
 * One owner-signed TrustException, synced through `.com` so every box in
 * the fleet (and every owner device) sees the same per-cert override. The
 * row is keyed by (username, cert_hash): one acceptance per cert, fleet-
 * wide; a re-sync of the same cert replaces the row (last-writer; replay
 * is harmless by design). `.com` is an untrusted carrier — the envelope is
 * device-key-signed + cert-hash-scoped, verified against the IRK-anchored
 * device set by the consuming box.
 */
export interface TrustExceptionRecord {
  username: string;
  /** "control" | "relay" — kept loose at the storage layer. */
  certClass: string;
  /** sha256hex of the offending key. */
  certHash: string;
  grantedAt: number;
  grantedByDevicePub: string;
  /** The full signed TrustException envelope, JSON-serialized. */
  envelopeJson: string;
  storedAt: number;
}

export interface TrustExceptionStorage {
  /** Upsert by (username, certHash). Last write wins (replay-safe). */
  put(
    username: string,
    exc: {
      kind: string;
      certClass: string;
      certHash: string;
      grantedAt: number;
      grantedByDevicePub: string;
      signatures: { pubkey: string; sig: string }[];
    },
    now?: number,
  ): Promise<void>;
  /** All exceptions for a user, granted_at DESC. */
  listForUser(username: string): Promise<TrustExceptionRecord[]>;
  /** A single exception by (username, certHash), or undefined. */
  get(username: string, certHash: string): Promise<TrustExceptionRecord | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Service-access capability invites (docs/service-access-gating.md)
//
// A bearer-link invite that gates access to a pod-resident service to a
// specific person, binding (on first redeem) to the redeemer's STABLE
// account identity (AID = deriveAccountId(UMK)), NOT the rotatable IRK. The
// row is keyed by `inviteId` (= hash(AID_author)·hash(devicePub)·counter).
//
// `.com` stores ONLY:
//   - `secretHash` (SHA-256 of the link's 32-byte secret; the secret never
//     reaches `.com`),
//   - `encryptedBundle` (AEAD `{name, photo?}` under the author's UMK-derived
//     household key — `.com` holds no UMK, so it cannot read the name/photo),
//   - the stable AID pubkeys (author + bound friend) for attribution.
// The create envelope is IRK-signed by the author; redeem is AID-signed by
// the friend; revoke is IRK-signed by the author (verified at the handler).
// ──────────────────────────────────────────────────────────────────────

/** Invite approval tier (docs/service-access-gating.md v2 §Phase 3). */
export type ServiceInviteApprovalMode = "auto" | "manual";

export interface ServiceInviteRecord {
  /** hash(AID_author)·hash(devicePub_author)·counter — the row key + revoke key. */
  inviteId: string;
  /** Author's STABLE account identity (AID) pubkey, hex. */
  authorAID: string;
  /** The gated service — `<creator>-<slug>` or canonical FQDN. */
  serviceRef: string;
  /** Hex of the household-key-sealed `{name, photo?}` bundle (ciphertext only). */
  encryptedBundle: string;
  /** SHA-256 hex of the link secret (redeem lookup key; the secret is never stored). */
  secretHash: string;
  /** Friend's AID pubkey (hex), bound on FIRST redeem. NULL until redeemed. */
  boundAID: string | null;
  /** ms since epoch of the first redeem, or NULL. */
  boundAt: number | null;
  createdAt: number;
  /** ms since epoch when revoked, or NULL. A revoked invite denies access. */
  revokedAt: number | null;
  // ── v2 hardening (migration 0057; all backward-compatible) ──────────
  /**
   * The author's create-envelope signature, hex (IRK- OR AID-signed). v2
   * box-as-authority: released to the box on redeem so the box verifies the
   * owner's create ITSELF (demoting `.com` to a blind store). NULL on a v1
   * row created before the signature was persisted.
   */
  createSig: string | null;
  /**
   * The create envelope's signed `issuedAt` (epoch-ms) — distinct from
   * `createdAt` (`.com`'s receive time). Persisted so the box can reconstruct
   * the EXACT signed `CreateServiceInvite` to verify `createSig`. NULL on a v1
   * row (no signature stored).
   */
  createIssuedAt: number | null;
  /**
   * GROUP / multi-use cap: NULL ⇒ personal single-use (v1); 0 ⇒ unlimited;
   * N ⇒ at most N distinct AIDs may bind.
   */
  maxRedemptions: number | null;
  /** Optional invite expiry (epoch-ms); NULL ⇒ never. */
  expiresAt: number | null;
  /** Count of distinct AIDs bound (group accounting). 0 until first redeem. */
  redemptions: number;
  /** 'auto' (first-bind) | 'manual' (author-confirmed loop). Defaults 'auto'. */
  approvalMode: ServiceInviteApprovalMode;
  /**
   * Every AID bound to this invite (lower-hex), in bind order — `[boundAID]`
   * for a personal invite, the full set for a GROUP invite. Drives the
   * revoked-since list + the box-side group-prune. Empty until first bind.
   */
  boundAIDs: string[];
  /**
   * Who signed the create (migration 0100; docs/service-access-gating.md "Who
   * can invite"): `admin` (the admin root or an admin-granted device; on an
   * account with no admin root, the account key) or `member` (any device's
   * membership key, AID or IRK, on an admin-pinned account: its joins are
   * capped at Member by the box), or `co-manager` (a co-manager's per-share
   * member key, vouched for by the shared box's STK; docs "Co-manager
   * invites"). NULL on rows from before 0100.
   */
  creatorTier: ServiceInviteCreatorTier | null;
  /** The key the create verified under (hex): the only non-admin key that may revoke it. */
  creatorPubHex: string | null;
  /** The account device whose key signed the create (proven by the signature; never a name). */
  creatorDeviceId: string | null;
  /**
   * The signed revoke (migration 0102; docs/service-access-gating.md "Account
   * members"): the box prunes an invite's people only for a revoke it verifies
   * itself. NULL on rows revoked before 0102 or not revoked.
   */
  revokeSig: string | null;
  /** The revoke envelope's signed `issuedAt`. */
  revokeIssuedAt: number | null;
  /** The key the revoke verified under on `.com` (a hint for the box). */
  revokeSignerPubHex: string | null;
}

/** Which authority signed an invite's create. */
export type ServiceInviteCreatorTier = "admin" | "member" | "co-manager";

/** Result of a redeem attempt against `.com`. */
export type ServiceInviteRedeemResult =
  | {
      ok: true;
      /** True only when THIS redeem newly bound the AID; false on an idempotent re-redeem. */
      firstBind: boolean;
      record: ServiceInviteRecord;
    }
  | {
      ok: false;
      /**
       * "unknown secret" | "revoked" | "already bound" (different AID on a
       * single-use invite) | "max redemptions reached" | "expired".
       */
      reason: string;
    };

/** One revoked invite + its bound AIDs, for the box revocation poller. */
export interface RevokedInviteRecord {
  inviteId: string;
  serviceRef: string;
  /** Every AID that was bound (lower-hex) — the box prunes ALL of these. */
  boundAIDs: string[];
  revokedAt: number;
  /** The signed revoke, when `.com` kept one (migration 0102). */
  revokeSig: string | null;
  revokeIssuedAt: number | null;
  revokeSignerPubHex: string | null;
}

/** The signed revoke `.com` keeps beside a revocation. */
export interface ServiceInviteRevokeProof {
  signature: string;
  issuedAt: number;
  signerPubHex: string;
}

export interface ServiceInviteStorage {
  /**
   * Create an invite. Keyed by `inviteId`. Returns ok=false `'duplicate
   * inviteId'` if one already exists (the creating device must mint a fresh
   * monotonic counter / random id per invite). Idempotent on a byte-identical
   * re-create of the SAME inviteId (same author/service/secretHash). The v2
   * fields (createSig / maxRedemptions / expiresAt / approvalMode) are
   * optional — absent ⇒ the v1 defaults (no sig, single-use, never-expires,
   * auto-approve).
   */
  create(rec: {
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
  }): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Atomically redeem by `secretHash`, binding to `visitorAID`:
   *   - unknown secretHash                 → ok=false 'unknown secret'
   *   - revoked invite                     → ok=false 'revoked'
   *   - past expiresAt                     → ok=false 'expired'
   *   - personal invite, first redeem      → binds, ok+firstBind:true
   *   - personal, re-redeem SAME AID       → idempotent, ok+firstBind:false
   *   - personal, re-redeem DIFFERENT AID  → ok=false 'already bound'
   *   - GROUP (maxN), new AID under cap    → binds, ok+firstBind:true
   *   - GROUP, re-redeem an already-bound  → idempotent, ok+firstBind:false
   *   - GROUP, new AID over cap            → ok=false 'max redemptions reached'
   * The caller has already verified the friend's AID signature over the redeem.
   * `now` stamps the bind + is the expiry comparison point.
   */
  redeem(
    secretHash: string,
    visitorAID: string,
    now: number,
  ): Promise<ServiceInviteRedeemResult>;
  /**
   * Revoke by `inviteId`. Sets revokedAt (idempotent — re-revoke keeps the
   * first revokedAt). Returns whether a row existed. The caller has verified
   * the author's IRK/AID signature over the revoke.
   */
  revoke(inviteId: string, now: number, proof?: ServiceInviteRevokeProof): Promise<boolean>;
  /** A single invite by id, or undefined. */
  get(inviteId: string): Promise<ServiceInviteRecord | undefined>;
  /** Lookup by secretHash (redeem-path read), or undefined. */
  getBySecretHash(secretHash: string): Promise<ServiceInviteRecord | undefined>;
  /** Every invite an author created, createdAt DESC. */
  listForAuthor(authorAID: string): Promise<ServiceInviteRecord[]>;
  /**
   * v2 — every invite the author REVOKED strictly after `cursor` (epoch-ms),
   * with the AIDs that were bound to it, revokedAt ASC. The box polls this on
   * a heartbeat cadence and prunes the returned AIDs so a `.com` revoke is
   * SUFFICIENT (multi-box self-heals). Pass 0 to read from the start.
   */
  revokedSince(authorAID: string, cursor: number): Promise<RevokedInviteRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Entitlement revocation lists (N12c)
// ──────────────────────────────────────────────────────────────────────

export interface EntitlementRevocationListRecord {
  username: string;
  /** JSON array of revoked cert id hex strings. */
  certIdsJson: string;
  /** IRK signature over the canonical bytes of the list (for .services to verify). */
  irkSignatureHex: string;
  issuedAt: number;
  updatedAt: number;
}

export interface EntitlementRevocationStorage {
  /**
   * Replace the user's revocation list iff `issuedAt` is strictly
   * greater than the existing list's `issuedAt` (monotonic — older
   * lists can't un-revoke). Returns the stored record (either the
   * new one or the unchanged existing one).
   */
  putIfNewer(rec: EntitlementRevocationListRecord): Promise<{
    stored: EntitlementRevocationListRecord;
    accepted: boolean;
  }>;
  get(username: string): Promise<EntitlementRevocationListRecord | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Marketplace
// ──────────────────────────────────────────────────────────────────────

export interface MarketplaceListingRecord {
  creator: string;
  slug: string;
  name: string;
  tagline: string;
  descriptionMd: string;
  category: string;
  tagsCsv: string;
  canonicalUrl: string;
  manifestHashHex: string;
  /** The app's public manifest JSON (config, not a secret). Carried on the
   *  listing so an install client can fetch + verify it against
   *  `manifestHashHex` without a round-trip to the creator's pod. Empty
   *  string on legacy rows written before migration 0090. */
  manifestJson: string;
  screenshotKeysJson: string;       // JSON array of strings
  status: "listed" | "private" | "removed";
  /** Price in USD cents (#14). Absent/0 ⇒ free. Curated (admin-set) for now;
   *  developer self-serve pricing is #15. */
  priceUsdCents?: number;
  scanGrade?: "A" | "B" | "C" | "D" | "F";
  scanReportKey?: string;
  scanCompletedAt?: number;
  featuredUntil?: number;
  rankScore: number;
  installCount: number;
  publicDistribution: boolean;
  listedAt: number;
  updatedAt: number;
  irkSignatureHex: string;
  /** The listing's code bundle (docs/marketplace.md): SHA-256 of the stored bytes, the tree digest of its files, its
   *  length. Absent only on rows from before 0.5, which never opened. */
  bundleSha256Hex?: string;
  bundleTreeDigest?: string;
  bundleBytes?: number;
  /** Set by a takedown (admin, or the report threshold): the listing is gone from search and installs, and a
   *  republish cannot bring it back. Only an admin restore clears it. */
  takenDownAt?: number;
  takedownReason?: string;
}

export type MarketplaceReportReason = "malware" | "scam" | "illegal" | "abuse" | "copyright" | "other";

export interface MarketplaceReportRecord {
  reportId: string;
  creator: string;
  slug: string;
  bundleSha256Hex?: string;
  reason: MarketplaceReportReason;
  note: string;
  /** Keyed hash of the reporter's network, never the address. */
  reporterHash: string;
  createdAt: number;
  resolvedAt?: number;
  resolution?: "dismissed" | "taken-down";
}

export interface MarketplaceSearchQuery {
  text?: string;            // free-text search across name + tagline + tags
  category?: string;
  verifiedOnly?: boolean;
  limit?: number;           // default 30
  offset?: number;          // default 0
  sort?: "popular" | "newest" | "name";
}

export interface MarketplaceStorage {
  upsert(rec: MarketplaceListingRecord): Promise<void>;
  get(creator: string, slug: string): Promise<MarketplaceListingRecord | undefined>;
  search(q: MarketplaceSearchQuery): Promise<MarketplaceListingRecord[]>;
  remove(creator: string, slug: string): Promise<void>;
  recordInstall(creator: string, slug: string): Promise<void>;
  /** Set the listing's price in USD cents (#14; null/0 ⇒ free). Curated path —
   *  the creator's IRK-signed listing claim is unchanged (no canonical-bytes
   *  ripple). Returns false if the listing doesn't exist. */
  setPrice(creator: string, slug: string, priceUsdCents: number): Promise<boolean>;
  /**
   * Update scan_grade + scan_report_key + scan_completed_at on an existing listing, only while it still points at
   * `bundleSha256Hex` (the bundle the scanner graded). Returns false if no such listing.
   */
  setScanResult(
    creator: string,
    slug: string,
    grade: "A" | "B" | "C" | "D" | "F",
    reportKey: string,
    completedAt: number,
    bundleSha256Hex: string,
  ): Promise<boolean>;
  /**
   * Listings that need a (re)scan (#14 auto-trigger): status='listed'
   * AND (never scanned OR scanCompletedAt < `staleBeforeMs`). Powers
   * the authed scan-queue endpoint the nightly CI runner drains so a
   * listing never ships scan_grade=NULL indefinitely.
   */
  listNeedingScan(staleBeforeMs: number): Promise<MarketplaceListingRecord[]>;
  /** All of a creator's non-removed listings, newest first (the developer
   *  console's per-listing rollup: install counts + price + grade). */
  listByCreator(creator: string): Promise<MarketplaceListingRecord[]>;
  /** Take a listing down (`at` set) or restore it (`at` null). Returns false if the listing doesn't exist. */
  setTakedown(creator: string, slug: string, at: number | null, reason: string | null): Promise<boolean>;
  addReport(rec: MarketplaceReportRecord): Promise<void>;
  /** Distinct reporter networks with an open report on this listing's current bundle. */
  countOpenReporters(creator: string, slug: string, bundleSha256Hex: string | null): Promise<number>;
  /** Open reports, oldest first (or every report of one listing). */
  listReports(q: { creator?: string; slug?: string; openOnly?: boolean; limit?: number }): Promise<MarketplaceReportRecord[]>;
  /** Close every open report of a listing. */
  resolveReports(creator: string, slug: string, resolution: "dismissed" | "taken-down", at: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// Push tokens
// ──────────────────────────────────────────────────────────────────────

export interface PushTokenRecord {
  tokenId: string;                      // random 16-byte hex
  username: string;
  /** Immutable account-scoped identity owning this transport token. */
  deviceId: string;
  platform: "apns" | "fcm" | "webpush" | "unifiedpush";
  providerToken: string;                 // opaque
  pushX25519PubHex: string;
  registrationSignatureHex: string;
  registeredAt: number;
  lastSeenAt: number;
  /**
   * v1.2 — 14-day quarantine on the revoke-others power for a newly-
   * admitted device. Wall-clock ms; 0 means already-trusted. The
   * plan doc names this `paired_sessions.quarantine_until` but on
   * the .com side the per-device record IS push_tokens — see the
   * 0028 migration. Phase 2 wires the enforcement on
   * /api/users/:u/devices/:id/disconnect + /api/re-pair (revoke-
   * others endpoints reject when the calling token's
   * quarantine_until > now).
   */
  quarantineUntil?: number;
  /**
   * Phase 3b (cross-device QR pairing) — bitfield tracking which
   * scheduled "review your trusted devices" alerts have ALREADY
   * fired for this freshly-admitted (quarantined) device. Mirrors
   * `pending_re_pairs.alerts_fired_bitmap`: the scheduler OR-s in a
   * single power-of-2 bit per ladder rung, so a repeated tick past
   * the same offset is a no-op. Absent / 0 = nothing fired yet.
   *
   *   bit 0 = T+0   (admit)
   *   bit 1 = T+1d
   *   bit 2 = T+3d
   *   bit 3 = T+7d
   *   bit 4 = T+13d (last nudge before quarantine lifts at T+14d)
   *
   * Only meaningful while `quarantineUntil > now`; once the
   * quarantine lifts the scheduler stops walking the row.
   */
  quarantineAlertsFiredBitmap?: number;
}

export interface PushTokenStorage {
  put(rec: PushTokenRecord): Promise<void>;
  get(tokenId: string): Promise<PushTokenRecord | undefined>;
  listByUser(username: string): Promise<PushTokenRecord[]>;
  remove(tokenId: string): Promise<void>;
  touchLastSeen(tokenId: string, at: number): Promise<void>;
  /**
   * v1.2 Phase 2 — stamp `quarantine_until` on a freshly-admitted
   * device's row. Called by the re-pair completion handler (the
   * new IRK's first push_token, if any, gets `now + 14*86_400_000`)
   * and by the device-add path once that endpoint exists.
   * Returns true iff the row exists (false on unknown tokenId).
   * Idempotent — repeated calls with the same untilMs are no-ops.
   */
  setQuarantineUntil(tokenId: string, untilMs: number): Promise<boolean>;
  /**
   * Phase 3b — walk every push-token row still under quarantine
   * (`quarantine_until > now`), capped at `limit` (default 100).
   * Backed by `idx_push_tokens_quarantine`. Used by the cron-driven
   * `scheduleQuarantineAlerts` so it can OR-in the next-due
   * "review your trusted devices" bit on each device crossing a
   * T+0/T+1d/T+3d/T+7d/T+13d threshold. Returns rows in
   * registration-ascending order so the oldest admit fires first.
   */
  listQuarantined(now: number, limit?: number): Promise<PushTokenRecord[]>;
  /**
   * Phase 3b — OR a single new bit into `quarantine_alerts_fired_bitmap`
   * for the given push-token row. Returns the post-write bitmap so the
   * caller can confirm idempotency, or 0 if the row no longer exists.
   * No-op (returns the existing value) if the bit was already set.
   */
  orInQuarantineAlertBit(tokenId: string, bit: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// LLM-promo usage
// ──────────────────────────────────────────────────────────────────────

export interface LlmPromoUsageRecord {
  username: string;
  day: number;                            // floor(ms / 86_400_000)
  dailyCount: number;
  dailyInputTokens: number;
  dailyOutputTokens: number;
}

export interface LlmPromoLifetimeRecord {
  username: string;
  lifetimeCount: number;
  lifetimeInputTokens: number;
  lifetimeOutputTokens: number;
  /** Per-tier override; null fields fall back to defaults. */
  overrideJson?: string;
  updatedAt: number;
}

export interface LlmPromoStorage {
  getDaily(username: string, day: number): Promise<LlmPromoUsageRecord | undefined>;
  bumpDaily(username: string, day: number, inputTokens: number, outputTokens: number): Promise<LlmPromoUsageRecord>;
  getLifetime(username: string): Promise<LlmPromoLifetimeRecord | undefined>;
  bumpLifetime(username: string, inputTokens: number, outputTokens: number, now: number): Promise<LlmPromoLifetimeRecord>;
  /**
   * Record TRUE token usage reported by the in-house inference metering
   * shim (metering model (b)). Unlike `bumpDaily`/`bumpLifetime` this
   * adds only to the token columns and does NOT increment the call
   * counters — a usage report is not a new issuance. Adds to BOTH the
   * daily (for the given day) and lifetime token totals atomically.
   */
  recordMeteredUsage(
    username: string,
    day: number,
    inputTokens: number,
    outputTokens: number,
    now: number,
  ): Promise<void>;
}

// ──────────────────────────────────────────────────────────────────────
// Demo-account rolling LLM token ledger (#85)
// ──────────────────────────────────────────────────────────────────────

/**
 * Append-only grant log used to enforce a strict rolling-window token
 * ceiling for `is_demo` users (#85). One row per LLM-promo issue; the
 * Worker pessimistically logs the full per-issue grant (it never proxies
 * traffic, mirroring the llm_promo_usage philosophy). A genuine rolling
 * window (not a calendar day) so a demo account can't burst-reset at
 * midnight. Old rows are pruned on append so the table stays tiny.
 */
export interface DemoLlmLedgerRecord {
  username: string;
  grantedAt: number; // ms epoch
  tokens: number;
}

export interface DemoLlmLedgerStorage {
  /**
   * Record a grant of `tokens` at `grantedAt`, then drop this user's
   * entries strictly older than `pruneBefore` in the same write so the
   * ledger self-trims to the active window.
   */
  append(username: string, grantedAt: number, tokens: number, pruneBefore: number): Promise<void>;
  /** Sum of tokens granted to `username` at or after `sinceMs`. */
  sumSince(username: string, sinceMs: number): Promise<number>;
}

/**
 * One row per newly-registered server (N0d-2). The phone owns the
 * install *policy*; .com only records that, on a new registration, it
 * fanned a category-only push out to the user's device family so they
 * reconcile their server list. Keyed by server_domain because server
 * registration is one-shot (the auth-code is single-use) — the record
 * doubles as a fan-out idempotency guard and as operational
 * visibility (how many devices, when).
 */
export interface InstallPolicyFanoutRecord {
  serverDomain: string;
  username: string;
  registeredAt: number;
  /** number of the user's push tokens the notification fanned out to. */
  fanoutCount: number;
  notifiedAt: number;
}

export interface InstallPolicyFanoutStorage {
  /**
   * Insert the fan-out record iff none exists for `serverDomain`.
   * Returns true if it was inserted (first time — the caller should
   * notify), false if a record already existed (a retry — do NOT
   * re-notify the device family).
   */
  recordOnce(rec: InstallPolicyFanoutRecord): Promise<boolean>;
  get(serverDomain: string): Promise<InstallPolicyFanoutRecord | undefined>;
}

// ──────────────────────────────────────────────────────────────────────
// Tier subscriptions
// ──────────────────────────────────────────────────────────────────────

export type TierName = "free" | "hobby" | "maker";

export interface TierSubscriptionRecord {
  username: string;
  tier: TierName;
  stripeCustomerId?: string;
  stripeSubscriptionId?: string;
  currentPeriodEnd?: number;
  irkReceiptHex?: string;
  irkSignatureHex?: string;
  updatedAt: number;
}

export interface TierStorage {
  get(username: string): Promise<TierSubscriptionRecord | undefined>;
  put(rec: TierSubscriptionRecord): Promise<void>;
  /** Optional bulk get (metering batches): only usernames with a record. */
  getMany?(usernames: string[]): Promise<Map<string, TierSubscriptionRecord>>;
}

// ──────────────────────────────────────────────────────────────────────
// Metering core (migration 0069) — one counter per (account, resource, period);
// 0070 adds the batch ids that make relay reports idempotent
// ──────────────────────────────────────────────────────────────────────

/** The metering core's counter and store contract, from
 *  `@ibisllc/billing-metering` (billing/packages/metering). Account ids are
 *  lowercased usernames; resources are named in control-plane `meter.ts`.
 *  The D1 store is D1MeterStorage; InMemoryMeterStorage is the core's
 *  in-memory store. Standalone (constructed on demand like D1NonceStore),
 *  not part of the `Storage` aggregate. */
export type MeterCounterRecord = MeterCounter;
export type MeterStorage = MeterStore;
/** Idempotent relay batches (migration 0070 `meter_batches`). */
export type { MeterBatchEntry, MeterBatchResult };

// ──────────────────────────────────────────────────────────────────────
// Prepaid Pro vouchers (migration 0052) — feat/marketplace #9
// ──────────────────────────────────────────────────────────────────────

/** A bearer voucher: redeeming it grants `tier` for `durationDays`. We persist
 *  only the SHA-256 of the normalized code (`codeHash`). Single-use. */
/** What a voucher buys: a Pro tier (the original kind), or a single-use name
 *  change / dibs claim (migration 0093). */
/** `name-grant` / `name-grant-paid`: the owner set a name aside for a friend (control-plane nameGrant.ts); the second
 *  also pays for the rename. Bound to the name inside the code hash; deleted once used. */
export type VoucherKind = "tier" | "name-change" | "dibs-claim" | "name-grant" | "name-grant-paid";

export interface VoucherRecord {
  codeHash: string;
  /** Absent on rows written before 0093 ⇒ "tier". */
  kind?: VoucherKind;
  tier: TierName;
  durationDays: number;
  createdAt: number;
  redeemedAt?: number;
  redeemedBy?: string;
}

// ──────────────────────────────────────────────────────────────────────
// Stripe webhook idempotency (migration 0053) — feat/marketplace #11
// ──────────────────────────────────────────────────────────────────────

/** Standalone store (constructed on demand like D1VoucherStorage). The webhook
 *  CLAIMS an event id before granting; only the first claimer proceeds, so a
 *  Stripe redelivery never double-grants. */
export interface StripeEventStore {
  /** Atomically record `eventId` as processed. Returns true if THIS call
   *  claimed it (first delivery → proceed), false if it was already present
   *  (a redelivery → skip). */
  claim(eventId: string, eventType: string, now: number): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Paid-app purchase entitlements (migration 0054) — feat/marketplace #14
// ──────────────────────────────────────────────────────────────────────

/** Proof that `username` owns the paid app `<creator>/<slug>` — the
 *  install-entitlement primitive. One per (user, app). */
export interface AppPurchaseRecord {
  username: string;
  creator: string;
  slug: string;
  purchasedAt: number;
  /** "stripe" | "admin" | "voucher". */
  source: string;
  /** Opaque provenance ref (audit only). */
  ref?: string;
}

/** Standalone store (like VoucherStorage — not part of the `Storage`
 *  aggregate). */
export interface AppPurchaseStorage {
  /** Idempotently record a purchase. Returns true if THIS call created it,
   *  false if the (user, app) already owned it (re-grant / redelivery). */
  grant(rec: AppPurchaseRecord): Promise<boolean>;
  /** Does `username` own `<creator>/<slug>`? */
  has(username: string, creator: string, slug: string): Promise<boolean>;
  /** Every app `username` owns (the install-what-you-own list). */
  listForUser(username: string): Promise<AppPurchaseRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Developer payouts + revenue cut (migration 0091) — feat/marketplace #15
// ──────────────────────────────────────────────────────────────────────

/** One completed paid-app sale: the gross the buyer paid, the platform cut,
 *  and the net owed to the creator. The payout-ledger primitive the developer
 *  console reads. Written once per purchase, idempotently. */
export interface AppSaleRecord {
  /** Idempotency key: the Stripe event id, or `<source>:<creator>:<slug>:<buyer>`
   *  for an admin comp / voucher. A redelivery with the same key is a no-op. */
  saleKey: string;
  /** Composite listing id `<creator>--<slug>`. */
  listingId: string;
  creatorAccount: string;
  buyerAccount: string;
  grossCents: number;
  cutCents: number;
  netCents: number;
  /** ISO-4217-ish lowercase (e.g. "usd"). */
  currency: string;
  /** Audit provenance; absent for admin/voucher comps. */
  stripeEventId?: string;
  at: number;
}

/** Roll-up of a creator's sales (developer console totals). */
export interface AppSalesTotals {
  grossCents: number;
  cutCents: number;
  netCents: number;
  saleCount: number;
}

/** Standalone store (like AppPurchaseStorage — not part of the `Storage`
 *  aggregate). */
export interface AppSalesStorage {
  /** Idempotently record a sale. Returns true iff THIS call inserted it;
   *  false when `saleKey` already existed (redelivery / re-grant), so a
   *  sale is never double-counted. */
  record(rec: AppSaleRecord): Promise<boolean>;
  /** A creator's sales, newest first (the developer console ledger). */
  listForCreator(creatorAccount: string): Promise<AppSaleRecord[]>;
  /** Gross/cut/net + count rolled up for a creator. */
  totalsForCreator(creatorAccount: string): Promise<AppSalesTotals>;
}

/** Standalone store (like UsageStorage — not part of the `Storage` aggregate). */
export interface VoucherStorage {
  /** Insert a new voucher. Collision on code_hash → ok:false. */
  create(rec: VoucherRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(codeHash: string): Promise<VoucherRecord | undefined>;
  /** Atomically mark redeemed IFF not already redeemed. Returns true only when
   *  THIS call won the redemption (false ⇒ missing or already redeemed). */
  redeem(codeHash: string, username: string, now: number): Promise<boolean>;
  /** Undo a redemption made by `username` (the allocation it paid for failed).
   *  True only when that redemption existed and was reverted. */
  release(codeHash: string, username: string): Promise<boolean>;
  /** Remove the row (a used name grant leaves nothing that names the account). True when a row went. */
  delete(codeHash: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Custom (external) domain orders (#79A).
//
// One row per (serviceId, userId): a new attach request DESTRUCTIVELY
// replaces any prior (decided design — irreversible; doubles as the
// only "forget a custom domain" affordance). `lastChanged` drives the
// 300s server-side rate limit (the client mirrors a UX cooldown but
// the server is the backstop). `status` is `pending` until the
// out-of-band CNAME verifier (Phase 4) flips it to `active`/`failed`.

export interface CustomDomainOrderRecord {
  serviceId: string;
  /** username, lowercased. */
  userId: string;
  fqdn: string;
  status: "pending" | "active" | "failed";
  /**
   * The pod canonical that serves this fqdn, set by the Phase-4
   * verifier when it confirms the CNAME (status→active). Undefined
   * until then. `.services` cold-start (#87) reads fqdn→podCanonical
   * from the active rows that have it.
   */
  podCanonical?: string;
  /** ms — when the order was last (re)requested; the rate-limit clock. */
  lastChanged: number;
  failCount: number;
  createdAt: number;
  updatedAt: number;
  /** ms — when the verifier first found this active domain outside the account's plan; it keeps serving for the
   *  grace period from here, then is suspended. Undefined while the plan covers it. */
  lapsedAt?: number;
}

export interface CustomDomainOrderStorage {
  get(userId: string, serviceId: string): Promise<CustomDomainOrderRecord | undefined>;
  /** Destructive upsert: replaces any prior row for (serviceId,userId)
   *  wholesale and returns the stored row. */
  upsert(rec: CustomDomainOrderRecord): Promise<CustomDomainOrderRecord>;
  /** Phase-4 verifier transition (pending→active|failed). Bumps
   *  failCount when status='failed'. Returns false if no row /
   *  the fqdn no longer matches (a newer request superseded it). */
  setStatus(
    userId: string,
    serviceId: string,
    fqdn: string,
    status: CustomDomainOrderRecord["status"],
    at: number,
  ): Promise<boolean>;
  /** Phase-4 #82 re-verify sweep — every active order. */
  listActive(): Promise<CustomDomainOrderRecord[]>;
  /** Phase-4 verifier — every order in a given status (pending to
   *  verify, active to re-verify). */
  listByStatus(
    status: CustomDomainOrderRecord["status"],
  ): Promise<CustomDomainOrderRecord[]>;
}

// ──────────────────────────────────────────────────────────────────────
// Demo users (Plan A — sample-user / on-connect Hetzner provisioning)
// ──────────────────────────────────────────────────────────────────────

/** Server lifecycle state — see docs/sample-users.md §4. */
export type DemoUserState =
  | "initializing"
  | "provisioning"
  | "ready"
  | "failed"
  | "cleanup-only"
  | "idle-pending-teardown";

export interface DemoUserRecord {
  /** Lowercased; PRIMARY KEY in D1. */
  username: string;
  /** Client-supplied idempotency key for the one supported provisioner. */
  idempotencyKey: string;
  /** Hetzner snapshot id, populated by /install-complete; NULL until then. */
  snapshotId: string | null;
  /** R2 object key under flagship-iso-temp; cleared on delete. */
  isoR2Key: string | null;
  ttlIdleMinutes: number;
  region: string;
  size: string;
  /** Exact provider server id while a server exists. */
  activeServerId: string | null;
  /** Public IPv4 the provider handed back at create time (migration 0036).
   *  Device-identifying so a demo user can confirm the running box is
   *  theirs ("my device is at 1.2.3.4"). NULL until the provider returns
   *  it / pre-0036 rows. */
  activeServerIp: string | null;
  /** Provider OS image the box was provisioned from, e.g. `debian-12`
   *  (migration 0036). Device-identifying; surfaced in the detail page's
   *  info block. NULL on pre-0036 rows. */
  image: string | null;
  /** FQDN we publish for the running demo, e.g. home.demoalice.flagship.services. */
  activeServerFqdn: string | null;
  /** Wall-clock ms of the last /connect or /heartbeat. */
  lastActivityAt: number;
  state: DemoUserState;
  createdAt: number;
  /**
   * Provisioning observability (migration 0035). The latest named PHASE
   * checkpoint the box pushed to .com — see `@flagship/protocol`
   * `PROVISION_PHASES`. NULL until the first checkpoint arrives. The
   * `state` machine above is coarse; this
   * field is the fine-grained "which step within provisioning" signal
   * the phone + debug tooling read via /api/account/resolve.
   */
  provisionPhase: string | null;
  /** Wall-clock ms the latest phase landed. NULL until first checkpoint. */
  provisionPhaseAt: number | null;
  /** Failure detail; set alongside `provisionPhase === "failed"`. */
  provisionLastError: string | null;
}

export interface DemoUsersStorage {
  /** Insert a fresh row. Returns `ok:false` on PK collision so the caller
   *  can decide whether to surface "already exists" or treat it as
   *  idempotent. */
  insert(rec: DemoUserRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(username: string): Promise<DemoUserRecord | undefined>;
  list(): Promise<DemoUserRecord[]>;
  /** Update an existing row's fields. No-op on missing username. */
  update(username: string, patch: Partial<DemoUserRecord>): Promise<void>;
  delete(username: string): Promise<void>;
  /** Atomic CAS — only transitions when current state matches `from`.
   *  Returns the updated row, or null if `from` no longer matches. */
  transition(
    username: string,
    from: DemoUserState,
    to: DemoUserState,
    patch?: Partial<DemoUserRecord>,
  ): Promise<DemoUserRecord | null>;
  /** Idle-reaper query. Returns rows in (up, provisioning,
   *  idle-pending-teardown) whose `lastActivityAt < cutoffMs`. Capped
   *  at 50 rows so a single cron tick is bounded. */
  findIdle(cutoffMs: number): Promise<DemoUserRecord[]>;
  /** Count rows whose state is in (provisioning, up, idle-pending-teardown)
   *  — drives the MAX_CONCURRENT_DEMO_VPS soft cap. */
  countActive(): Promise<number>;
  /** Record the latest provisioning PHASE checkpoint for a row. Stamps
   *  `provision_phase` + `provision_phase_at`; `error` populates
   *  `provision_last_error` (passing `null` clears it). Returns the
   *  updated row, or `null` when no such username exists. Idempotent —
   *  re-posting the same phase just refreshes the timestamp. */
  setProvisionPhase(
    username: string,
    phase: string,
    error: string | null,
    at: number,
  ): Promise<DemoUserRecord | null>;
}

export interface DemoAccountInitialization {
  username: UsernameRecord;
  primaryDevice: DeviceIdentityRecord;
  primaryGrant: DeviceCapabilityGrantRecord;
  accountProfile: AccountProfileRecord;
  primaryDeviceProfile: DeviceSelfProfileRecord;
  authCode: AuthCodeRecord;
  demo: DemoUserRecord;
}

export type DemoAccountInitializationResult =
  | { ok: true; created: boolean; record: DemoUserRecord }
  | { ok: false; reason: "username-unavailable" | "idempotency-conflict" | "initialization-conflict" };

export interface DemoAccountProvisioningStorage {
  initialize(input: DemoAccountInitialization): Promise<DemoAccountInitializationResult>;
  cleanup(username: string, idempotencyKey: string): Promise<boolean>;
}

export interface AccountInitialization {
  username: UsernameRecord;
  primaryDevice: DeviceIdentityRecord;
  primaryGrant: DeviceCapabilityGrantRecord;
  accountProfile: AccountProfileRecord;
  primaryDeviceProfile: DeviceSelfProfileRecord;
}

export type AccountInitializationResult =
  | { ok: true; created: boolean }
  | { ok: false; reason: "username-unavailable" | "initialization-conflict" };

export interface AccountProvisioningStorage {
  initialize(input: AccountInitialization): Promise<AccountInitializationResult>;
}

// ──────────────────────────────────────────────────────────────────────
// Device capability grants (v2 device-addressing — S3.2)
// ──────────────────────────────────────────────────────────────────────

/**
 * Persisted row for a `DeviceCapabilityGrant` envelope (see
 * `@flagship/protocol`'s auth.ts + docs/v2-device-addressing-and-real-
 * ticket.md §2). The envelope itself lives on the phone / Worker / daemon
 * as canonical bytes + Ed25519 signature; this row is the .com-side
 * persistence layer keyed by the grant id (SHA-256 of canonical bytes).
 *
 * `scopesJson` is the sorted JSON array of DeviceScope strings as
 * serialized by the protocol layer's canonicalization; storing it as
 * text keeps D1 schema-agnostic while preserving the exact byte shape
 * the envelope was signed over. Readers MUST `JSON.parse` and validate
 * against the protocol's `DEVICE_SCOPES` set before trusting it.
 *
 * `revokedAt` is null while the grant is active; a successful
 * `RevokeDeviceCapabilityGrant` flips it to ms-since-epoch. The row is
 * NEVER deleted — historic grants remain queryable for audit + replay.
 */
export interface DeviceCapabilityGrantRecord {
  grantId: string;
  username: string;
  deviceId: string;
  devicePubHex: string;
  scopesJson: string;
  issuedAt: number;
  expiresAt: number;
  signatureHex: string;
  revokedAt: number | null;
  /**
   * Slice D — grant-signer discriminator (migration 0064, §3.3). Which root
   * signed this grant: `'membership'` (the DEFAULT — the UMK-derived IRK, as
   * every pre-D grant) or `'admin-root'` (the admin master root). An
   * `admin`-scope grant is only load-bearing for a SENSITIVE op when it is
   * `'admin-root'`-signed; `requireMasterAdmin` rejects a `'membership'`-signed
   * grant for a sensitive scope so a UMK holder can't forge admin authority.
   * Optional at the record level: absent (legacy row / pre-migration read) is
   * treated as `'membership'`.
   */
  signerRoot?: "membership" | "admin-root";
  /** The signing root's hybrid companion over the grant (`{ suite, signature }`, pq-suites.md §20) as JSON; boxes verify it. */
  pqSignatureJson?: string;
}

/**
 * Store contract for `device_capability_grants`. Implementations live
 * in `inMemory.ts` (tests + dev runs) and `d1.ts` (Worker production).
 *
 * Invariants enforced by the storage layer:
 *
 *   • `put` rejects a duplicate ACTIVE grant for the same
 *     `(username, deviceId)` — re-issuance MUST call `revoke` on
 *     the prior grant first. The D1 adapter relies on the unique
 *     partial index (`idx_dcg_username_device_active`) for this; the
 *     InMemory adapter checks explicitly. The shared reason string
 *     `'duplicate active grant for (username, device_id)'` makes
 *     the failure mode caller-checkable across both adapters.
 *
 *   • `getActiveForUserDevice` returns AT MOST one row. Both adapters
 *     fail loudly (throw) if the invariant is somehow violated —
 *     defense-in-depth against a future migration that drops the
 *     partial index.
 *
 *   • `listForUser` returns rows sorted by `issuedAt` DESCENDING
 *     (most-recent first). Callers that want chronological order
 *     reverse the array — the docs/spec audit feeds want
 *     newest-first.
 *
 *   • `revoke` mutates `revokedAt` only; the row stays so a later
 *     `get(grantId)` still resolves. Throws on unknown grantId — the
 *     handler that issued the revoke should have read the row
 *     immediately before, so a missing row indicates a logic bug.
 */
export interface DeviceCapabilityGrantStorage {
  /** Insert a fresh grant row. Returns `ok:false` with the well-known
   *  reason `'duplicate active grant for (username, device_id)'`
   *  when another ACTIVE row already exists for that pair AND the
   *  incoming row is itself ACTIVE (`revokedAt === null`). */
  put(rec: DeviceCapabilityGrantRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(grantId: string): Promise<DeviceCapabilityGrantRecord | undefined>;
  /** All grants for a user, ACTIVE + revoked, sorted issued_at DESC
   *  (most-recent first). */
  listForUser(username: string): Promise<DeviceCapabilityGrantRecord[]>;
  /** The SINGLE active grant matching `(username, deviceId)`, or
   *  undefined. */
  getActiveForUserDevice(username: string, deviceId: string): Promise<DeviceCapabilityGrantRecord | undefined>;
  /** Look up by device pubkey hex. When more than one grant covers
   *  the same pubkey (a device that's been re-labeled), returns the
   *  most-recent ACTIVE grant; undefined when no active row matches. */
  getByDevicePub(devicePubHex: string): Promise<DeviceCapabilityGrantRecord | undefined>;
  /** Stamp `revoked_at` on the matching grant. Throws Error
   *  `'unknown grantId'` if no row exists. */
  revoke(grantId: string, revokedAt: number): Promise<void>;
  /** Stores a grant's hybrid companion when it has none yet (pq-suites.md §21.2); false when one was there. */
  setPqSignature?(grantId: string, pqSignatureJson: string): Promise<boolean>;
}

// ──────────────────────────────────────────────────────────────────────
// Private account/device directory
// ──────────────────────────────────────────────────────────────────────

export interface DeviceIdentityRecord {
  accountId: string;
  deviceId: string;
  devicePubHex: string;
  platformClass: string | null;
  createdAt: number;
  lastSeenAt: number;
  revokedAt: number | null;
  /** How the key was made, when known (migration 0164): `random` once it was replaced by a key rotate. */
  keyOrigin?: string | null;
}

export interface DeviceIdentityStorage {
  put(rec: DeviceIdentityRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(accountId: string, deviceId: string): Promise<DeviceIdentityRecord | undefined>;
  getByPub(accountId: string, devicePubHex: string): Promise<DeviceIdentityRecord | undefined>;
  listForAccount(accountId: string): Promise<DeviceIdentityRecord[]>;
  touch(accountId: string, deviceId: string, at: number): Promise<boolean>;
  revoke(accountId: string, deviceId: string, at: number): Promise<boolean>;
}

export interface EncryptedProfileRecord {
  accountId: string;
  revision: number;
  keyVersion: number;
  nonceHex: string;
  ciphertextHex: string;
  signerPubHex: string;
  signatureHex: string;
  issuedAt: number;
  updatedAt: number;
}

export interface AccountProfileRecord extends EncryptedProfileRecord {}

export interface DeviceSelfProfileRecord extends EncryptedProfileRecord {
  deviceId: string;
}

export interface DeviceManagedProfileRecord extends EncryptedProfileRecord {
  deviceId: string;
  locked: boolean;
}

export type ProfileWriteResult<T> =
  | { ok: true; record: T }
  | { ok: false; reason: "revision-conflict" };

export interface AccountProfileStorage {
  get(accountId: string): Promise<AccountProfileRecord | undefined>;
  put(rec: AccountProfileRecord, expectedRevision: number): Promise<ProfileWriteResult<AccountProfileRecord>>;
  /**
   * Remove every record for the account. Used when the account's UMK rotates
   * (wipe-restart): these payloads are sealed under UMK-derived keys, so after
   * the rotation they are undecryptable by anyone, forever. Returns the number
   * of rows removed.
   */
  purgeForAccount(accountId: string): Promise<number>;
}

export interface DeviceSelfProfileStorage {
  get(accountId: string, deviceId: string): Promise<DeviceSelfProfileRecord | undefined>;
  listForAccount(accountId: string): Promise<DeviceSelfProfileRecord[]>;
  put(rec: DeviceSelfProfileRecord, expectedRevision: number): Promise<ProfileWriteResult<DeviceSelfProfileRecord>>;
  /**
   * Remove every record for the account. Used when the account's UMK rotates
   * (wipe-restart): these payloads are sealed under UMK-derived keys, so after
   * the rotation they are undecryptable by anyone, forever. Returns the number
   * of rows removed.
   */
  purgeForAccount(accountId: string): Promise<number>;
}

export interface DeviceManagedProfileStorage {
  get(accountId: string, deviceId: string): Promise<DeviceManagedProfileRecord | undefined>;
  listForAccount(accountId: string): Promise<DeviceManagedProfileRecord[]>;
  put(rec: DeviceManagedProfileRecord, expectedRevision: number): Promise<ProfileWriteResult<DeviceManagedProfileRecord>>;
  delete(accountId: string, deviceId: string, expectedRevision: number): Promise<boolean>;
  /**
   * Remove every record for the account. Used when the account's UMK rotates
   * (wipe-restart): these payloads are sealed under UMK-derived keys, so after
   * the rotation they are undecryptable by anyone, forever. Returns the number
   * of rows removed.
   */
  purgeForAccount(accountId: string): Promise<number>;
}

export type AccountDirectoryKeyKind = "account-profile" | "device-directory";

export interface AccountDirectoryKeyGrantRecord {
  grantId: string;
  accountId: string;
  recipientDeviceId: string;
  keyKind: AccountDirectoryKeyKind;
  sealedKeyHex: string;
  signerPubHex: string;
  signatureHex: string;
  issuedAt: number;
  expiresAt: number;
  revokedAt: number | null;
}

export interface AccountDirectoryKeyGrantStorage {
  put(rec: AccountDirectoryKeyGrantRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(grantId: string): Promise<AccountDirectoryKeyGrantRecord | undefined>;
  listActiveForDevice(accountId: string, deviceId: string, now: number): Promise<AccountDirectoryKeyGrantRecord[]>;
  revoke(grantId: string, at: number): Promise<boolean>;
  /**
   * Remove every record for the account. Used when the account's UMK rotates
   * (wipe-restart): these payloads are sealed under UMK-derived keys, so after
   * the rotation they are undecryptable by anyone, forever. Returns the number
   * of rows removed.
   */
  purgeForAccount(accountId: string): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// WatchDelegateKey — opt-in quick-approve delegate keys (migration 0041)
//
// The IRK-attested `WatchDelegateKey` envelope (packages/protocol/src/auth.ts)
// lets the owner approve a server BOOT from the Watch without a fresh phone
// biometric prompt. Stored per user, scoped to "boot-approval" ONLY, short-TTL,
// independently revocable. Parallels device_capability_grants but is simpler:
// ONE active delegate per user (re-mint tombstones the prior), no device label.
// `revoked_at` is null while active; the row is RETAINED on revoke so audit +
// replay still resolve.
// ──────────────────────────────────────────────────────────────────────

export interface WatchDelegateRecord {
  grantId: string;
  username: string;
  delegatePubHex: string;
  scopesJson: string;
  issuedAt: number;
  expiresAt: number;
  /** Ed25519 IRK signature over the WatchDelegateKey canonical bytes. */
  signatureHex: string;
  revokedAt: number | null;
}

/**
 * Store contract for `watch_delegates`. Invariants:
 *   • `put` rejects a duplicate ACTIVE delegate for the same `username`
 *     (re-mint MUST `revoke` the prior first). The D1 adapter relies on the
 *     unique partial index `idx_wd_username_active`; InMemory checks
 *     explicitly. Shared reason `'duplicate active watch delegate for user'`.
 *   • `getActiveForUser` returns AT MOST one row; both adapters throw if that
 *     invariant is somehow violated.
 *   • `listForUser` is issued_at DESC (most-recent first).
 *   • `revoke` mutates `revoked_at` only; the row stays. Throws
 *     `'unknown grantId'` on a missing row.
 */
export interface WatchDelegateStorage {
  put(rec: WatchDelegateRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(grantId: string): Promise<WatchDelegateRecord | undefined>;
  /** All delegates for a user, ACTIVE + revoked, issued_at DESC. */
  listForUser(username: string): Promise<WatchDelegateRecord[]>;
  /** The SINGLE active delegate for a user, or undefined. */
  getActiveForUser(username: string): Promise<WatchDelegateRecord | undefined>;
  /** The active delegate whose pubkey matches — used to verify a
   *  delegate-signed boot approval. undefined when none active. */
  getActiveByDelegatePub(delegatePubHex: string): Promise<WatchDelegateRecord | undefined>;
  revoke(grantId: string, revokedAt: number): Promise<void>;
}

// ──────────────────────────────────────────────────────────────────────
// AcmeAccountKeyGrant — sealed ACME account key handed to an admin device
// (migration 0043; per-user-cert design)
//
// The IRK-signed `AcmeAccountKeyGrant` envelope (packages/protocol/src/auth.ts)
// distributes the (already-sealed, opaque) ACME account key to each device the
// account designates `admin`. Those devices may mint/renew the per-user cert;
// `.com` never sees the unsealed key. Shape parallels WatchDelegateRecord, but
// with TWO deliberate differences:
//   • MULTIPLE active grants per user are allowed — each admin device holds its
//     own sealed copy, so there is NO unique-active index. `put` only rejects a
//     duplicate `grantId`.
//   • `revokeByAccountKeyId` tombstones EVERY grant of a retired key in one
//     shot (rotation on admin demotion / compromise kills all copies at once).
// `revoked_at` is null while active; rows are RETAINED on revoke for audit.
// ──────────────────────────────────────────────────────────────────────

export interface AcmeAccountKeyGrantRecord {
  grantId: string;
  username: string;
  /** sha256-hex of the ACME account PUBLIC key — shared by every grant of the
   *  same key; rotation changes it. The handle `revokeByAccountKeyId` keys on. */
  accountKeyId: string;
  /** The recipient admin device's Ed25519 pubkey, 32 bytes hex. */
  recipientPubHex: string;
  /** The ACME account key sealed to the recipient (opaque ciphertext, hex). */
  sealedAccountKeyHex: string;
  issuedAt: number;
  expiresAt: number;
  /** Ed25519 IRK signature over the AcmeAccountKeyGrant canonical bytes. */
  signatureHex: string;
  revokedAt: number | null;
}

/**
 * Store contract for `acme_account_key_grants`. Invariants:
 *   • `put` rejects only a duplicate `grantId` (reason
 *     `'duplicate acme account key grant id'`). Unlike watch delegates there is
 *     NO one-active-per-user limit — every admin device holds its own grant.
 *   • `getActiveForUser` returns ALL active (non-revoked) grants for a user.
 *   • `getActiveByRecipient` returns the active grants sealed to one device.
 *   • `listForUser` is issued_at DESC (most-recent first), active + revoked.
 *   • `revoke` mutates one row's `revoked_at`; throws `'unknown grantId'` on a
 *     missing row.
 *   • `revokeByAccountKeyId` tombstones every still-active grant of that key and
 *     returns the count revoked (rotation of a retired account key).
 */
export interface AcmeAccountKeyGrantStorage {
  put(rec: AcmeAccountKeyGrantRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  get(grantId: string): Promise<AcmeAccountKeyGrantRecord | undefined>;
  /** All grants for a user, ACTIVE + revoked, issued_at DESC. */
  listForUser(username: string): Promise<AcmeAccountKeyGrantRecord[]>;
  /** ALL active grants for a user (one per admin device). */
  getActiveForUser(username: string): Promise<AcmeAccountKeyGrantRecord[]>;
  /** Active grants sealed to a specific recipient device pubkey. */
  getActiveByRecipient(recipientPubHex: string): Promise<AcmeAccountKeyGrantRecord[]>;
  revoke(grantId: string, revokedAt: number): Promise<void>;
  /** Tombstone every active grant of `accountKeyId`; returns the count revoked. */
  revokeByAccountKeyId(accountKeyId: string, revokedAt: number): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// AcmeAccountKeyDelivery — seal-to-box delivery of the shared ACME account
// key (#28 Option B; per-user-cert design). Deposit-and-release, mirroring
// the box-sealed LUKS lease (BoxSealedLeaseStorage above):
//   • An admin DEPOSITS the account key sealed to the box STK (one slot per
//     server_domain — the box that serves it).
//   • The box RELEASES the slot on boot and unseals with its STK private key.
// `.com` holds only ciphertext (sealed to the box STK) + the IRK-signature-
// vetted public references; it can withhold (DoS) but never read or retarget
// the seal — the same invariants the LUKS lease release carries (I1/I2/I3).
//
// ONE slot per server_domain (PK), distinct from AcmeAccountKeyGrantStorage
// (which keeps the per-admin-device fan-out + audit/requireMinter copies). On
// rotation, deleteByAccountKeyId tombstones the box's released-key slot so a
// stolen box can't re-release a retired key.
// ──────────────────────────────────────────────────────────────────────

export interface AcmeAccountKeyDeliveryRecord {
  /** The box FQDN this sealed key is delivered to (PK — one slot per box). */
  serverDomain: string;
  /** sha256-hex of the ACME account PUBLIC key; rotation changes it. The
   *  handle `deleteByAccountKeyId` keys on this to drop a retired key's slot. */
  accountKeyId: string;
  /** The ACME account key sealed to `recipientPubHex` — opaque ciphertext hex.
   *  NEVER plaintext (I1). The box unseals with its STK private key. */
  sealedAccountKeyHex: string;
  /** The PINNED seal recipient — box STK pubkey, hex (the directory-bound
   *  identity for `serverDomain`; covered by the IRK signature on the grant). */
  recipientPubHex: string;
  issuedAt: number;
  expiresAt: number;
  /** ms since epoch, null = active. Set on a delivery-revoke (the slot is
   *  retained for audit; release refuses a revoked slot). */
  revokedAt: number | null;
}

/**
 * Store contract for `acme_account_key_delivery`. ONE active slot per box.
 *   • `put` inserts-or-replaces the slot for `serverDomain` (re-deposit
 *     overwrites — a fresh seal supersedes the prior one).
 *   • `getByDomain` returns the slot regardless of revoked/expired state
 *     (the handler applies the freshness + revoked gate, mirroring how the
 *     box-sealed-lease release filters).
 *   • `deleteByDomain` drops the slot (delivery-revoke).
 *   • `deleteByAccountKeyId` drops EVERY slot of a retired account key in one
 *     statement (rotation hook) and returns the count deleted.
 */
export interface AcmeAccountKeyDeliveryStorage {
  put(rec: AcmeAccountKeyDeliveryRecord): Promise<void>;
  getByDomain(serverDomain: string): Promise<AcmeAccountKeyDeliveryRecord | undefined>;
  deleteByDomain(serverDomain: string): Promise<void>;
  deleteByAccountKeyId(accountKeyId: string): Promise<number>;
}

// ──────────────────────────────────────────────────────────────────────
// Mint reservation lease (per-user-cert design — mint coordination)
//
// A short-TTL CAS lock that serializes who re-mints a user's per-user cert
// this cycle. A minter (admin device or "autonomous" box) acquires it before
// minting; others back off while it's live; if the holder dies the TTL lapses
// (δ ≈ one ACME order, ≪ remaining cert life) and the next minter takes over —
// dead-lead-safe, no static election. BEST-EFFORT: if `.com` is unreachable
// the daemon falls back to a deterministic local order, so renewal never
// hard-depends on `.com`. The lease is non-secret coordination metadata.
// ──────────────────────────────────────────────────────────────────────

export interface MintReservationRecord {
  /** One active reservation per user (the storage key). */
  username: string;
  /** The minter currently holding the lease (their signing pubkey, hex). */
  holderPubHex: string;
  acquiredAt: number;
  /** ms; the lease is reclaimable by anyone once `now >= expiresAt`. */
  expiresAt: number;
}

export interface MintReservationStorage {
  /**
   * Atomic CAS acquire: succeeds IFF no LIVE reservation exists for
   * `username` (no row, or the existing row is expired at `now`). Returns
   * the resulting live holder either way — `acquired` says whether YOU won.
   * Re-acquiring your own live lease (same holder) extends it and returns
   * acquired:true.
   */
  tryAcquire(args: {
    username: string;
    holderPubHex: string;
    expiresAt: number;
    now: number;
  }): Promise<{ acquired: boolean; holder: MintReservationRecord }>;
  get(username: string): Promise<MintReservationRecord | undefined>;
  /** Release the lease only if `holderPubHex` currently holds it; a no-op
   *  otherwise (a stale holder can't free a successor's lease). */
  release(username: string, holderPubHex: string): Promise<void>;
}

// ──────────────────────────────────────────────────────────────────────
// Merged per-user leftmost-label namespace (§3.4 invariant — migration 0044)
//
// docs/per-user-cert-and-addressing.md §3.4 + worklist task #25. Under
// per-user addressing every public name a user serves — an APP label
// (`<label>.<user>`) and a BOX name (the per-box apex) — shares ONE
// leftmost-label space beneath `*.<user>`. They MUST be mutually unique:
// the resolver walks box-name → app-label, and that
// precedence is only sound if a single label can't
// simultaneously mean two different things. This store is the `.com`-side
// serializer of phone-signed name claims — it orders + dedupes so an
// offline cross-box install race resolves to exactly one owner per label.
//
// One row per (username, label); `(username, label)` is the uniqueness key
// (a UNIQUE index in D1). Labels are matched case-INSENSITIVELY (DNS labels
// are case-folding) — the adapters lower-case both columns on write so the
// stored form is already canonical. `kind` tags which of the three sources
// claimed it; `refId` is the stable identity the label maps to (the app's
// stable-id or the box's serverId). A re-claim that
// carries the IDENTICAL `(kind, refId)` is idempotent (ok); a claim from a
// DIFFERENT `(kind, refId)` is the collision the invariant exists to reject.
// ──────────────────────────────────────────────────────────────────────

export type NameClaimKind = "app" | "box";

export interface NameClaimRecord {
  /** Account that owns the `*.<user>` namespace. */
  username: string;
  /** The leftmost DNS label being claimed (case-insensitive; the adapters
   *  store it lower-cased). */
  label: string;
  /** Which public routing source is claiming the label. */
  kind: NameClaimKind;
  /** The stable identity the label resolves to: an app's stable-id or a box's
   *  serverId. Pairs with `kind` to decide whether a
   *  re-claim is the same claim (idempotent) or a genuine collision. */
  refId: string;
  /** ms since epoch — when the claim was first recorded. */
  claimedAt: number;
}

/**
 * Store contract for `name_claims` — the merged per-user leftmost-label
 * uniqueness invariant. Implementations live in `inMemory.ts` (tests + dev)
 * and `d1.ts` (Worker production). Invariants:
 *
 *   • `claim` is the single mutating entry point. It returns
 *     `{ ok: true }` when the label is free OR when an existing claim for
 *     `(username, label)` has the IDENTICAL `(kind, refId)` (an idempotent
 *     re-claim — `claimedAt` is preserved, not bumped). It returns
 *     `{ ok: false, reason: "name taken" }` when `(username, label)` is
 *     already claimed by a DIFFERENT `kind`-or-`refId`. The shared reason
 *     string `"name taken"` makes the collision caller-checkable across
 *     both adapters.
 *   • `release` deletes the `(username, label)` row so the label is free
 *     to be claimed again (e.g. an app uninstalled, a box decommissioned).
 *     Idempotent: releasing an absent row is success.
 *   • `resolve` returns the single claim for `(username, label)` or
 *     undefined — the lookup the addressing resolver uses to learn a
 *     label's kind + target.
 *   • `listForUser` returns every claim for the user (claimedAt ASC, oldest
 *     first) — drives the "what names does this account own" listing.
 *
 * Username + label are matched case-insensitively throughout.
 */
export interface NamespaceStorage {
  claim(rec: NameClaimRecord): Promise<{ ok: true } | { ok: false; reason: string }>;
  release(username: string, label: string): Promise<void>;
  resolve(username: string, label: string): Promise<NameClaimRecord | undefined>;
  listForUser(username: string): Promise<NameClaimRecord[]>;
}
