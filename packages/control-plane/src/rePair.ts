import {
  verifyDeviceCapabilityGrant,
  verifyRePairComplete,
  verifyRePairInitiate,
  verifyRePairObject,
  verifyRePairVeto,
  rePairInitiateBytes,
  type RePairVeto,
  type DeviceCapabilityGrant,
  type DeviceScope,
  type RePairComplete,
  type RePairInitiate,
  type RePairObject,
  DEVICE_SCOPES,
} from "@flagship/protocol";
import type {
  AuditEventStorage,
  DeviceCapabilityGrantRecord,
  DeviceCapabilityGrantStorage,
  PendingRePairStorage,
  PushTokenStorage,
  UsernameStorage,
  VoiciCallStorage,
  WebauthnRecoveryStorage,
} from "@flagship/storage";
import { recordAuditEvent } from "./auditEvents.js";
import { grantPqSignatureJson } from "./deviceCapabilityGrants.js";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { dropVoiciCallKeysOfRevokedDevices } from "./voiciCallKeyCleanup.js";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "./hex.js";
import { conflict, forbidden, malformed, notFound, type HandlerResponse } from "./types.js";
import { computeDevicesEtag } from "./deviceDirectoryEtag.js";
import {
  consumeRecoveryCode,
  fireFailedRateAlertIfDue,
  peekVerifyAttempts,
  recordVerifyAttempt,
  validateTotpCode,
  type V12PushFanout,
} from "./totp.js";
import { ALERT_BIT_T0 } from "./rePairAlerts.js";
import { recoveryRecordBinding, verifyRecoveryProof } from "./recoveryProof.js";
import { appRouteLink } from "./appLink.js";

/**
 * Recovery re-pair endpoints (J.3).
 *
 * Three-step protocol:
 *   1. POST /api/users/:username/re-pair          (NEW IRK signed
 *      + a RECOVERY CREDENTIAL proof — see below)
 *      Records a pending row with completes_at = now + grace.
 *   2. POST /api/users/:username/re-pair/object   (NEW IRK signed)
 *      SELF-cancel by the recoverer; marks the row objected.
 *   3. POST /api/users/:username/re-pair/complete (NEW IRK signed)
 *      Atomically swaps the username's IRK pubkey iff:
 *        - completes_at <= now < completes_at + RE_PAIR_COMPLETE_WINDOW_MS
 *        - objected_at IS NULL
 *
 * **What actually authorizes a takeover: the credential at step 1.**
 * Not the grace window, and NOT an objection — step 2 is signed by the
 * NEW IRK, so it is the recoverer's own undo, never a veto the
 * displaced owner can exercise (that veto was removed deliberately: a
 * device thief usually holds the credential too). Every signature in
 * this protocol is made by the incoming key, and `oldIrkPub` is public
 * (GET /api/username/:u serves it), so step 1 demands an enrolled
 * credential — a TOTP / recovery code, or the recovery-session proof
 * minted by the passphrase-gated wrapped-UMK fetch. An account with no
 * credential cannot be recovered BY ANYONE, which is the stated product
 * invariant (docs/naming-recovery-and-name-change.md §1.5-1.6) and the
 * only thing standing between a public handle and a hostile key swap.
 *
 * The grace window is a NOTIFICATION window, not an authorization one:
 * it gives the owner's other devices time to see the alert and act from
 * a device that is still signed in. Do not re-describe it as a brake.
 *
 * Membership re-attach (J.4) is a daemon-side concern and lives outside
 * this handler — it walks installed apps after a swap and emits per-app
 * phone alerts for review.
 *
 * **Concurrency guarantees (SQL CAS at every mutation):**
 *
 *   - `pending_re_pairs` has `username` as PRIMARY KEY, so two
 *     concurrent INITIATEs race-safely — one row wins, the other
 *     returns 409 ("re-pair already pending").
 *   - `usernames.swapIrkPub(...)` is a conditional UPDATE that
 *     matches on `(username, current irk_pub_hex)` and returns
 *     `meta.changes > 0`. Two concurrent COMPLETEs both call this;
 *     only one matches the precondition. The loser sees the row
 *     already moved, returns 409, and tidies up the pending row.
 *   - The Replace-device UI flow on the client also passes the
 *     observed devices ETag as `If-Match`, so any client whose
 *     view of the device list is stale gets a 412 from the next
 *     commit (A3) before even reaching the rotation. Belt + braces.
 */

/**
 * v1.1 baseline grace — kept exported so existing callers + tests
 * still reference a single canonical multi-device value. Phase 2 of
 * the v1.2 cascade lets `handleInitiateRePair` widen this to
 * `RE_PAIR_SINGLE_GRACE_MS` (3 days) when the target account is
 * single-device. The multi-device path stays at 24h on purpose:
 * a TOTP proof is required before the grace even starts, so a
 * shorter waiting period is the right trade-off for that mode.
 */
export const RE_PAIR_GRACE_MS = 24 * 60 * 60_000;

/** Recovery Phase B — 3-day grace for single-device accounts. The earlier
 * 7-day window gave the owner's other devices plenty of time to notice, but it
 * also meant a legitimately-recovering owner waited a week to take their
 * account back. 3 days keeps a real notification window while making
 * same-week recovery viable.
 * See docs/session-handoff-2026-06-02.md §4 + docs/v1.2-security-cascade.md
 * §"Re-pair J.3 grace extension". */
export const RE_PAIR_SINGLE_GRACE_MS = 3 * 24 * 60 * 60_000;

/** #52 follow-up — upper bound on HOW LONG a pending row stays
 * completable after its grace elapses. `handleCompleteRePair` used to
 * accept `completesAt <= now` with NO ceiling, so a forgotten row from
 * old testing was completable FOREVER — which is exactly how a takeover
 * could appear to land "same-day": nothing had to wait out the grace,
 * something only had to find a months-old row whose grace had long
 * passed. A pending row is now completable only inside
 * `[completesAt, completesAt + RE_PAIR_COMPLETE_WINDOW_MS)`.
 *
 * 7 days: long enough that a legitimately-recovering owner who
 * initiated and then walked away (vacation, lost charger) can still
 * come back and finish, bounded so an abandoned dispute can't be
 * resurrected months later by whoever stumbles on the row. Outside the
 * window the row is DEAD: /complete 410s + sweeps it (audited), and a
 * fresh initiate sweeps it instead of 409ing. */
export const RE_PAIR_COMPLETE_WINDOW_MS = 7 * 24 * 60 * 60_000;

/** v1.2 — 14-day quarantine on a freshly-admitted device's revoke-
 *  others power. The legitimate owner's existing devices remain at
 *  quarantineUntil=0 and can revoke a quarantined device immediately;
 *  the new device cannot lock out other devices until this window
 *  has elapsed. See docs/v1.2-security-cascade.md §"14-day quarantine
 *  on revoke-others power". */
export const RE_PAIR_QUARANTINE_MS = 14 * 24 * 60 * 60_000;

/**
 * The offline-alert threshold an attempt freezes when it begins. The wait is at least
 * twice this, so an admin whose device went quiet at the start of an attempt has been
 * flagged offline long before the deadline (SECURITY-HARDENING-PLAN.md N04).
 */
export const RE_PAIR_OFFLINE_ALERT_MS = 12 * 60 * 60_000;
if (RE_PAIR_GRACE_MS < 2 * RE_PAIR_OFFLINE_ALERT_MS) {
  throw new Error("the shortest recovery wait must be at least twice the offline-alert threshold");
}

export interface RePairDeps {
  usernames: UsernameStorage;
  pendingRePairs: PendingRePairStorage;
  /**
   * Optional dep. When wired AND the caller supplies an `ifMatch`
   * value to handleInitiateRePair, the handler validates that the
   * supplied ETag still matches the current devices list — closes
   * the "another device registered between fetch-list and submit-
   * rotate" race. Older callers without the dep degrade to the
   * existing un-fenced behavior.
   *
   * v1.2 Phase 2 — also used by the quarantine check when the body
   * carries a `callerTokenId`: the handler reads the row and rejects
   * with 403 if `quarantineUntil > now`. New devices admitted to a
   * multi-device account can't kick out other devices for 14 days.
   */
  pushTokens?: PushTokenStorage;
  /**
   * v1.2 Plan B Phase 5 — optional dep. When wired, audit emissions
   * fire on:
   *   - re-pair initiate (records the initiation as a snapshot of
   *     the account-type at the moment the recovery began),
   *   - recovery-code consumption (recovery-code-consumed),
   *   - re-pair completion (device-replaced + device-added, both
   *     carrying the quarantine-until snapshot).
   */
  auditEvents?: AuditEventStorage;
  /**
   * v1.2 Plan B Phase 5 — push fan-out callback. The Worker injects
   * a real APNs/FCM/Web Push fan-out via the existing pushBridge
   * forwarder; tests pass a recording stub. When wired:
   *   - the T+0 alert fires on a successful initiate,
   *   - the failed-TOTP-rate alert fires when the per-username
   *     verify counter crosses VERIFY_LIMIT in a 15-min window.
   * When unwired, the handler skips the fan-out (deploy-safe degrade
   * matching the rest of the v1.2 cascade).
   */
  pushFanout?: V12PushFanout;
  graceMs?: number;
  /**
   * v1.2 — explicit override for the single-device grace. Tests
   * inject a smaller value so the swap-after-grace assertion doesn't
   * have to wait 7 days. Production callers leave this unset and the
   * handler uses RE_PAIR_SINGLE_GRACE_MS.
   */
  singleDeviceGraceMs?: number;
  quarantineMs?: number;
  /**
   * #52 follow-up — test override for RE_PAIR_COMPLETE_WINDOW_MS so
   * the stale-row assertions don't have to fabricate week-spanning
   * clocks. Production callers leave this unset.
   */
  completeWindowMs?: number;
  maxAgeMs?: number;
  now?: () => number;
  /**
   * v1.2 Phase 3 — 32-byte hex Worker secret used to decrypt the
   * stored TOTP secret for real `RePairInitiate.totpProof`
   * verification on multi-device accounts. When ABSENT, the handler
   * falls back to the Phase 2 structural-only check (matches the
   * /totp/* endpoints which 503 without the KEK). Once a deployment
   * sets `FLAGSHIP_TOTP_KEK`, this path activates and the structural
   * fallback never fires.
   */
  totpKekHex?: string;
  /**
   * v2.1 (W6) — when wired, `handleCompleteRePair` honors the cloud's
   * `recovery_wipe_policy`:
   *   - `'strict'`   → every active DeviceCapabilityGrant for the
   *                    username gets `revoked_at = now` so family
   *                    devices must be re-onboarded by the new admin.
   *   - `'graceful'` → the /complete body MAY carry `refreshedGrants`
   *                    signed by the NEW IRK; each refreshed grant is
   *                    validated under the new IRK pub, must match an
   *                    existing active grant's `devicePubKey`, must
   *                    NOT inflate scopes, and is persisted as a fresh
   *                    row; the old grants get `revoked_at = now`
   *                    atomically after the new ones are in.
   *
   * When the dep is absent the handler falls through to the v1.2
   * behaviour (no grant accounting) — deploy-safe degrade matching
   * the rest of the cascade.
   */
  deviceCapabilityGrants?: DeviceCapabilityGrantStorage;
  /** voi.ci calls: devices whose grants a strict re-pair revoked lose their call-key binding. */
  voiciCallKeys?: Pick<VoiciCallStorage, "deleteCallKeyForDevice">;
  /**
   * Cloud-recovery escrow store. REQUIRED in production: it is how
   * `handleInitiateRePair` learns whether the account has a recovery
   * credential at all, and what the presented `recoveryProof` must be
   * bound to.
   *
   * Unlike the other optional deps in this interface, a missing value
   * here does NOT degrade to the old behaviour — it FAILS CLOSED (503).
   * The old behaviour was the vulnerability: an account with no TOTP
   * got its IRK swap scheduled on nothing but a self-signed envelope
   * plus the publicly-readable `oldIrkPub`.
   */
  webauthnRecovery?: WebauthnRecoveryStorage;
  /**
   * `FLAGSHIP_RECOVERY_PROOF_SECRET` — the secret the gated wrapped-UMK
   * fetch MACs its recovery-session proof with (`recoveryProof.ts`).
   * Same fail-closed rule as `webauthnRecovery`: without it, a
   * single-device recovery cannot be authorized, so the initiate is
   * refused rather than waved through.
   */
  recoveryProofSecret?: string;
}

const DEFAULT_MAX_AGE = 5 * 60_000;
/**
 * How far ahead of `.com`'s clock an initiate may be dated (security report F3). The past
 * side stays `maxAgeMs`; a client whose clock runs more than this ahead is refused
 * `re-pair-stale` and retries once its clock is right.
 */
export const RE_PAIR_FUTURE_SKEW_MS = 60_000;
/**
 * After an admin veto, the vetoed new key may not start another recovery for this long
 * (owner decision 2026-11-23, security report F3). A self-cancel by the recoverer does not
 * start it: that is their own key.
 */
export const RE_PAIR_VETO_BLOCK_MS = 24 * 60 * 60_000;
/** Kept a little past the freshness window so a digest outlives every initiate it can match. */
const USED_MARGIN_MS = 60_000;
/** A TOTP code passes for about ±1 period (90 s); its use is remembered a little longer. */
const TOTP_USED_MS = 3 * 60_000;

/** The stable codes of the replay and veto refusals (security report F3). */
export type RePairRefusalCode =
  | "re-pair-stale"
  | "re-pair-cancelled-replay"
  | "re-pair-replay"
  | "re-pair-credential-used"
  | "re-pair-vetoed-recently";

function rePairRefusal(
  status: number,
  code: RePairRefusalCode,
  error: string,
  extra: Record<string, unknown> = {},
): HandlerResponse {
  return { status, body: { error, code, ...extra } };
}

function digestHex(text: string | Uint8Array): string {
  return bytesToHex(sha256(typeof text === "string" ? new TextEncoder().encode(text) : text));
}

export async function handleInitiateRePair(
  deps: RePairDeps,
  username: string,
  body: unknown,
  /**
   * If-Match header value the client sent over the devices ETag it
   * had cached when it initiated. Optional for backwards-compat:
   *   - absent  → behaviour unchanged (old clients still work)
   *   - present → must match the current /api/users/:u/devices ETag,
   *               else 412 Precondition Failed.
   * Both the deps.pushTokens AND this param must be set for the
   * check to fire.
   */
  ifMatch?: string,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;
  const multiGraceMs = deps.graceMs ?? RE_PAIR_GRACE_MS;
  const singleGraceMs = deps.singleDeviceGraceMs ?? RE_PAIR_SINGLE_GRACE_MS;
  const quarantineMs = deps.quarantineMs ?? RE_PAIR_QUARANTINE_MS;

  const b = body as {
    request?: Record<string, unknown>;
    signature?: unknown;
    /**
     * v1.2 Phase 2 — out-of-canonical-bytes proof for multi-device
     * recovery. Not part of the signed envelope (codes are
     * ephemeral). Phase 2 only checks structural presence;
     * Phase 3 replaces this with real `verifyTotp` + atomic
     * recovery-code redemption.
     */
    totpProof?: unknown;
    /**
     * v1.2 Phase 2 — when an existing device initiates the re-pair
     * (impersonation-attempt path) it sends its own push tokenId so
     * the Worker can reject if that device is itself quarantined.
     * Absent on the genuine "lost device → new device claims back"
     * J.3 path (the recovering device has no push_tokens row yet).
     */
    callerTokenId?: unknown;
    /**
     * The recovery-session token minted by the passphrase-gated
     * wrapped-UMK fetch. `{ token }` as the fetch returns it, or a
     * bare string. NOT in the canonical bytes (it is ephemeral and
     * account-bound, exactly like `totpProof`).
     */
    recoveryProof?: unknown;
    /**
     * Hex Ed25519 signature over the SAME canonical RePairInitiate
     * bytes, made by the account's CURRENTLY REGISTERED IRK. The
     * key-file / device-pair credential: the caller holds the UMK
     * seed, derives the registered key from it, and signs. Verified
     * against `userRec.irkPubHex`.
     */
    oldIrkSignature?: unknown;
    /**
     * Hex Ed25519 signature over the same canonical RePairInitiate bytes by an admin of the account: the admin
     * root, or a device holding an admin-root-signed admin grant. On an account that pins an admin root it is the
     * registered-key credential (the account key alone proves membership there, not ownership).
     */
    adminSignature?: unknown;
  };
  const r = b?.request ?? {};
  if (
    typeof r.username !== "string" ||
    typeof r.newIrkPub !== "string" ||
    typeof r.oldIrkPub !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.username.toLowerCase() !== username.toLowerCase()) {
    return forbidden("username / url mismatch");
  }
  if (now() - r.issuedAt > maxAgeMs || r.issuedAt - now() > Math.min(maxAgeMs, RE_PAIR_FUTURE_SKEW_MS)) {
    return rePairRefusal(403, "re-pair-stale", "stale request");
  }

  // Optional ETag fence: only fires when the client opted in AND
  // the deps include pushTokens. We compute the devices snapshot
  // inline (same code path as the listing handler) so a renamed
  // device or a new push token between fetch + initiate forces the
  // client to refresh.
  if (ifMatch !== undefined && deps.pushTokens) {
    const rows = await deps.pushTokens.listByUser(r.username);
    const currentEtag = await computeDevicesEtag(
      rows
        .map((p) => ({
          deviceId: p.deviceId,
          platform: p.platform,
          addedAt: p.registeredAt,
        }))
        .sort((a, b) => a.addedAt - b.addedAt || a.deviceId.localeCompare(b.deviceId)),
    );
    if (currentEtag !== ifMatch) {
      return {
        status: 412,
        body: {
          error: "device list has shifted since you fetched it; refresh and retry",
          currentEtag,
        },
      };
    }
  }

  // v1.2 Phase 2 — quarantine gate on the CALLER's push_token row.
  // Only fires when the body identifies a caller (existing-device
  // initiation) AND the deps include pushTokens. The new-IRK / lost-
  // device J.3 path leaves callerTokenId unset, so the gate is a
  // no-op for genuine recovery — the gate exists only to stop a
  // freshly-admitted (quarantined) device from kicking out a
  // legitimate sibling via the re-pair endpoint.
  if (
    typeof b?.callerTokenId === "string" &&
    b.callerTokenId.length > 0 &&
    deps.pushTokens
  ) {
    const callerRow = await deps.pushTokens.get(b.callerTokenId);
    if (callerRow && (callerRow.quarantineUntil ?? 0) > now()) {
      return {
        status: 403,
        body: {
          reason: "quarantine",
          until: new Date(callerRow.quarantineUntil ?? 0).toISOString(),
          hint: "use a device you've had for longer",
        },
      };
    }
  }

  const userRec = await deps.usernames.get(r.username);
  if (!userRec) return notFound("unknown username");

  // The body's oldIrkPub MUST match the current row — otherwise an
  // attacker could initiate against a stale snapshot of the IRK.
  if (userRec.irkPubHex.toLowerCase() !== r.oldIrkPub.toLowerCase()) {
    return forbidden("oldIrkPub does not match the current registered IRK");
  }
  // No-op when the new IRK already equals the registered one — nothing to swap.
  if (userRec.irkPubHex.toLowerCase() === r.newIrkPub.toLowerCase()) {
    return malformed("newIrkPub equals current IRK");
  }

  let newIrkPub: Uint8Array;
  let oldIrkPub: Uint8Array;
  let sig: Uint8Array;
  try {
    newIrkPub = hexToBytes(r.newIrkPub);
    oldIrkPub = hexToBytes(r.oldIrkPub);
    sig = hexToBytes(b.signature);
  } catch {
    return malformed("invalid hex");
  }
  const claim: RePairInitiate = {
    username: r.username,
    newIrkPub,
    oldIrkPub,
    issuedAt: r.issuedAt,
  };
  // The NEW IRK signs, proving the caller holds the key they are asking
  // us to install — necessary, not sufficient (the credential gate
  // below is what proves they may). `.com` verifies against the body's
  // newIrkPub, not the stored old one. Neither `totpProof` nor
  // `recoveryProof` is in the canonical bytes (see the RePairInitiate
  // jsdoc) so their presence doesn't affect this check.
  //
  // Checked BEFORE the credential gate so a garbage request costs us no
  // escrow reads and writes no audit row.
  if (!verifyRePairInitiate(claim, sig, newIrkPub)) {
    return forbidden("invalid signature");
  }

  // ── Replay and veto (security report F3). ──
  // Checked before any credential is looked at, so a refused replay spends no recovery
  // code and no TOTP attempt. Every initiate an honest client sends is freshly signed,
  // so none of these refuse it.
  const completeWindowMs = deps.completeWindowMs ?? RE_PAIR_COMPLETE_WINDOW_MS;
  const existing = await deps.pendingRePairs.get(r.username);
  const sameNewKey = existing?.newIrkPubHex.toLowerCase() === r.newIrkPub.toLowerCase();
  // A dead row: cancelled, vetoed, or past its completion window. A live one holds the
  // account's one-row lock and answers "re-pair already pending" further down.
  const existingDead =
    !!existing &&
    (typeof existing.objectedAt === "number" || existing.completesAt + completeWindowMs <= now());
  // (b1) A cancelled or vetoed attempt cannot be revived by anything its key signed before
  // it was cancelled: the cancel is the newer word. (Another key's initiate is not a replay
  // of this row; the single-use claim below covers every envelope ever accepted.)
  if (existing && sameNewKey && typeof existing.objectedAt === "number" && r.issuedAt <= existing.objectedAt) {
    return rePairRefusal(409, "re-pair-cancelled-replay", "this recovery request was signed before the attempt was cancelled");
  }
  // (b1) The very envelope a dead row was started with, while the row is still there.
  if (existingDead && sameNewKey && existing?.proof?.issuedAt === r.issuedAt) {
    return rePairRefusal(409, "re-pair-replay", "this recovery request was already used");
  }
  // An admin's veto holds for a day against the key it rejected (not against a self-cancel).
  const vetoBlockUntil = Math.max(
    (await deps.pendingRePairs.vetoedKeyBlockedUntil(r.username, r.newIrkPub, now())) ?? 0,
    existing && sameNewKey && existing.vetoedByHex && typeof existing.objectedAt === "number"
      ? existing.objectedAt + RE_PAIR_VETO_BLOCK_MS
      : 0,
  );
  if (vetoBlockUntil > now()) {
    return rePairRefusal(
      409,
      "re-pair-vetoed-recently",
      "an admin of this account rejected a recovery with this key less than a day ago",
      { until: vetoBlockUntil, retryAfterSec: Math.ceil((vetoBlockUntil - now()) / 1000) },
    );
  }


  // v1.2 Phase 2 — account-type discriminator drives the grace +
  // TOTP-required flags. Absent / 'demo' falls through as 'single'
  // (the demo path lives in demo_users + never gets accountType
  // stamped on usernames, but treating an accidentally-set 'demo'
  // value as 'single' is the safe default — single is the more
  // restrictive recovery mode, not less).
  const accountType = userRec.accountType ?? "single";
  const isMultiDevice = accountType === "multi";
  let graceMs = isMultiDevice ? multiGraceMs : singleGraceMs;
  const totpRequired = isMultiDevice;

  // Recovery is CREDENTIAL-ONLY (docs/naming-recovery-and-name-change.md
  // §1.6). Everything this handler has seen so far is public or
  // self-asserted: `oldIrkPub` is served by GET /api/username/:u, and
  // the envelope below is signed by the very key the caller is asking
  // us to install. Neither says the caller owns the account.
  //
  // So the account's enrolled credential is the gate, and the account
  // must have one:
  //   - TOTP secret and/or unspent recovery codes → `totpProof`
  //     (mandatory for multi-device; also accepted on single).
  //   - the cloud-recovery passkey (+ the admin's code check when on) →
  //     `recoveryProof`, the short-lived token the gated wrapped-UMK fetch mints
  //     (`recoveryProof.ts`). This is the single-device credential, and
  //     the one every normal account actually has.
  //   - the account's CURRENT key itself → `oldIrkSignature`, a second
  //     signature over these same canonical bytes by the registered
  //     IRK. That is the key-file / device-pair recovery route (the
  //     user holds the UMK seed, so they can derive the registered key
  //     and sign with it). Possession of the registered key IS account
  //     ownership — it already authorizes every IRK-signed op — so it
  //     is the strongest of the three, and it is the one credential an
  //     attacker provably cannot hold.
  //   - none of those → the recovery is REFUSED (409). There is nothing to
  //     prove, and no veto downstream: `/re-pair/object` is self-cancel
  //     only, so a grace-only initiate had no owner-side brake at all.
  //     A name whose credentials are all lost stays reserved and
  //     unusable by design — it does not become takeable.
  // Only a CONFIRMED secret is a credential: a begun enrolment waits in the
  // pending columns (migration 0160) and never reaches this one, and a row
  // with no `totpEnrolledAt` is not counted either (security report F2).
  const confirmedTotpSecret = userRec.totpEnrolledAt != null ? userRec.totpSecretEncrypted : undefined;
  const hasTotpSecret = !!confirmedTotpSecret;
  // Mirrors totp.ts parseRecoveryCodesJson (which stays module-
  // internal): an unparsable / empty column means "nothing enrolled".
  let hasRecoveryCodes = false;
  if (userRec.recoveryCodesHashesJson) {
    try {
      const rows = JSON.parse(userRec.recoveryCodesHashesJson) as unknown;
      hasRecoveryCodes = Array.isArray(rows) && rows.length > 0;
    } catch {
      hasRecoveryCodes = false;
    }
  }
  // Fail CLOSED when the recovery-escrow dep or the proof secret is
  // unwired: without them we cannot tell whether a cloud-recovery
  // credential exists, let alone verify a proof of it. A TOTP-enrolled
  // account is unaffected — its credential is readable from the
  // username row, so it can still recover during such a deployment.
  const canCheckRecoveryCredential = !!deps.webauthnRecovery && !!deps.recoveryProofSecret;
  if (!canCheckRecoveryCredential && !hasTotpSecret && !hasRecoveryCodes) {
    return {
      status: 503,
      body: {
        error: "recovery credential verification is unavailable; cannot authorize a re-pair",
        reason: "recovery-proof-unavailable",
      },
    };
  }

  const recoveryRec = deps.webauthnRecovery
    ? await deps.webauthnRecovery.get(r.username)
    : null;
  // A record without the passkey's key pre-dates the passkey check and
  // cannot authorize anything — the same refusal the gated fetch gives it
  // ("set up cloud recovery again"). The proof is bound to the stored
  // wrapped key, so a later setup retires it.
  const recoveryCredentialHashHex =
    canCheckRecoveryCredential && recoveryRec?.passkey
      ? await recoveryRecordBinding(recoveryRec.wrappedUmkB64)
      : null;
  // Multi-device recovery stays TOTP-gated: its 24h grace (vs 3 days)
  // is priced on the stronger factor, so a recovery-credential proof
  // must not be able to buy the shorter window.
  const acceptRecoveryCredential = !isMultiDevice && !!recoveryCredentialHashHex;

  // ── The registered-key credential, checked FIRST. ──
  // A second signature over these same canonical bytes by the account's
  // CURRENT key. Whoever holds the UMK seed can derive that key, which
  // is how the key-file and device-pair recovery routes prove ownership
  // — and why they keep working on an account with no cloud escrow and
  // no TOTP. It is also the strongest of the credentials: possession of
  // the registered IRK already authorizes every IRK-signed operation,
  // so accepting it here grants nothing new.
  let registeredKeyProven = false;
  const adminPinned = !!userRec.adminRootPubHex && !userRec.isDemo;
  if (adminPinned && typeof b?.adminSignature === "string" && b.adminSignature.length > 0) {
    const adminSig = b.adminSignature;
    if (!/^[0-9a-f]{128}$/i.test(adminSig)) return malformed("invalid hex");
    const authz = await authorizeSensitiveComOp(
      { ...(deps.deviceCapabilityGrants ? { grants: deps.deviceCapabilityGrants } : {}), now },
      { username: r.username.toLowerCase(), userRec, verifyWith: (pub) => verifyRePairInitiate(claim, hexToBytes(adminSig), hexToBytes(pub)) },
    );
    if (!authz.ok) {
      return { status: 401, body: { error: "adminSignature does not verify under an admin of the account", reason: "bad-admin-proof", accountType } };
    }
    // An admin started it: the strongest credential there is, and the admin's own veto does not hold it back.
    registeredKeyProven = true;
  } else if (typeof b?.oldIrkSignature === "string" && b.oldIrkSignature.length > 0) {
    let oldSig: Uint8Array;
    try {
      oldSig = hexToBytes(b.oldIrkSignature);
    } catch {
      return malformed("invalid hex");
    }
    // Verified against the STORED pub, not the body's copy of it (they
    // were already compared above, but the stored row stays the source
    // of truth so this can't drift into self-certification).
    if (!verifyRePairInitiate(claim, oldSig, hexToBytes(userRec.irkPubHex))) {
      return {
        status: 401,
        body: {
          error: "oldIrkSignature does not verify under the account's registered IRK",
          reason: "bad-registered-key-proof",
          accountType,
        },
      };
    }
    // Every device of the account can derive the registered key, so on an account that pins an admin root it
    // proves membership, not ownership, and is no credential there: an admin signs `adminSignature` instead, or
    // the recovery shows TOTP, a recovery code or the cloud-recovery passkey.
    if (!adminPinned) registeredKeyProven = true;
  }

  const enrolledMethods: Array<
    "totp" | "recovery-code" | "recovery-credential" | "registered-key"
  > = [
    ...(hasTotpSecret ? (["totp"] as const) : []),
    ...(hasRecoveryCodes ? (["recovery-code"] as const) : []),
    ...(acceptRecoveryCredential ? (["recovery-credential"] as const) : []),
  ];

  if (!registeredKeyProven && enrolledMethods.length === 0) {
    // No credential ⇒ no recovery. Audited so a probe against an
    // unprotected account is visible in the owner's Activity feed
    // rather than silent.
    if (deps.auditEvents) {
      await recordAuditEvent(
        { auditEvents: deps.auditEvents },
        {
          username: r.username.toLowerCase(),
          eventKind: "re-pair-refused-no-credential",
          detail: "Recovery attempt refused — no recovery credential is enrolled on this account",
          devicePrefix: r.newIrkPub.slice(0, 8),
          postedAt: now(),
          accountTypeAtEvent: accountType,
          recoveryMethod: "none",
        },
      );
    }
    return {
      status: 409,
      body: {
        error:
          "this account has no recovery credential enrolled; recovery is credential-only. Use a device that is still signed in, or import its key file.",
        reason: "no-credential",
        accountType,
        // The route that is always available to whoever actually holds
        // the account's key material.
        credentialRequired: ["registered-key"],
      },
    };
  }

  // A proven registered key IS the authorization; nothing further to
  // collect. Otherwise one of the enrolled credentials must be shown.
  const proofRequired = !registeredKeyProven;
  // What the 401 advertises back to the client so it can prompt for
  // the right thing. Multi always advertises both code methods (the
  // multi flow has historically accepted either); single advertises
  // exactly what's enrolled. `registered-key` is appended because it
  // is always an option for a caller holding the account's key file.
  const credentialRequired: Array<
    "totp" | "recovery-code" | "recovery-credential" | "registered-key"
  > = isMultiDevice
    ? ["totp", "recovery-code"]
    : [...enrolledMethods, "registered-key" as const];

  // v1.2 — when a proof is required (multi-device, or single-device
  // with an enrolled credential), the body MUST carry a totpProof
  // beside the signed envelope. Phase 3 swapped the Phase 2
  // structural-only check for real verification: TOTP codes are
  // validated against the decrypted stored secret with a ±1 period
  // window; recovery codes are argon2id-verified against the stored
  // hash array AND atomically CAS-consumed so a single code can never
  // be replayed.
  //
  // The KEK is the production switch: when `totpKekHex` is wired we
  // run the real path; when absent (early-deploy / dev) we fall back
  // to the Phase 2 structural-only check so the call-sites that
  // haven't been updated to pass `totpKekHex` still work. Once
  // `FLAGSHIP_TOTP_KEK` is set in production, the structural fallback
  // never fires.
  let totpProofConsumed = false;
  /** The credential this initiate spent, remembered so it is used once (security report F3). */
  let credentialUse: { digestHex: string; expiresAt: number } | null = null;
  let recoveryMethodUsed: "totp" | "recovery-code" | "recovery-credential" | "registered-key" =
    registeredKeyProven ? "registered-key" : "totp";
  if (registeredKeyProven) {
    totpProofConsumed = true;
  } else if (proofRequired) {
    const proof = b?.totpProof as { code?: unknown; method?: unknown } | undefined;
    const structuralCodeProof =
      !!proof &&
      typeof proof.code === "string" &&
      proof.code.length > 0 &&
      (proof.method === "totp" || proof.method === "recovery");
    // The recovery-session token the gated wrapped-UMK fetch minted.
    // Accepted as `{ token }` (what the fetch returns verbatim) or as a
    // bare string, so a client can forward either shape.
    const presented = (b as { recoveryProof?: unknown })?.recoveryProof;
    const recoveryToken =
      presented && typeof presented === "object"
        ? (presented as { token?: unknown }).token
        : presented;
    const hasCodeMethod = hasTotpSecret || hasRecoveryCodes;

    if (!(hasCodeMethod && structuralCodeProof) && !(acceptRecoveryCredential && typeof recoveryToken === "string")) {
      // Same wire shape for every account type (the multi-device
      // clients already key their prompt-and-retry off this 401; the
      // "totpProof" substring + `credentialRequired` let single reuse
      // that handling verbatim — a single account whose only credential
      // is the cloud-recovery passphrase gets `["recovery-credential"]`
      // and should re-run the gated fetch rather than prompt for a code).
      return {
        status: 401,
        body: {
          error: isMultiDevice
            ? "totpProof required for multi-device recovery"
            : hasCodeMethod
              ? "totpProof required for single-device recovery (a second factor is enrolled)"
              : "recoveryProof required: complete the cloud-recovery passphrase step, then retry",
          accountType,
          credentialRequired,
        },
      };
    }

    if (!(hasCodeMethod && structuralCodeProof)) {
      // ── Recovery-credential path (single-device). ──
      // The binding comes from OUR stored row, never from the body, so
      // the caller cannot choose what their token is checked against.
      const verdict = await verifyRecoveryProof(
        recoveryToken,
        { username: r.username, recordBindingHex: recoveryCredentialHashHex! },
        deps.recoveryProofSecret!,
        { now: now() },
      );
      if (!verdict.ok) {
        return {
          status: 401,
          body: {
            error: "invalid or expired recoveryProof",
            reason: verdict.reason,
            accountType,
            credentialRequired,
          },
        };
      }
      totpProofConsumed = true;
      recoveryMethodUsed = "recovery-credential";
      credentialUse = {
        digestHex: digestHex(`flagship/re-pair-credential-used/v1|recovery-proof|${r.username.toLowerCase()}|${recoveryToken as string}`),
        expiresAt: now() + maxAgeMs + USED_MARGIN_MS,
      };
    } else if (deps.totpKekHex) {
      // ── TOTP / recovery-code path. ──
      // `structuralCodeProof` already established the shape; re-read
      // the narrowed values for the verifier.
      const code = proof!.code as string;
      // Real verification path (Phase 3).
      // Rate-limit the per-username verify counter so a brute-force
      // attempt against the TOTP code is bounded.
      const peek = peekVerifyAttempts(r.username, now());
      if (peek.tripped) {
        const retryAfterMs = Math.max(0, 15 * 60_000 - (now() - peek.windowStart));
        return {
          status: 429,
          body: {
            error: "too many TOTP verify attempts",
            retryAfterMs,
            retryAfterSec: Math.ceil(retryAfterMs / 1000),
          },
        };
      }
      const verdict = await validateTotpCode({
        code,
        totpSecretEncrypted: confirmedTotpSecret,
        recoveryCodesHashesJson: userRec.recoveryCodesHashesJson,
        kekHex: deps.totpKekHex,
        now: now(),
      });
      if (!verdict.valid) {
        const post = recordVerifyAttempt(r.username, now());
        // Dedup'd by claimFailedRateAlertSlot — /totp/verify and the
        // re-pair gate share the same verifyAttemptStore.
        await fireFailedRateAlertIfDue(deps, r.username, now(), deps.pushFanout);
        return {
          status: 401,
          body: {
            error: "invalid TOTP proof",
            remainingAttempts: post.remaining,
          },
        };
      }
      // If the proof was a recovery code, consume it ATOMICALLY now.
      // Two parallel re-pairs racing the same code: only one of the
      // CAS calls in `consumeRecoveryCode` wins; the loser sees the
      // code already gone and 401s.
      if (verdict.method === "recovery") {
        const consume = await consumeRecoveryCode(
          { usernames: deps.usernames },
          r.username,
          code,
        );
        if (!consume.consumed) {
          return {
            status: 401,
            body: {
              error: "recovery code already consumed",
              reason: consume.reason,
            },
          };
        }
        // v1.2 Phase 5 — record the single-use consumption.
        if (deps.auditEvents) {
          await recordAuditEvent(
            { auditEvents: deps.auditEvents },
            {
              username: r.username.toLowerCase(),
              eventKind: "recovery-code-consumed",
              detail: "Recovery code used during re-pair",
              devicePrefix: "",
              postedAt: now(),
              accountTypeAtEvent: accountType,
              recoveryMethod: "recovery-code",
            },
          );
        }
      }
      totpProofConsumed = true;
      recoveryMethodUsed = verdict.method === "recovery" ? "recovery-code" : "totp";
      // A recovery code is already spent above; a TOTP code would pass again for about a minute.
      if (verdict.method === "totp") {
        credentialUse = {
          digestHex: digestHex(`flagship/re-pair-credential-used/v1|totp|${r.username.toLowerCase()}|${code}`),
          expiresAt: now() + TOTP_USED_MS,
        };
      }
    } else {
      // No KEK ⇒ the stored TOTP secret cannot be decrypted, so the
      // presented code cannot be checked against anything. This used
      // to fall back to a STRUCTURAL-ONLY check ("is it a non-empty
      // string?"), which accepts any six characters — i.e. it turned
      // the second factor into a formality on exactly the accounts
      // that enrolled one. Fail closed instead; `FLAGSHIP_TOTP_KEK`
      // is set in production, so this is a dev/mis-deploy path.
      return {
        status: 503,
        body: {
          error: "TOTP verification is unavailable; cannot authorize a re-pair",
          reason: "totp-kek-unavailable",
        },
      };
    }
  }

  // Recovery-lock release: pending_re_pairs.username is the PK, so the
  // INSERT below fails with "re-pair already pending" if ANY row exists
  // for this cloud — that's the lock that prevents two simultaneous
  // recoveries from racing. But the row sticks around after veto (the
  // veto handler only stamps objected_at) and after expiry (the cron
  // alert scheduler doesn't delete), which would leave the cloud
  // permanently locked from any future legitimate recovery. Sweep dead
  // rows here, on the next initiate, so the lock releases naturally
  // when a dispute resolves but stays armed during a live one.
  //
  // A row is "dead" if either: (a) it was vetoed (objectedAt != null),
  // OR (b) its COMPLETION window passed without a successful complete
  // (completesAt + RE_PAIR_COMPLETE_WINDOW_MS <= now). Note the
  // predicate is the completion deadline, NOT completesAt: the
  // legitimate flow is initiate → wait out the grace → complete, so a
  // row between completesAt and the completion deadline is exactly a
  // LIVE recovery awaiting its /complete call — sweeping it here would
  // let a second initiate evict a recovery that's about to land. This
  // matches handleCompleteRePair's acceptance window exactly: a row is
  // either completable (lock held, 409 on initiate) or dead (swept).
  // A live dispute / live completable recovery holds the lock: refuse before the
  // single-use claim below, so a client that retries later can send the same envelope.
  if (existing && !existingDead) return conflict("re-pair already pending");

  // (b2) Single use: this envelope, and the credential it spent, are accepted once. A
  // stranger who saw the envelope cannot send it again after the recoverer cancels, an
  // admin vetoes or the row ends some other way.
  const envelopeFresh = await deps.pendingRePairs.claimInitiate(
    digestHex(rePairInitiateBytes(claim)),
    r.issuedAt + maxAgeMs + USED_MARGIN_MS,
    now(),
  );
  if (!envelopeFresh) {
    return rePairRefusal(409, "re-pair-replay", "this recovery request was already used");
  }
  if (credentialUse && !(await deps.pendingRePairs.claimInitiate(credentialUse.digestHex, credentialUse.expiresAt, now()))) {
    return rePairRefusal(409, "re-pair-credential-used", "this code or recovery step was already used for a recovery request");
  }

  if (existing && existingDead) {
    await deps.pendingRePairs.delete(r.username);
  }

  const insert = await deps.pendingRePairs.initiate({
    username: r.username,
    newIrkPubHex: r.newIrkPub,
    oldIrkPubHex: r.oldIrkPub,
    initiatedAt: now(),
    completesAt: now() + graceMs,
    graceSeconds: Math.floor(graceMs / 1000),
    totpRequired,
    totpProofConsumed,
    offlineAlertMs: RE_PAIR_OFFLINE_ALERT_MS,
    // v1.2 Phase 5 — we fire T+0 synchronously below; stamp the bit
    // so the cron's next sweep doesn't double-fire it. (The cron's
    // own catch-up still fires T+0 if push fan-out wasn't wired
    // here, because the bit isn't stamped if push fan-out failed.)
    alertsFiredBitmap: ALERT_BIT_T0,
    // Kept so the account's boxes can check the re-pair themselves.
    proof: {
      issuedAt: r.issuedAt,
      newIrkSignature: b.signature,
      ...(registeredKeyProven && typeof b.oldIrkSignature === "string"
        ? { oldIrkSignature: b.oldIrkSignature }
        : {}),
    },
  });
  if (!insert.ok) return conflict(insert.reason);

  // The accepted initiate lands in the owner's Activity feed naming the
  // credential that authorized it. A recovery the owner did not start
  // is now impossible without one of their credentials — this is how
  // they SEE which one was used.
  if (deps.auditEvents) {
    await recordAuditEvent(
      { auditEvents: deps.auditEvents },
      {
        username: r.username.toLowerCase(),
        eventKind: "re-pair-initiated",
        detail: `Recovery started, authorized by ${
          recoveryMethodUsed === "recovery-credential"
            ? "the cloud-recovery passphrase"
            : recoveryMethodUsed === "recovery-code"
              ? "a recovery code"
              : recoveryMethodUsed === "registered-key"
                ? "this account's current key"
                : "a TOTP code"
        }`,
        devicePrefix: r.newIrkPub.slice(0, 8),
        postedAt: now(),
        accountTypeAtEvent: accountType,
        recoveryMethod: recoveryMethodUsed,
      },
    );
  }


  // v1.2 Phase 5 — fire the T+0 alert push immediately. If the
  // pushFanout dep isn't wired, the cron scheduler picks up rows
  // with bit 0 set (we stamped it above) and skips T+0 — that's
  // the v1.1 baseline behaviour. With pushFanout wired we hand the
  // user's full set of trusted devices a "new device is trying to
  // take over" notification right away.
  if (deps.pushFanout && deps.pushTokens) {
    try {
      const targets = await deps.pushTokens.listByUser(r.username);
      if (targets.length > 0) {
        await deps.pushFanout({
          username: r.username.toLowerCase(),
          targets: targets.map((p) => ({
            tokenId: p.tokenId,
            platform: p.platform,
            providerToken: p.providerToken,
          })),
          payload: {
            category: "re-pair-initiated",
            title: "Account recovery started",
            body:
              "A device used one of your recovery credentials to start taking over this account. Tap to review.",
            deepLink: appRouteLink("account/re-pair", { u: r.username.toLowerCase() }),
            meta: {
              eventKind: "re-pair-initiated",
              completesAt: now() + graceMs,
              graceSeconds: Math.floor(graceMs / 1000),
              accountType,
            },
          },
        });
      }
    } catch {
      // Swallow — push fan-out failure must not break the initiate;
      // the cron scheduler will retry on its next sweep IF the bit
      // wasn't stamped. We stamped it (above) so the cron skips T+0;
      // this trade is fine because the initiator already saw 200 and
      // the user's other devices learn through the audit feed.
    }
  }
  return {
    status: 200,
    body: {
      ok: true,
      completesAt: now() + graceMs,
      graceMs,
      // Phase 2 surfaces the account-type back to the client so the
      // mobile UI (Phase 4) can render the correct copy ("7-day
      // grace" vs "24h grace + TOTP"). Quarantine-on-admit length
      // is also returned so the new device can show the "you're
      // approved but can't kick others for N days" hint.
      accountType,
      totpRequired,
      quarantineMs,
      /** Which enrolled credential authorized this initiate. */
      credentialUsed: recoveryMethodUsed,
    },
  };
}

/**
 * POST /api/users/:u/re-pair/veto — an active admin rejects a pending recovery
 * (SECURITY-HARDENING-PLAN.md 10.6 / N04). Signed by the account's pinned admin root; the
 * phone asks for a biometric before signing and shows the attempt first. The veto cancels
 * this attempt, and the vetoed new key may not start another for a day
 * (`RE_PAIR_VETO_BLOCK_MS`, security report F3); a retry after that, or with another key,
 * starts a fresh full wait, and recovery is never disabled.
 * The pending device cannot veto its own attempt this way, cannot shorten the wait and
 * gets no authority from it: the veto is accepted only from the pinned admin key.
 */
export async function handleVetoRePair(
  deps: RePairDeps,
  username: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;
  const b = body as { request?: Record<string, unknown>; signature?: unknown };
  const r = b?.request ?? {};
  if (
    typeof r.username !== "string" || typeof r.newIrkPub !== "string" || typeof r.vetoerPub !== "string" ||
    typeof r.initiatedAt !== "number" || typeof r.completesAt !== "number" || typeof r.issuedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.username.toLowerCase() !== username.toLowerCase()) return forbidden("username / url mismatch");
  if (Math.abs(now() - r.issuedAt) > maxAgeMs) return forbidden("stale request");

  const pending = await deps.pendingRePairs.get(username);
  if (!pending) return notFound("no pending re-pair");
  if (
    pending.newIrkPubHex.toLowerCase() !== r.newIrkPub.toLowerCase() ||
    pending.initiatedAt !== r.initiatedAt ||
    pending.completesAt !== r.completesAt
  ) {
    return conflict("the veto names a different recovery attempt");
  }
  const userRec = await deps.usernames.get(username);
  const adminPin = userRec?.adminRootPubHex?.toLowerCase();
  if (!adminPin) return forbidden("this account has no pinned admin key to veto with");
  // The admin root, or a device holding an admin grant, vetoes (docs/account-key-rotation.md "Admins by grant").
  const vetoer = r.vetoerPub.toLowerCase();
  if (
    vetoer !== adminPin &&
    !(await authorizeSensitiveComOp(
      { ...(deps.deviceCapabilityGrants ? { grants: deps.deviceCapabilityGrants } : {}), now },
      { username: username.toLowerCase(), userRec: userRec!, verifyWith: (pub) => pub === vetoer },
    )).ok
  ) return forbidden("only an active admin can veto a recovery");

  let claim: RePairVeto;
  let sig: Uint8Array;
  try {
    claim = {
      username: r.username,
      newIrkPub: hexToBytes(r.newIrkPub),
      initiatedAt: r.initiatedAt,
      completesAt: r.completesAt,
      vetoerPub: hexToBytes(r.vetoerPub),
      issuedAt: r.issuedAt,
    };
    sig = hexToBytes(b.signature);
  } catch {
    return malformed("invalid hex");
  }
  if (!verifyRePairVeto(claim, sig)) return forbidden("invalid signature");

  // A veto that arrives after the deadline but before completion still wins; the
  // ledger decides by the atomic claim, not by the clock.
  if (!(await deps.pendingRePairs.veto(username, now(), r.vetoerPub.toLowerCase(), b.signature))) {
    return conflict("this recovery was already cancelled or completed");
  }
  // The vetoed key may not start again for a day (security report F3). The vetoed row
  // carries the same rule while it exists; this keeps it after the row is replaced.
  try {
    await deps.pendingRePairs.blockVetoedKey(username, pending.newIrkPubHex, now() + RE_PAIR_VETO_BLOCK_MS);
  } catch {
    /* the veto itself landed; the row still blocks the key until it is replaced */
  }
  if (deps.auditEvents) {
    await recordAuditEvent(
      { auditEvents: deps.auditEvents },
      {
        username: username.toLowerCase(),
        eventKind: "re-pair-vetoed",
        detail: "An admin rejected the recovery attempt; it will not complete",
        devicePrefix: pending.newIrkPubHex.slice(0, 8),
        postedAt: now(),
      },
    );
  }
  if (deps.pushFanout && deps.pushTokens) {
    try {
      const targets = await deps.pushTokens.listByUser(username);
      if (targets.length > 0) {
        await deps.pushFanout({
          username: username.toLowerCase(),
          targets: targets.map((p) => ({ tokenId: p.tokenId, platform: p.platform, providerToken: p.providerToken })),
          payload: {
            category: "re-pair-initiated",
            title: "Account recovery rejected",
            body: "An admin rejected the recovery attempt. It will not complete.",
            deepLink: appRouteLink("account/re-pair", { u: username.toLowerCase() }),
            meta: { eventKind: "re-pair-vetoed" },
          },
        });
      }
    } catch {
      /* the veto is recorded; push is a wake-up hint only */
    }
  }
  return { status: 200, body: { ok: true, vetoed: true } };
}

export async function handleObjectRePair(
  deps: RePairDeps,
  username: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;

  const b = body as { request?: Record<string, unknown>; signature?: unknown };
  const r = b?.request ?? {};
  if (
    typeof r.username !== "string" ||
    typeof r.newIrkPub !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.username.toLowerCase() !== username.toLowerCase()) {
    return forbidden("username / url mismatch");
  }
  if (Math.abs(now() - r.issuedAt) > maxAgeMs) {
    return forbidden("stale request");
  }

  const pending = await deps.pendingRePairs.get(r.username);
  if (!pending) return notFound("no pending re-pair");
  // newIrkPub in the body must match the pending row's newIrkPub —
  // defends against replaying an old objection against a fresh re-pair.
  if (pending.newIrkPubHex.toLowerCase() !== r.newIrkPub.toLowerCase()) {
    return conflict("newIrkPub does not match the pending re-pair");
  }

  let newIrkPub: Uint8Array;
  let sig: Uint8Array;
  try {
    newIrkPub = hexToBytes(r.newIrkPub);
    sig = hexToBytes(b.signature);
  } catch {
    return malformed("invalid hex");
  }
  const claim: RePairObject = { username: r.username, newIrkPub, issuedAt: r.issuedAt };
  // SELF-CANCEL ONLY: the NEW IRK (the recoverer's own key) signs.
  //
  // Earlier model accepted OLD-IRK signatures here, treating /object
  // as "existing-device veto." That gives a device-thief the power
  // to block the legitimate owner's recovery from a fresh device.
  // Since device-possession is often correlated with credential-
  // possession (laptop thief usually also gets the iCloud keychain),
  // the OLD-IRK veto power is a NET-NEGATIVE for security.
  //
  // New model: credentials (iCloud + 2FA) are the sole gate for
  // recovery. Once initiated, recovery is INEVITABLE at T+grace.
  // /object only exists as an UNDO for the recoverer themselves
  // ("oops, I started recovery on the wrong device, let me cancel").
  // Verifying against newIrkPub closes the device-thief vector
  // while preserving the accidental-self-cancel UX.
  //
  // See docs/v1.2-security-cascade.md "Recovery threat model" for
  // the full reasoning.
  if (!verifyRePairObject(claim, sig, newIrkPub)) {
    return forbidden("invalid signature");
  }

  await deps.pendingRePairs.object(r.username, now());
  return { status: 200, body: { ok: true, objected: true } };
}

/**
 * Body shape for /api/users/:u/re-pair/complete.
 *
 * `request` + `signature` are a `RePairComplete` envelope signed by the
 * NEW IRK and are REQUIRED. The endpoint used to be a bare public POST
 * ("idempotent, nothing to authorize"), which let any passer-by fire
 * the swap the moment a pending row ripened. The swap target is still
 * read from the pending row — a signature cannot redirect it — so this
 * is strictly "only the key being installed may say go".
 *
 * `refreshedGrants` is only meaningful when the cloud's
 * `recovery_wipe_policy === 'graceful'`. Each entry is a fresh
 * DeviceCapabilityGrant signed by the NEW IRK (whose private key
 * lives on the recovering device, so server-side re-signing is
 * impossible); the handler verifies under the new IRK pub that just
 * landed via `swapIrkPub`, confirms each `devicePubKey` maps to an
 * existing active grant for the user, refuses any scope inflation
 * (refreshed scopes MUST be a SUBSET of the old grant's scopes), and
 * persists the new rows before revoking the old ones. See
 * docs/v1.2-security-cascade.md §"Recovery wipe policy".
 */
export interface CompleteRePairBody {
  /** `RePairComplete` envelope fields; `newIrkPub` must equal the pending row's. */
  request?: {
    username?: unknown;
    newIrkPub?: unknown;
    issuedAt?: unknown;
  };
  /** Ed25519 signature over the canonical RePairComplete bytes, hex. */
  signature?: unknown;
  refreshedGrants?: Array<{
    grantId: string;
    deviceId: string;
    devicePubKey: string;
    scopes: string[];
    issuedAt: number;
    expiresAt: number;
    signature: string;
    /** The new IRK's hybrid companion over the grant (pq-suites.md §20); boxes verify it. */
    pqSignature?: unknown;
  }>;
}

/**
 * Validate `refreshedGrants` against the user's existing active
 * DeviceCapabilityGrants. Returns `{ ok: true, pairs }` where each
 * pair is `{ next, old }` so the caller can atomically persist next +
 * revoke old. Returns `{ ok: false, status, error }` on any mismatch.
 *
 * - Each refreshed grant's signature MUST verify under the NEW IRK pub.
 * - Each refreshed `devicePubKey` MUST match an existing active grant
 *   for the user (no new-device admission via the re-sign path).
 * - Refreshed `scopes` MUST be a SUBSET of the old grant's scopes (no
 *   privilege escalation).
 * - Refreshed `deviceId` MUST equal the old grant's label (renaming
 *   a device under the new IRK is its own /device-grants/mint flow).
 */
async function validateRefreshedGrants(
  storage: DeviceCapabilityGrantStorage,
  username: string,
  newIrkPubBytes: Uint8Array,
  refreshed: NonNullable<CompleteRePairBody["refreshedGrants"]>,
): Promise<
  | { ok: true; pairs: Array<{ next: DeviceCapabilityGrantRecord; old: DeviceCapabilityGrantRecord }> }
  | { ok: false; status: number; error: string }
> {
  const validScopes = new Set<string>(DEVICE_SCOPES);
  const existing = (await storage.listForUser(username)).filter(
    (g) => g.revokedAt === null,
  );
  const byDevicePub = new Map<string, DeviceCapabilityGrantRecord>();
  for (const g of existing) byDevicePub.set(g.devicePubHex.toLowerCase(), g);

  const seenDevicePubs = new Set<string>();
  const pairs: Array<{ next: DeviceCapabilityGrantRecord; old: DeviceCapabilityGrantRecord }> = [];

  for (const rg of refreshed) {
    if (
      typeof rg.grantId !== "string" ||
      rg.grantId.length === 0 ||
      typeof rg.deviceId !== "string" ||
      typeof rg.devicePubKey !== "string" ||
      typeof rg.issuedAt !== "number" ||
      typeof rg.expiresAt !== "number" ||
      typeof rg.signature !== "string" ||
      !Array.isArray(rg.scopes)
    ) {
      return { ok: false, status: 400, error: "malformed refreshedGrant entry" };
    }
    const scopes: DeviceScope[] = [];
    for (const s of rg.scopes) {
      if (typeof s !== "string" || !validScopes.has(s)) {
        return {
          ok: false,
          status: 400,
          error: `refreshedGrant carries unknown scope: ${String(s)}`,
        };
      }
      scopes.push(s as DeviceScope);
    }
    const devPubLower = rg.devicePubKey.toLowerCase();
    if (seenDevicePubs.has(devPubLower)) {
      return {
        ok: false,
        status: 400,
        error: "refreshedGrants contain duplicate devicePubKey",
      };
    }
    seenDevicePubs.add(devPubLower);

    const old = byDevicePub.get(devPubLower);
    if (!old) {
      return {
        ok: false,
        status: 403,
        error: "refreshedGrant devicePubKey does not match an existing active grant",
      };
    }
    if (old.deviceId !== rg.deviceId) {
      return {
        ok: false,
        status: 403,
        error: "refreshedGrant deviceId must match the existing grant's label",
      };
    }
    // No scope inflation. Refreshed scopes MUST be a subset of the
    // old grant's scopes — the recovering admin can re-sign an
    // existing grant, NOT escalate a family member to a power they
    // never had.
    let oldScopes: DeviceScope[];
    try {
      oldScopes = JSON.parse(old.scopesJson) as DeviceScope[];
    } catch {
      return {
        ok: false,
        status: 500,
        error: "existing grant row corrupted",
      };
    }
    const oldScopeSet = new Set(oldScopes);
    for (const s of scopes) {
      if (!oldScopeSet.has(s)) {
        return {
          ok: false,
          status: 403,
          error: `refreshedGrant inflates scope "${s}" not on the existing grant`,
        };
      }
    }

    let devicePubBytes: Uint8Array;
    let sigBytes: Uint8Array;
    try {
      devicePubBytes = hexToBytes(rg.devicePubKey);
      sigBytes = hexToBytes(rg.signature);
    } catch {
      return { ok: false, status: 400, error: "refreshedGrant has invalid hex" };
    }
    const grant: DeviceCapabilityGrant = {
      grantId: rg.grantId,
      username,
      deviceId: rg.deviceId,
      devicePubKey: devicePubBytes,
      scopes,
      issuedAt: rg.issuedAt,
      expiresAt: rg.expiresAt,
    };
    if (!verifyDeviceCapabilityGrant(grant, sigBytes, newIrkPubBytes)) {
      return {
        ok: false,
        status: 403,
        error: "refreshedGrant signature does not verify under the new IRK",
      };
    }
    const pq = grantPqSignatureJson(rg.pqSignature);
    if (pq === null) return { ok: false, status: 400, error: "refreshedGrant pqSignature must be { suite, signature }" };
    const next: DeviceCapabilityGrantRecord = {
      grantId: rg.grantId,
      username: username.toLowerCase(),
      deviceId: rg.deviceId,
      devicePubHex: devPubLower,
      scopesJson: JSON.stringify(scopes),
      issuedAt: rg.issuedAt,
      expiresAt: rg.expiresAt,
      signatureHex: rg.signature.toLowerCase(),
      revokedAt: null,
      ...(pq ? { pqSignatureJson: pq } : {}),
    };
    pairs.push({ next, old });
  }
  return { ok: true, pairs };
}

export async function handleCompleteRePair(
  deps: RePairDeps,
  username: string,
  body?: CompleteRePairBody,
): Promise<HandlerResponse> {
  // Signed by the NEW IRK — the key this call installs. Idempotent
  // either way: if we've already swapped, the pending row is gone and
  // we return 404; otherwise we check the completion conditions and
  // either swap or say why we can't.
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;
  const quarantineMs = deps.quarantineMs ?? RE_PAIR_QUARANTINE_MS;
  const pending = await deps.pendingRePairs.get(username);
  if (!pending) return notFound("no pending re-pair");

  // ── Authorize the finalization. ──
  // The row names the key to install; this proves the caller holds it.
  // Order matters: we authorize BEFORE reporting objected / too-early /
  // expired, so an unauthenticated caller can't use the status codes to
  // probe another account's recovery timeline.
  const cb = body as CompleteRePairBody | undefined;
  const cr = cb?.request;
  if (
    typeof cr?.username !== "string" ||
    typeof cr?.newIrkPub !== "string" ||
    typeof cr?.issuedAt !== "number" ||
    typeof cb?.signature !== "string"
  ) {
    return {
      status: 401,
      body: {
        error: "a RePairComplete envelope signed by the new IRK is required",
        reason: "signature-required",
      },
    };
  }
  if (cr.username.toLowerCase() !== username.toLowerCase()) {
    return forbidden("username / url mismatch");
  }
  if (Math.abs(now() - cr.issuedAt) > maxAgeMs) {
    return forbidden("stale request");
  }
  if (cr.newIrkPub.toLowerCase() !== pending.newIrkPubHex.toLowerCase()) {
    return forbidden("newIrkPub does not match the pending re-pair");
  }
  let completeNewIrkPub: Uint8Array;
  let completeSig: Uint8Array;
  try {
    completeNewIrkPub = hexToBytes(cr.newIrkPub);
    completeSig = hexToBytes(cb.signature);
  } catch {
    return malformed("invalid hex");
  }
  const completeClaim: RePairComplete = {
    username: cr.username,
    newIrkPub: completeNewIrkPub,
    issuedAt: cr.issuedAt,
  };
  // Verified against the PENDING ROW's key (via the equality check
  // above), never against a key the body chose on its own.
  if (!verifyRePairComplete(completeClaim, completeSig, completeNewIrkPub)) {
    return forbidden("invalid signature");
  }
  if (pending.objectedAt) {
    return {
      status: 409,
      body: {
        error: pending.vetoedByHex ? "re-pair was vetoed by an admin" : "re-pair was objected (cancelled by the recoverer)",
        reason: pending.vetoedByHex ? "vetoed" : "objected",
        objectedAt: pending.objectedAt,
      },
    };
  }
  if (pending.completesAt > now()) {
    return {
      status: 425, // Too Early
      body: {
        error: "grace window has not elapsed",
        completesAt: pending.completesAt,
        secondsRemaining: Math.ceil((pending.completesAt - now()) / 1000),
      },
    };
  }
  // #52 follow-up — upper bound on completability. Without this, a row
  // whose grace elapsed was completable FOREVER (the stale-row hole:
  // an abandoned pending row from old testing could be "completed"
  // months later, making a takeover look like it skipped the grace).
  // A pending row is completable only inside
  // [completesAt, completesAt + RE_PAIR_COMPLETE_WINDOW_MS); past the
  // deadline it's dead — 410 Gone, sweep, audit.
  const completeWindowMs = deps.completeWindowMs ?? RE_PAIR_COMPLETE_WINDOW_MS;
  const completionDeadline = pending.completesAt + completeWindowMs;
  if (now() >= completionDeadline) {
    await deps.pendingRePairs.delete(username);
    if (deps.auditEvents) {
      await recordAuditEvent(
        { auditEvents: deps.auditEvents },
        {
          username: username.toLowerCase(),
          eventKind: "re-pair-expired",
          detail: "Stale recovery expired uncompleted — completion window passed; row swept",
          devicePrefix: pending.newIrkPubHex.slice(0, 8),
          postedAt: now(),
        },
      );
    }
    return {
      status: 410, // Gone
      body: {
        error: "re-pair completion window has expired; start a new recovery",
        completesAt: pending.completesAt,
        completionDeadline,
      },
    };
  }

  // v2.1 (W6) — read the cloud's wipe policy BEFORE the swap so we
  // can pre-validate refreshedGrants under the incoming new IRK pub.
  // The handler defaults absent/legacy rows to 'graceful'.
  const userRecBefore = await deps.usernames.get(username);
  const wipePolicy = userRecBefore?.recoveryWipePolicy ?? "graceful";

  // Pre-validate refreshedGrants up-front (under the pending row's
  // newIrkPubHex — which is what the swap is about to install). A
  // validation failure here returns BEFORE the IRK swap so the cloud
  // stays in a clean state. The strict path ignores `refreshedGrants`
  // entirely — silently dropping them on the floor is fine (the
  // recovering device will just see the wipe happen and re-onboard).
  let validatedPairs: Array<{ next: DeviceCapabilityGrantRecord; old: DeviceCapabilityGrantRecord }> = [];
  if (
    wipePolicy === "graceful" &&
    cb?.refreshedGrants &&
    cb.refreshedGrants.length > 0 &&
    deps.deviceCapabilityGrants
  ) {
    let newIrkPubBytes: Uint8Array;
    try {
      newIrkPubBytes = hexToBytes(pending.newIrkPubHex);
    } catch {
      return { status: 500, body: { error: "pending row has invalid newIrkPubHex" } };
    }
    const verdict = await validateRefreshedGrants(
      deps.deviceCapabilityGrants,
      username.toLowerCase(),
      newIrkPubBytes,
      cb.refreshedGrants,
    );
    if (!verdict.ok) {
      return { status: verdict.status, body: { error: verdict.error } };
    }
    validatedPairs = verdict.pairs;
  }

  // The atomic point of no return. A veto accepted before this claim wins and the
  // swap never happens; once the claim succeeds a veto can no longer land.
  if (!(await deps.pendingRePairs.claimCompletion(username, now()))) {
    const after = await deps.pendingRePairs.get(username);
    return {
      status: 409,
      body: {
        error: after?.vetoedByHex ? "re-pair was vetoed by an admin" : "re-pair is no longer completable",
        reason: after?.vetoedByHex ? "vetoed" : "not-completable",
        ...(after?.objectedAt ? { objectedAt: after.objectedAt } : {}),
      },
    };
  }
  const swapped = await deps.usernames.swapIrkPub(
    username,
    pending.oldIrkPubHex,
    pending.newIrkPubHex,
    now(),
  );
  if (!swapped) {
    // The current IRK already moved (concurrent rotation, or someone
    // else completed). Drop the row to keep state tidy.
    await deps.pendingRePairs.delete(username);
    return conflict("username's current IRK no longer matches the pending old IRK");
  }

  // v2.1 (W6) — per-cloud wipe-policy enforcement on the freshly-
  // swapped cloud. Strict: revoke every active grant so the new admin
  // must re-mint. Graceful: persist any pre-validated refreshedGrants
  // first, THEN revoke the old grants the refreshed ones replaced.
  // Active grants whose devicePubKey wasn't covered by a refreshed
  // entry stay live under the OLD IRK's signature — they'll fail
  // verification at requireDeviceScope (defense-in-depth re-verify
  // under the new cloud root) and the family device's UI will prompt
  // a re-onboard. That's the "the user chose graceful but only
  // re-signed for some devices" case; it's a soft-fail by design.
  let wipedGrantIds: string[] = [];
  let refreshedGrantIds: string[] = [];
  if (deps.deviceCapabilityGrants) {
    if (wipePolicy === "strict") {
      const active = (
        await deps.deviceCapabilityGrants.listForUser(username.toLowerCase())
      ).filter((g) => g.revokedAt === null);
      for (const g of active) {
        await deps.deviceCapabilityGrants.revoke(g.grantId, now());
        wipedGrantIds.push(g.grantId);
      }
      await dropVoiciCallKeysOfRevokedDevices({ grants: deps.deviceCapabilityGrants, callKeys: deps.voiciCallKeys }, username, active.map((g) => g.deviceId));
    } else if (wipePolicy === "graceful" && validatedPairs.length > 0) {
      // Two-step per pair: revoke the OLD first (so the storage
      // layer's duplicate-active guard for (username, deviceId)
      // doesn't reject the matching new row), then put the NEW.
      // Doing it the other way would make every put fail because the
      // refreshed grant has the SAME (username, deviceId) as the
      // old. The window where neither row is active is the same wall-
      // clock tick on the InMemory adapter; on D1 it's bounded by the
      // adjacent UPDATE + INSERT and the read endpoint is eventually-
      // consistent on top of that anyway.
      for (const { old, next } of validatedPairs) {
        await deps.deviceCapabilityGrants.revoke(old.grantId, now());
        const r = await deps.deviceCapabilityGrants.put(next);
        if (!r.ok) {
          // Should not happen — we revoked the only blocker above.
          // Surface a 500 so an operator notices but keep going (the
          // swap already landed; reverting the IRK is worse than a
          // missing grant).
          return {
            status: 500,
            body: {
              error: "graceful re-sign: failed to persist refreshed grant",
              grantId: next.grantId,
              reason: r.reason,
            },
          };
        }
        refreshedGrantIds.push(next.grantId);
      }
    }
  }
  // v1.2 Phase 2 — stamp the 14-day quarantine on every push_token
  // row currently registered for this user. The re-paired account
  // is, by construction, in a state where the new IRK has just taken
  // over — any push_tokens that were re-registered AFTER the new IRK
  // signed the J.3 initiate envelope might be the new device's own
  // push tokens (in which case quarantining them is exactly right)
  // OR a leftover from the old device (in which case the quarantine
  // is moot — the old device's tokens will be revoked by the next
  // re-registration on the new IRK). Either way, this fail-safe
  // sets a 14-day floor.
  //
  // Pre-quarantine devices on a single-device migration path
  // (quarantineUntil=0 from the column default) stay at 0 here
  // because the docs spell out that pre-existing rows are
  // already-trusted; on a re-pair, we treat the swap event as the
  // moment the new device joins, so every active push_token gets a
  // fresh 14-day clock. Future Phase 4 UI ("Replace device") gives
  // the legitimate owner a clean affordance to lift it manually.
  if (deps.pushTokens) {
    const rows = await deps.pushTokens.listByUser(username);
    const until = now() + quarantineMs;
    for (const row of rows) {
      await deps.pushTokens.setQuarantineUntil(row.tokenId, until);
    }
  }
  await deps.pendingRePairs.delete(username);

  // v1.2 Phase 5 — audit on completion. We capture both the
  // `device-replaced` (IRK rotation) and the `device-added` (the
  // new device's quarantine clock starts) rows. recoveryMethod
  // mirrors what the row stipulated: a verified proof at initiate
  // stamps `totpProofConsumed` (the #52 single-device credential gate
  // sets it too, so it's no longer conditioned on `totpRequired` —
  // that flag only marks multi accounts); recovery-code consumption
  // already emitted its own row at initiate time. accountTypeAtEvent
  // reads through to the post-swap usernames record so the snapshot
  // reflects the account's mode AT THE COMPLETE moment.
  if (deps.auditEvents) {
    const userRec = await deps.usernames.get(username);
    const accountType = userRec?.accountType ?? "single";
    const recoveryMethod: "totp" | "recovery-code" | "none" =
      pending.totpProofConsumed ? "totp" : "none";
    await recordAuditEvent(
      { auditEvents: deps.auditEvents },
      {
        username: username.toLowerCase(),
        eventKind: "device-replaced",
        detail: "Account IRK rotated (re-pair complete)",
        devicePrefix: pending.newIrkPubHex.slice(0, 8),
        postedAt: now(),
        accountTypeAtEvent: accountType,
        recoveryMethod,
      },
    );
    await recordAuditEvent(
      { auditEvents: deps.auditEvents },
      {
        username: username.toLowerCase(),
        eventKind: "device-added",
        detail: `New device admitted under ${quarantineMs / 86_400_000}-day quarantine`,
        devicePrefix: pending.newIrkPubHex.slice(0, 8),
        postedAt: now(),
        accountTypeAtEvent: accountType,
        quarantineUntil: now() + quarantineMs,
        recoveryMethod,
      },
    );
  }

  return {
    status: 200,
    body: {
      ok: true,
      newIrkPub: pending.newIrkPubHex,
      swappedAt: now(),
      quarantineUntil: now() + quarantineMs,
      // v2.1 (W6) — surface the policy applied + the IDs affected so
      // the recovering device's UI can render "All other devices need
      // to re-onboard" (strict) or "Kept N family devices working"
      // (graceful) without a separate /audit fetch.
      recoveryWipePolicy: wipePolicy,
      ...(wipedGrantIds.length > 0 ? { wipedGrantIds } : {}),
      ...(refreshedGrantIds.length > 0 ? { refreshedGrantIds } : {}),
    },
  };
}

export async function handleGetRePair(
  deps: RePairDeps,
  username: string,
): Promise<HandlerResponse> {
  const pending = await deps.pendingRePairs.get(username);
  // The account's registered IRK: a box treats a vanished row as completed only
  // when this names the row's new key (a swept, expired row leaves it unchanged).
  const accountIrkPub = (await deps.usernames.get(username))?.irkPubHex.toLowerCase() ?? null;
  if (!pending) return { status: 200, body: { pending: null, accountIrkPub } };
  return {
    status: 200,
    body: {
      accountIrkPub,
      pending: {
        newIrkPub: pending.newIrkPubHex,
        oldIrkPub: pending.oldIrkPubHex,
        initiatedAt: pending.initiatedAt,
        completesAt: pending.completesAt,
        objectedAt: pending.objectedAt ?? null,
        vetoedBy: pending.vetoedByHex ?? null,
        offlineAlertMs: pending.offlineAlertMs ?? null,
        ...(pending.proof ? { proof: pending.proof } : {}),
      },
    },
  };
}
