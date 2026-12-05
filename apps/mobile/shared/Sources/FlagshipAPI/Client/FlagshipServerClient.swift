import Foundation
import CryptoKit

/// Client for the pre-pairing endpoints on flagshipserver.com (the
/// Cloudflare Worker at `apps/com/`). The phone hits these BEFORE it has
/// a paired pod and a session token.
///
/// As of relay-v2 (apps/com `41a126e`), the mint-build-code flow is
/// retired. The phone instead drives a three-step control-plane sequence
/// to mint an InstallBlob, then delivers the blob to a desktop browser
/// over the QR-relay WebSocket (see QrRelayClient + create-server.js).
///
///   1. POST /api/username/claim       (idempotent; 409 on collision OK)
///   2. POST /api/auth-code/issue      (issues a signed AuthCode)
///   3. POST /api/routing/register-rck (registers the routing-control key)
///
/// Each request body is a signed canonical-bytes envelope using the
/// device's IRK (derived via Flagship/Keystore.deriveIRK).
public protocol FlagshipServerClient: Sendable {
    func bootstrapAccount(_ req: AccountBootstrapRequest) async throws -> AccountBootstrapResponse
    func claimUsername(_ req: UsernameClaimRequest) async throws
    func issueAuthCode(_ req: AuthCodeIssueRequest) async throws
    func registerRck(_ req: RckRegisterRequest) async throws
    /// Revoke an outstanding auth-code so a server that hasn't phoned
    /// home yet can't register with this serial. User-facing this is
    /// the "Cancel order" action on a pending pod. 404 is treated as
    /// success by both Mock + Live impls.
    func revokeAuthCode(_ req: AuthCodeRevokeRequest) async throws
    /// Release a reserved server name (free the name) so it can be
    /// claimed again. The real mechanism behind "Cancel server": an
    /// IRK-signed `ReleaseServerName` envelope POSTed to
    /// `/api/server/release`, which drops the routing record + active
    /// auth-codes + the server record. Unlike a bare auth-code revoke
    /// this un-pins the name itself. Mirrors webapp `releaseServerName`.
    func releaseServerName(_ req: ReleaseServerNameRequest) async throws
    /// P13 — per-server kill-switch. IRK-signed `ServerRevocation`
    /// envelope POSTed to `/api/server-registry/revoke`. The server
    /// will refuse to boot on its next reboot (the box becomes a
    /// brick). Reason ∈ {"lost", "stolen", "decommissioned"}. Mirrors
    /// the webapp `revokeServer` + the Android `revokeServer` shape.
    func revokeServer(_ req: ServerRevocationRequest) async throws
    /// Undo a lost/stolen/decommissioned revoke: POST
    /// `/api/server-registry/unrevoke` with a sensitive-order-key-signed
    /// `ServerUnrevocation`. A 409 means the server was deleted, transferred
    /// or retired and can't be restored.
    func unrevokeServer(_ req: ServerUnrevocationRequest) async throws -> ServerUnrevocationResponse
    /// The operator's notices to this account and its suspension, if any (docs/abuse-handling.md §4). Read with
    /// the account read token; demo accounts read without one.
    func abuseNotices(username: String) async throws -> AbuseNoticesResponse
    /// "I've done this" on a notice: the sensitive-order-key-signed `flagship/abuse-notice-done/v1`.
    /// 403 `not-admin` when this device isn't an admin device.
    func markAbuseNoticeDone(_ req: AbuseNoticeDoneRequest) async throws
    func usernameAvailable(_ username: String) async throws -> UsernameAvailabilityResponse
    /// Sign-up handle suggestion. POST /api/username/suggest with a throwaway
    /// `deviceKey` (the per-device regenerate throttle, NOT the account IRK). A
    /// 200 carries a name + `retryAfterMs` cooldown; a 429 carries
    /// `throttled` + the cooldown remaining. See docs/username-suggestion-queue.md.
    func suggestUsername(deviceKey: String) async throws -> UsernameSuggestion
    /// Login/join preflight. GET /api/account/resolve/<username>. The
    /// sign-in space is access-control evaluation, not a fetch: this
    /// reads what credentials + factors exist for the named account and
    /// returns them as FIELDS so the client login state machine can
    /// branch. **Returns 200 ALWAYS** — a missing account resolves to
    /// `kind:"unknown"`, never a 404. Mirrors the Worker handler in
    /// packages/control-plane/src/accountResolve.ts. See
    /// docs/login-and-account-redesign.md.
    func resolveAccount(username: String) async throws -> AccountResolution
    /// Demo-only session mint. The username is the public demo capability;
    /// `.com` owner-signs the narrow `add-paired-session` order on behalf of
    /// the demo identity and forwards it to that demo user's box.
    func pairDemoSession(username: String, token: String) async throws -> DemoPairSessionResponse
    func registerRecoveryEnvelope(_ req: RecoveryUploadRequest) async throws -> RecoveryEnvelopeResponse
    /// N03 — where the stored recovery record's signed history stands (nil = none). A new record
    /// chains onto it.
    func recoveryRecordState(username: String) async throws -> RecoveryRecordState?
    /// The admin root `.com` pins for the account, lowercase hex (nil = none). The record is
    /// written under it and `.com` checks it matches.
    func pinnedAdminRoot(username: String) async throws -> String?
    /// The IRK `.com` holds for the account now (`GET /api/username/<u>` irkPub), lowercase hex;
    /// nil when this client can't tell. A key-file import signs its credential with the key this
    /// names, found among the file's own derivations (IrkLineage).
    func registeredIrkPub(username: String) async throws -> String?
    func fetchRecoveryEnvelope(credentialId: String) async throws -> RecoveryEnvelope
    /// The gated wrapped-UMK fetch: `POST /api/recovery/by-username/<username>/fetch` with the recovery
    /// passkey's assertion over a challenge from `recoveryChallenge`, and the authenticator code when the
    /// admin turned the code check on (`RecoveryRecordState.totpRequired`). `.com` holds nothing derived
    /// from the recovery passphrase, so nothing derived from it is sent: a wrong passphrase shows up only
    /// as the unwrap failing on this device. Refusals carry `.com`'s code (`RecoveryPasskeyCopy`).
    func fetchWrappedUmk(username: String, passkey: RecoveryPasskeyAssertion, totpCode: String?) async throws -> RecoveryFetchResponse
    /// `POST /api/recovery/by-username/<u>/challenge`: what the recovery passkey signs.
    func recoveryChallenge(username: String) async throws -> RecoveryChallenge
    /// `POST /api/users/<u>/recovery-totp/begin`: a fresh authenticator secret for the admin's code check, shown once.
    func recoveryTotpBegin(username: String) async throws -> RecoveryTotpBeginResponse
    /// `POST /api/users/<u>/recovery-totp`: the admin's signed change turning the code check on or off.
    func setRecoveryTotp(username: String, body: RecoveryTotpChangeRequest) async throws -> RecoveryTotpChangeResponse
    /// Register an APNs device token with .com so the Worker can relay
    /// (or retry) encrypted push payloads to this device. The returned
    /// tokenId is the handle to later revoke the registration.
    func registerPushToken(_ req: PushTokenRegisterRequest) async throws -> PushTokenRegisterResponse
    /// Drop a previously-registered push token. Revoke is IRK-signed
    /// (SEC): the caller signs a `flagship/push-token-revoke/v1` envelope
    /// behind the biometric (deriveIRK) and `.com` verifies it against the
    /// token owner's registered IRK before deleting the tether — a
    /// tokenId-knower can no longer silently kill a device's push
    /// registration. 404 (already gone) is treated as success by both Mock
    /// + Live so a sign-out path doesn't surface "already cleaned up" as an
    /// error.
    func revokePushToken(_ req: PushTokenRevokeRequest) async throws

    /// Phase 3b — vouched cross-device admit. The incoming (collaborator)
    /// device POSTs the admin-signed `DeviceAdmit` envelope + its own
    /// push-token registration to `/api/users/<account>/devices/admit`.
    /// .com verifies the admit under the account's CURRENT IRK (the
    /// admin/vouching device holds it) and admits this device QUARANTINED
    /// (now + 14 days). The response carries that `quarantineUntil` so
    /// the UI can render the countdown. Mirrors handleVouchedDeviceAdmit
    /// in packages/control-plane/src/push.ts.
    func admitDevice(account: String, body: DeviceAdmitRequest) async throws -> DeviceAdmitResponse
    /// Poll-based read of install-events the Worker has accumulated
    /// for a given auth-code serial. Use `since: 0` to read from
    /// the beginning; subsequent polls pass the response's
    /// `cursor`. Worker side: GET /api/install-events/<serial>?since=N.
    func getInstallEvents(serial: String, since: Int) async throws -> InstallEventsPollResponse
    /// Fetch the encrypted, account-scoped device directory. The caller
    /// supplies a fresh device signature over the canonical method/path,
    /// account, request ID, and timestamp. The response contains machine
    /// metadata and ciphertext only; clients decrypt presentation names
    /// locally after unlock.
    func accountDirectory(
        accountId: String,
        authorization: AccountDirectoryAuthorization
    ) async throws -> AccountDirectoryResponse
    func putAccountProfile(accountId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws
    func putDeviceSelfProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws
    func putDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryManagedProfileWriteRequest) async throws
    func deleteDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, expectedRevision: Int64) async throws
    func revokeAccountDevice(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization) async throws
    func accountKeyCall(method: String, path: String, authorization: AccountDirectoryAuthorization?, body: Data?) async throws -> (status: Int, data: Data)
    /// Watch delegate keys — opt-in "quick approve a box boot from the Watch".
    /// The phone mints an IRK-signed `WatchDelegateKey` (scoped boot-approval,
    /// 7-day TTL) and registers it; the boot worker then accepts the delegate
    /// key's signature on a boot approval. Mirrors the cloud handlers in
    /// packages/control-plane/src/watchDelegates.ts.
    ///   POST /api/users/:u/watch-delegates
    func mintWatchDelegate(username: String, body: WatchDelegateMintRequest) async throws -> WatchDelegateMintResponse
    ///   GET  /api/users/:u/watch-delegates
    func listWatchDelegates(username: String) async throws -> WatchDelegatesListResponse
    ///   POST /api/users/:u/watch-delegates/revoke
    func revokeWatchDelegate(username: String, body: WatchDelegateRevokeRequest) async throws

    /// Account-level audit log surfaced via /api/users/:u/audit. Used
    /// by the Activity feed to render device-disconnect / device-
    /// replaced / wipe-restart / recovery-set-up events alongside
    /// the daemon-side install events. `sinceSeq` is exclusive lower
    /// bound; `limit` is clamped server-side to 50.
    func listAuditEvents(username: String, sinceSeq: Int, limit: Int) async throws -> AuditEventListResponse

    /// Returns true iff a cloud-stored recovery envelope exists for the
    /// given username. Powers the Home recovery-setup nudge (B9). The
    /// underlying endpoint is GET /api/recovery/by-username/:u — 200 +
    /// metadata means yes, 404 means no, and any other status is
    /// surfaced as an error so the caller can decide whether to retry
    /// or just hide the nudge until next launch.
    func hasCloudRecovery(username: String) async throws -> Bool

    /// B7 — initiate IRK rotation. POSTs the NEW-IRK-signed re-pair
    /// envelope to /api/users/:u/re-pair. Optional `ifMatch` ETag
    /// (from a fresh listDevices call) fences the concurrent-rotation
    /// race — see Worker A3. Returns the server's pending-grace info.
    func initiateRePair(
        username: String,
        body: RePairInitiateRequest,
        ifMatch: String?
    ) async throws -> RePairInitiateResponse

    /// B7 — finalize a pending re-pair. Signed by the NEW IRK (the key
    /// the pending row installs); the server verifies that signature,
    /// then checks completesAt + objectedAt before swapping the stored
    /// IRK pubkey atomically. 401 = unsigned / wrong key; 425 = grace
    /// not elapsed; 409 = objected; 200 = swap succeeded.
    func completeRePair(
        username: String,
        body: RePairCompleteRequest
    ) async throws -> RePairCompleteResponse

    /// M4 — read the pending re-pair row, if any. Public GET (no
    /// signature gate), maps to GET /api/users/:u/re-pair. Powers the
    /// Trusted-devices "Replace pending" banner so a replace started on
    /// ANY device surfaces here with a grace countdown + a "Finalize now"
    /// entry into the existing finalize screen. 404/405 → `unavailable`
    /// (older Worker) so the caller just hides the banner. Mirrors the
    /// webapp's `fetchPendingRePair`.
    func fetchPendingRePair(username: String) async throws -> PendingRePairSnapshot

    /// An active admin rejects a pending recovery (N04). POST /api/users/:u/re-pair/veto;
    /// the body is a `RePairVeto` signed by the account's admin root. 409 = it was already
    /// cancelled or completed; 403 = not the pinned admin key.
    func vetoRePair(username: String, body: RePairVetoRequest) async throws

    /// The recoverer cancels its own pending takeover: POST /api/users/:u/re-pair/object, signed by the NEW key
    /// (the one the row would install). `.cancelled` on 200, `.gone` on 404 (nothing pending); anything else throws.
    func objectRePair(username: String, body: RePairObjectRequest) async throws -> RePairObjectOutcome

    /// E2 — atomic Wipe & restart. Rotates IRK + recovery envelope in
    /// one server transaction. Body carries OLD-IRK signature over
    /// canonical flagship/wipe-restart/v1 bytes + the new envelope.
    /// 429 = rate-limited (1/hour/username); 409 = lost the CAS race
    /// (concurrent rotation); 412 = stale ETag.
    func wipeRestart(
        username: String,
        body: WipeRestartRequest,
        ifMatch: String?
    ) async throws -> WipeRestartResponse

    /// V2 — rename the user-visible URL stem for an app. Signed by
    /// the user's current IRK. The Worker upserts the alias and emits an
    /// audit row; the service's voi.ci code and custom name are kept.
    func renameApp(
        username: String,
        serviceId: String,
        body: AppRenameRequest
    ) async throws -> AppRenameResponse

    /// V2 — read the per-user URL identity of an app: { displayLabel,
    /// canonical, instances[] }. Public read; falls back to the
    /// slug-creator default when no alias has been set.
    func getAppLinks(
        username: String,
        serviceId: String
    ) async throws -> AppLinksResponse

    /// Bind an external domain to the app (#79A). Decoupled
    /// request/confirm: a 200 only RECORDS it (.com verifies the CNAME
    /// out-of-band and pushes the outcome); the ONLY synchronous denial
    /// is the 300s rate limit (429 "Too soon — try again in Ns.").
    /// Returns the refreshed links so callers reflect it immediately.
    func setCustomDomain(
        username: String,
        serviceId: String,
        body: SetCustomDomainRequest
    ) async throws -> AppLinksResponse

    /// Domain Connect for the domain already ordered for this app
    /// (`POST /api/users/<u>/apps/<serviceId>/custom-domain/domain-connect`,
    /// `{apex: "relay"|"forward"}`): the DNS host's own setup page, or nil when
    /// the host has none for Flagship (404) or `.com` can't sign one (503).
    func customDomainConnect(username: String, serviceId: String, apex: String) async throws -> DomainConnectLink?

    /// v1.2 Phase 4 — read the account-type / TOTP-enrolled state for
    /// the Settings security badge. Maps to GET /api/users/:u — public
    /// read; the Worker echoes `accountType` ("single" | "multi") +
    /// `totpEnrolledAt` (ms epoch or null). The TOTP secret itself
    /// is NEVER returned here.
    func getUsernameRecord(username: String) async throws -> UsernameLookupResponse

    /// v1.2 Phase 3/4 — begin TOTP enrollment. IRK-signed envelope
    /// over the `flagship/totp-enroll-begin/v1` canonical bytes; the
    /// Worker stages an encrypted TOTP secret + returns the otpauth
    /// URL + a base64-PNG QR code the UI can render in an <img>.
    /// The account stays `'single'` until enroll-confirm.
    func totpEnrollBegin(
        username: String,
        body: TotpEnrollBeginRequest
    ) async throws -> TotpEnrollBeginResponse

    /// v1.2 Phase 3/4 — finalize TOTP enrollment. IRK-signed envelope
    /// (canonical `flagship/totp-enroll-confirm/v1`) + the user-entered
    /// sample 6-digit code (carried beside the signed body — codes are
    /// ephemeral and don't belong in canonical bytes). On success the
    /// Worker flips `account_type='multi'`, stamps `totp_enrolled_at`,
    /// generates 10 single-use recovery codes (returned ONCE here),
    /// and writes their argon2id hashes.
    func totpEnrollConfirm(
        username: String,
        body: TotpEnrollConfirmRequest
    ) async throws -> TotpEnrollConfirmResponse

    /// v1.2 Phase 3 — disable TOTP (drop secret + recovery codes,
    /// flip back to `'single'`). Refused by the Worker if other
    /// paired sessions exist (single-device state requires single-
    /// device count).
    func totpDisable(
        username: String,
        body: TotpDisableRequest
    ) async throws -> TotpDisableResponse

    /// Live provisioning-status timeline. GET /api/order/<serial>/status —
    /// keyed by the auth-code SERIAL (the order id the app already holds).
    /// Returns the latest reported phase + the append-only history so a
    /// pending pod can render a real install timeline instead of a bare
    /// spinner. **404 maps to nil** (no checkpoint has arrived yet — a
    /// state, not an error). Mirrors handleGetProvisionStatus in
    /// packages/control-plane/src/provisionStatus.ts.
    func fetchProvisionStatus(serial: String) async throws -> ProvisionStatus?

    /// #43 — list the account's OUTSTANDING install orders (every recipe
    /// minted that the box hasn't registered against and the user hasn't
    /// cancelled). IRK-signed POST to /api/users/:u/outstanding-orders. This
    /// is the server authority the phone reconciles its LOCAL pending-server
    /// cache against: an order present here is a real in-flight install
    /// (surface it even if there's no local record); a local record whose
    /// serial is absent from BOTH this list and the registered `/pods`
    /// inventory is a ghost (drop it). Mirrors handleListOutstandingOrders
    /// in packages/control-plane/src/outstandingOrders.ts.
    func listOutstandingOrders(_ req: OutstandingOrdersRequest) async throws -> OutstandingOrdersResponse

    /// Last-device account deletion ceremony (docs/account-deletion-and-name-
    /// reclaim.md §2/§5). POSTs the atomic `{ accountSelfDelete, serversSelfDelete? }`
    /// bundle to `POST /api/account/self-delete`. The account-self-delete order
    /// is ALWAYS present (owner-IRK-signed, last-device); the servers-self-delete
    /// content-wipe is included ONLY when the user opted in — and `.com` accepts
    /// it solely as an inseparable side effect of the account death (a standalone
    /// servers order, or a non-last-device caller, rejects the WHOLE bundle).
    /// On 200 `.com` has hard-deleted the username row (the name frees at once);
    /// the caller then wipes its local key material + drops to Welcome. A 403
    /// "not the last device" / "stale request" / "invalid … signature" is the
    /// failure the UI surfaces via the humanized-error path.
    func selfDeleteAccount(_ req: AccountSelfDeleteBundleRequest) async throws -> AccountSelfDeleteResponse

    /// Slice D §5 — publish an admin master-root rotation proof to
    /// `POST /api/users/:username/admin-root-rotation`. The OLD admin root
    /// signs an `AdminRootRotation{ old → new }` (the spine's canonical bytes);
    /// `.com` records the new `admin_root_pub_hex` (advisory) and relays the
    /// SIGNED proof to each box, which verifies it against its pinned OLD root
    /// before re-pinning — `.com` can never forge one. Rotation is also the
    /// revoke-an-admin remedy: OTHER admin devices still hold the OLD root, so
    /// after boxes re-pin their orders stop verifying.
    func postAdminRootRotation(
        username: String,
        body: AdminRootRotationRequest
    ) async throws -> AdminRootRotationResponse

    /// Free AI credits — mint a short-lived free-AI credential for one box
    /// (`POST /api/free-ai/token`). Throws `FreeAiError` on the documented
    /// 429 (used up) / 503 (unavailable) refusals.
    func freeAiToken(_ req: FreeAiSignedRequest) async throws -> FreeAiTokenResponse
    /// Free AI credits — the account's used / remaining tokens
    /// (`POST /api/free-ai/status`).
    func freeAiStatus(_ req: FreeAiSignedRequest) async throws -> FreeAiStatusResponse
    /// The Flagship Inference model catalog (`GET /api/inference/models`,
    /// public, cacheable 5 min).
    func inferenceModels() async throws -> InferenceCatalogResponse

    /// The account's effective plan ("free", "hobby" = Pro, "maker" = Pro Max)
    /// from `GET /api/users/:u/plan-attestation` (account read token), the
    /// same source the Plan screen and the box read; nil when unknown.
    func accountTier(username: String) async throws -> String?

    /// The outbound proxy's fallback lane: the signed order (never credentials)
    /// to `POST /api/server/<domain>/proxy-order`, for a box its proxy keeps
    /// offline (docs/outbound-proxy.md). No auth header: `.com` checks the signature.
    func sendProxyOrderLane(serverDomain: String, _ req: OutboundProxyLaneRequest) async throws

    /// Retail box claim (docs/retail-box-setup.md §4 step 8): registers the box key from the claim
    /// receipt under the recipe's AuthCode (`POST /api/box-claim/key`), before the Wi-Fi password leaves.
    func registerBoxClaimKey(_ req: BoxClaimKeyRequest) async throws
    /// The blind claim mailbox for the remote claim by setup code (`/api/box-claim/mailbox/<id>/<dir>`).
    func postBoxClaimMailbox(mailboxId: String, dir: String, body: String) async throws
    func readBoxClaimMailbox(mailboxId: String, dir: String, after: Int) async throws -> [BoxClaimMailboxMessage]
}

public extension FlagshipServerClient {
    func registerBoxClaimKey(_ req: BoxClaimKeyRequest) async throws {
        throw ScreensClientError.notImplemented("box claim key")
    }
    func postBoxClaimMailbox(mailboxId: String, dir: String, body: String) async throws {
        throw ScreensClientError.notImplemented("box claim mailbox")
    }
    func readBoxClaimMailbox(mailboxId: String, dir: String, after: Int) async throws -> [BoxClaimMailboxMessage] {
        throw ScreensClientError.notImplemented("box claim mailbox")
    }
}

/// `POST /api/box-claim/key`: the fields of `flagship/box-claim-key/v1` and the admin signature.
public struct BoxClaimKeyRequest: Codable, Sendable, Equatable {
    public struct Key: Codable, Sendable, Equatable {
        public let username: String
        public let serial: String
        public let serverDomain: String
        public let stkPubHex: String
        public let issuedAt: Int64
        public init(username: String, serial: String, serverDomain: String, stkPubHex: String, issuedAt: Int64) {
            self.username = username; self.serial = serial; self.serverDomain = serverDomain
            self.stkPubHex = stkPubHex; self.issuedAt = issuedAt
        }
    }
    public let key: Key
    public let signature: String
    public init(key: Key, signature: String) { self.key = key; self.signature = signature }
}

public struct BoxClaimMailboxMessage: Codable, Sendable, Equatable {
    public let seq: Int
    public let body: String
    public init(seq: Int, body: String) { self.seq = seq; self.body = body }
}

/// `.com`'s Domain Connect answer: the DNS host's name and its signed apply link (always https).
public struct DomainConnectLink: Equatable, Sendable {
    public let provider: String
    public let applyUrl: URL
    public init(provider: String, applyUrl: URL) {
        self.provider = provider
        self.applyUrl = applyUrl
    }

    /// The 200 body `{provider, applyUrl}`; nil for anything else, or a link that isn't https.
    public static func parse(_ data: Data) -> DomainConnectLink? {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let provider = (o["provider"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !provider.isEmpty,
              let raw = o["applyUrl"] as? String, let url = URL(string: raw),
              url.scheme?.lowercased() == "https", url.host?.isEmpty == false else { return nil }
        return DomainConnectLink(provider: provider, applyUrl: url)
    }
}

public extension FlagshipServerClient {
    func accountTier(username: String) async throws -> String? { nil }
    func customDomainConnect(username: String, serviceId: String, apex: String) async throws -> DomainConnectLink? { nil }
    func sendProxyOrderLane(serverDomain: String, _ req: OutboundProxyLaneRequest) async throws {
        throw ScreensClientError.notImplemented("proxy order lane")
    }
}

public extension FlagshipServerClient {
    func freeAiToken(_ req: FreeAiSignedRequest) async throws -> FreeAiTokenResponse {
        throw FreeAiError.unavailable(message: FreeAiCopy.unavailable)
    }
    func freeAiStatus(_ req: FreeAiSignedRequest) async throws -> FreeAiStatusResponse {
        FreeAiStatusResponse(available: false, credits: nil)
    }
    func inferenceModels() async throws -> InferenceCatalogResponse {
        throw ScreensClientError.notImplemented("inference models")
    }
}

public extension FlagshipServerClient {
    func objectRePair(username: String, body: RePairObjectRequest) async throws -> RePairObjectOutcome {
        throw ScreensClientError.notImplemented("re-pair objection")
    }
    func recoveryRecordState(username: String) async throws -> RecoveryRecordState? { nil }
    func pinnedAdminRoot(username: String) async throws -> String? { nil }
    func registeredIrkPub(username: String) async throws -> String? { nil }
    func fetchWrappedUmk(username: String, passkey: RecoveryPasskeyAssertion) async throws -> RecoveryFetchResponse {
        try await fetchWrappedUmk(username: username, passkey: passkey, totpCode: nil)
    }
    func recoveryChallenge(username: String) async throws -> RecoveryChallenge {
        throw ScreensClientError.http(status: 503, message: #"{"error":"passkey recovery is not configured","code":"passkey-unavailable"}"#)
    }
    func recoveryTotpBegin(username: String) async throws -> RecoveryTotpBeginResponse {
        throw ScreensClientError.notImplemented("recovery code check")
    }
    func setRecoveryTotp(username: String, body: RecoveryTotpChangeRequest) async throws -> RecoveryTotpChangeResponse {
        throw ScreensClientError.notImplemented("recovery code check")
    }
}

public extension FlagshipServerClient {
    func pairDemoSession(username: String, token: String) async throws -> DemoPairSessionResponse {
        throw ScreensClientError.notImplemented("demo pairing")
    }
}

public extension FlagshipServerClient {
    func bootstrapAccount(_ req: AccountBootstrapRequest) async throws -> AccountBootstrapResponse {
        throw ScreensClientError.http(status: 501, message: String(localized: "account bootstrap unavailable"))
    }

    func accountDirectory(
        accountId: String,
        authorization: AccountDirectoryAuthorization
    ) async throws -> AccountDirectoryResponse {
        throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable"))
    }
    func putAccountProfile(accountId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws { throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable")) }
    func putDeviceSelfProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws { throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable")) }
    func putDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryManagedProfileWriteRequest) async throws { throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable")) }
    func deleteDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, expectedRevision: Int64) async throws { throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable")) }
    func revokeAccountDevice(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization) async throws { throw ScreensClientError.http(status: 501, message: String(localized: "account directory unavailable")) }
}

public extension FlagshipServerClient {
    /// The account key rotation routes (AccountKeyRotationWire.swift): one JSON call, signed as a directory
    /// request when `authorization` is set. Returns the status and body whatever the status.
    func accountKeyCall(method: String, path: String, authorization: AccountDirectoryAuthorization?, body: Data?) async throws -> (status: Int, data: Data) {
        throw ScreensClientError.http(status: 501, message: String(localized: "account key change unavailable"))
    }
}

/// Slice D §5 — the `POST /api/users/:username/admin-root-rotation` body:
/// `{ rotation: { username, oldAdminRootPub, newAdminRootPub, issuedAt },
/// signatureHex }`. `signatureHex` is the OLD admin root's Ed25519 signature
/// over the spine canonical bytes (`AdminRootRotation.canonicalBytes`).
public struct AdminRootRotationRequest: Codable, Equatable, Sendable {
    public struct Rotation: Codable, Equatable, Sendable {
        public let username: String
        /// The box's currently-pinned admin root, lowercased hex.
        public let oldAdminRootPub: String
        /// The freshly-minted admin master root, lowercased hex.
        public let newAdminRootPub: String
        public let issuedAt: Int64
        public init(username: String, oldAdminRootPub: String, newAdminRootPub: String, issuedAt: Int64) {
            self.username = username
            self.oldAdminRootPub = oldAdminRootPub
            self.newAdminRootPub = newAdminRootPub
            self.issuedAt = issuedAt
        }
    }
    public let rotation: Rotation
    public let signatureHex: String
    /// The old root's hybrid companion (pq-suites.md §20), when this device holds its ML-DSA half.
    public let pq: AdminRootRotationPqWire?
    public init(rotation: Rotation, signatureHex: String, pq: AdminRootRotationPqWire? = nil) {
        self.rotation = rotation
        self.signatureHex = signatureHex
        self.pq = pq
    }
}

/// A `flagship/pq-key-binding/v1` binding as it travels.
public struct PqBindingWireJSON: Codable, Equatable, Sendable {
    public let v: Int
    public let role: String
    public let subjectId: String
    public let ed25519PubHex: String
    public let mldsaPubHex: String
    public let issuedAt: Int64
    public let signature: String
    public init(v: Int, role: String, subjectId: String, ed25519PubHex: String, mldsaPubHex: String, issuedAt: Int64, signature: String) {
        self.v = v; self.role = role; self.subjectId = subjectId; self.ed25519PubHex = ed25519PubHex
        self.mldsaPubHex = mldsaPubHex; self.issuedAt = issuedAt; self.signature = signature
    }
}

/// An admin-root rotation's hybrid companion: the old root's signature and the new root's binding.
public struct AdminRootRotationPqWire: Codable, Equatable, Sendable {
    public let signature: PqSignatureWire
    public let newRootBinding: PqBindingWireJSON
    public init(signature: PqSignatureWire, newRootBinding: PqBindingWireJSON) {
        self.signature = signature; self.newRootBinding = newRootBinding
    }
}

/// Response for `POST /api/users/:username/admin-root-rotation`. Lenient:
/// `.com` may return `{ ok, newAdminRootPubHex }` — both optional so a bare
/// 200 still decodes.
public struct AdminRootRotationResponse: Codable, Equatable, Sendable {
    public let ok: Bool?
    public let newAdminRootPubHex: String?
    public init(ok: Bool? = nil, newAdminRootPubHex: String? = nil) {
        self.ok = ok
        self.newAdminRootPubHex = newAdminRootPubHex
    }
}

/// The atomic deletion bundle body for `POST /api/account/self-delete`. Mirrors
/// the Worker's `BundleBody` (packages/control-plane/src/accountDeletion.ts):
/// `accountSelfDelete` is required; `serversSelfDelete` is omitted entirely
/// unless the user opted into the content-wipe. Each order is a
/// `{ request: { username, issuedAt }, signature }` envelope signed by the
/// owner IRK over the canonical bytes (FlagshipCore.AccountSelfDeleteOrder /
/// ServersSelfDeleteOrder).
public struct AccountSelfDeleteBundleRequest: Encodable, Sendable {
    public struct Order: Encodable, Sendable {
        public struct Inner: Encodable, Sendable {
            public let username: String
            public let issuedAt: Int64
            public init(username: String, issuedAt: Int64) {
                self.username = username; self.issuedAt = issuedAt
            }
        }
        public let request: Inner
        public let signature: String   // hex; Ed25519 by the owner IRK
        /// The order's hybrid half while a server is strict (pq-suites.md §21.1); `.com` relays it opaque.
        public var pqSignature: PqSignatureWire? = nil
        public init(request: Inner, signature: String) {
            self.request = request; self.signature = signature
        }
    }
    public let accountSelfDelete: Order
    /// Present ONLY when the user opted into "ask all my servers to delete
    /// their content". Encoded as an absent key when nil (the §5 bundling
    /// invariant: a standalone servers order is never sent).
    public let serversSelfDelete: Order?
    public init(accountSelfDelete: Order, serversSelfDelete: Order? = nil) {
        self.accountSelfDelete = accountSelfDelete
        self.serversSelfDelete = serversSelfDelete
    }
}

/// `POST /api/account/self-delete` success body. Mirrors the Worker's `ok({…})`.
public struct AccountSelfDeleteResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let username: String
    public let deletedAt: Int64
    public let serversTornDown: Int
    public let serversSelfDeleteForwarded: Int
    public let contentWipeRequested: Bool
    public init(
        ok: Bool,
        username: String,
        deletedAt: Int64,
        serversTornDown: Int,
        serversSelfDeleteForwarded: Int,
        contentWipeRequested: Bool
    ) {
        self.ok = ok
        self.username = username
        self.deletedAt = deletedAt
        self.serversTornDown = serversTornDown
        self.serversSelfDeleteForwarded = serversSelfDeleteForwarded
        self.contentWipeRequested = contentWipeRequested
    }
}

public struct AppRenameRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let serviceId: String
        public let newDisplayLabel: String
        public let issuedAt: Int64
        public init(username: String, serviceId: String, newDisplayLabel: String, issuedAt: Int64) {
            self.username = username
            self.serviceId = serviceId
            self.newDisplayLabel = newDisplayLabel
            self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String   // hex; Ed25519 by the user's IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// #79A — IRK-signed external-domain attach request. Same envelope
/// shape as AppRenameRequest; canonical bytes = SetCustomDomainClaim
/// (flagship/custom-domain/v1 | username | serviceId | fqdn | issuedAt),
/// matching the .com verifier + the Android/webapp clients.
public struct SetCustomDomainRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let serviceId: String
        public let fqdn: String
        public let issuedAt: Int64
        public init(username: String, serviceId: String, fqdn: String, issuedAt: Int64) {
            self.username = username
            self.serviceId = serviceId
            self.fqdn = fqdn
            self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String   // hex; Ed25519 by the user's IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

public struct AppRenameResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let displayLabel: String?
    public let canonicalUrl: String?
    public let shortUrl: String?
    public let shortCode: String?
    public let unchanged: Bool?
}

public struct AppLinkInstance: Decodable, Equatable, Sendable, Identifiable {
    public let serverDomain: String
    public let url: String
    public var id: String { serverDomain }
    public init(serverDomain: String, url: String) {
        self.serverDomain = serverDomain
        self.url = url
    }
}

public struct AppLinksResponse: Decodable, Equatable, Sendable {
    public let serviceId: String
    public let displayLabel: String
    public let canonicalUrl: String
    public let instances: [AppLinkInstance]
    /// `https://voi.ci/<name>`: the custom name while one is live, else the
    /// service's permanent random code (docs/named-links.md).
    public let shortUrl: String?
    /// The service's random code, which survives renames and always redirects.
    public let shortCode: String?
    /// The custom-name state behind the "Your link" field; nil from an older `.com`.
    public let link: VoiciLinkState?
    /// The attached external domain, if the user has requested one. A
    /// Replace never touches it. Shown optimistically at the top of
    /// WEB DOMAINS as soon as it's requested.
    public let customDomain: String?
    /// Whether .com has verified the CNAME. nil/false = requested but
    /// not yet confirmed. Drives the SUBTLE confirm signal: the apps
    /// list swaps the short link for the custom domain only once true.
    /// (The last-change *time* is NOT here — that's stored on-device;
    /// the server keeps its own rate-limit timer in its DB.)
    public let customDomainConfirmed: Bool?
    public init(
        serviceId: String,
        displayLabel: String,
        canonicalUrl: String,
        instances: [AppLinkInstance],
        shortUrl: String?,
        shortCode: String? = nil,
        link: VoiciLinkState? = nil,
        customDomain: String? = nil,
        customDomainConfirmed: Bool? = nil
    ) {
        self.serviceId = serviceId
        self.displayLabel = displayLabel
        self.canonicalUrl = canonicalUrl
        self.instances = instances
        self.shortUrl = shortUrl
        self.shortCode = shortCode
        self.link = link
        self.customDomain = customDomain
        self.customDomainConfirmed = customDomainConfirmed
    }
}

public struct WipeRestartRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let oldIrkPub: String         // hex
        public let newIrkPub: String         // hex
        public let newCredentialId: String   // hex
        public let newWrappedUmk: String     // base64
        public let issuedAt: Int64           // ms
        public init(
            username: String,
            oldIrkPub: String,
            newIrkPub: String,
            newCredentialId: String,
            newWrappedUmk: String,
            issuedAt: Int64
        ) {
            self.username = username
            self.oldIrkPub = oldIrkPub
            self.newIrkPub = newIrkPub
            self.newCredentialId = newCredentialId
            self.newWrappedUmk = newWrappedUmk
            self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    /// Hex Ed25519 signature by the OLD IRK over the canonical bytes.
    public let signature: String
    /// 32 hex chars (16 random bytes) — server dedupes within 5 min.
    public let idempotencyKey: String
    /// SEC-REPAIR-001: the NEW credential's attestation object (base64url), beside the signed request,
    /// so `.com` keeps checking the new recovery passkey. Bound by the credential id the old IRK signs.
    public let newPasskeyAttestationObject: String?
    /// The admin root's signature over the same canonical bytes: required on accounts that pin an admin root,
    /// since every device of the account can derive the old IRK.
    public let adminRootSignature: String?

    public init(request: Inner, signature: String, idempotencyKey: String, newPasskeyAttestationObject: String? = nil,
                adminRootSignature: String? = nil) {
        self.request = request; self.signature = signature
        self.idempotencyKey = idempotencyKey
        self.newPasskeyAttestationObject = newPasskeyAttestationObject
        self.adminRootSignature = adminRootSignature
    }
}

public struct WipeRestartResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let auditSeq: Int
    public let newIrkPub: String
    public let etag: String?
}

public struct RePairInitiateRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let newIrkPub: String   // hex
        public let oldIrkPub: String   // hex
        public let issuedAt: Int64     // ms
        public init(username: String, newIrkPub: String, oldIrkPub: String, issuedAt: Int64) {
            self.username = username; self.newIrkPub = newIrkPub
            self.oldIrkPub = oldIrkPub; self.issuedAt = issuedAt
        }
    }

    /// v1.2 — the out-of-Apple second factor the Worker REQUIRES when
    /// `account_type === 'multi'` — and (#52) for SINGLE-device
    /// accounts with a second factor enrolled (the 401 carries
    /// `credentialRequired`). Carries a live 6-digit TOTP or a
    /// 10-char recovery code beside (NOT inside) the signed envelope —
    /// codes are ephemeral so they don't belong in canonical bytes
    /// (see RePairInitiate.totpProof in packages/protocol/src/auth.ts).
    /// Omitted only when nothing is enrolled. `method` is one of the
    /// two allowed literals the Worker validates structurally.
    public struct TotpProof: Encodable, Equatable, Sendable {
        public let code: String
        public let method: String   // "totp" | "recovery"
        public init(code: String, method: String) {
            self.code = code; self.method = method
        }
    }

    /// `.com`'s attestation that the caller cleared the cloud-recovery
    /// passphrase gate, handed back by the gated wrapped-UMK fetch.
    /// This is the single-device credential: without one of these
    /// three proofs the Worker refuses the initiate outright, because
    /// `signature` below is made by the key we're asking it to install
    /// and `oldIrkPub` is public (the username lookup serves it).
    public struct RecoveryProof: Encodable, Equatable, Sendable {
        public let token: String
        public init(token: String) { self.token = token }
    }

    public let request: Inner
    public let signature: String      // hex; Ed25519 over canonical-bytes by NEW IRK
    /// Present for multi-device takeovers AND (#52) for single-device
    /// accounts with an enrolled second factor. The Worker rejects an
    /// initiate that needs-but-omits it (401 + `credentialRequired`)
    /// and ignores it when nothing is enrolled.
    public let totpProof: TotpProof?
    /// The cloud-recovery credential (see `RecoveryProof`). Carried
    /// beside the signed envelope, never inside it.
    public let recoveryProof: RecoveryProof?
    /// Hex Ed25519 signature over the SAME canonical bytes as
    /// `signature`, by the account's CURRENTLY REGISTERED IRK. The
    /// key-file / already-signed-in-device credential: whoever holds
    /// the UMK seed can derive that key, and possession of it IS
    /// account ownership. Strongest of the three, and the one a
    /// stranger provably cannot produce.
    public let oldIrkSignature: String?
    /// On an account that pins an admin root the account key alone is no credential: an admin (the admin root, or
    /// an admin by grant's device key) signs the same bytes (docs/account-key-rotation.md).
    public let adminSignature: String?
    public init(
        request: Inner,
        signature: String,
        totpProof: TotpProof? = nil,
        recoveryProof: RecoveryProof? = nil,
        oldIrkSignature: String? = nil,
        adminSignature: String? = nil
    ) {
        self.request = request; self.signature = signature
        self.totpProof = totpProof
        self.recoveryProof = recoveryProof
        self.oldIrkSignature = oldIrkSignature
        self.adminSignature = adminSignature
    }
}

/// Body for POST /api/users/:u/re-pair/complete — a `RePairComplete`
/// envelope signed by the NEW IRK (the key the pending row installs).
/// The endpoint used to be a bare public POST, so anyone could fire
/// the swap the moment a row ripened. The swap TARGET still comes from
/// the pending row, so this authorizes the scheduled rotation and can
/// never redirect it.
public struct RePairCompleteRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let newIrkPub: String   // hex; must equal the pending row's
        public let issuedAt: Int64     // ms
        public init(username: String, newIrkPub: String, issuedAt: Int64) {
            self.username = username; self.newIrkPub = newIrkPub; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String       // hex; Ed25519 by the NEW IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// Body for POST /api/users/:u/re-pair/object (webapp `objectRePair`, Android `RePairObjectRequest`).
public struct RePairObjectRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let newIrkPub: String
        public let issuedAt: Int64
        public init(username: String, newIrkPub: String, issuedAt: Int64) {
            self.username = username; self.newIrkPub = newIrkPub; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String
    public init(request: Inner, signature: String) { self.request = request; self.signature = signature }
}

public enum RePairObjectOutcome: Equatable, Sendable { case cancelled, gone }

/// Body for POST /api/users/:u/re-pair/veto.
public struct RePairVetoRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let newIrkPub: String
        public let initiatedAt: Int64
        public let completesAt: Int64
        public let vetoerPub: String
        public let issuedAt: Int64
        public init(username: String, newIrkPub: String, initiatedAt: Int64, completesAt: Int64, vetoerPub: String, issuedAt: Int64) {
            self.username = username; self.newIrkPub = newIrkPub; self.initiatedAt = initiatedAt
            self.completesAt = completesAt; self.vetoerPub = vetoerPub; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String
    public init(request: Inner, signature: String) { self.request = request; self.signature = signature }
}

public struct RePairInitiateResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let completesAt: Int64
    public let graceMs: Int64
}

public struct RePairCompleteResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let newIrkPub: String
    public let swappedAt: Int64
}

/// M4 — the pending re-pair row as returned by GET /api/users/:u/re-pair.
/// Mirrors the Worker's `handleGetRePair` body (`{ pending }`) and the
/// webapp's `fetchPendingRePair` parse. `objectedAt` non-nil means the
/// rotation was cancelled by another device — the banner hides it.
public struct PendingRePairInfo: Decodable, Equatable, Sendable {
    public let newIrkPub: String
    public let oldIrkPub: String
    public let initiatedAt: Int64
    public let completesAt: Int64
    public let objectedAt: Int64?
    /// The admin key that rejected this attempt, when one did.
    public let vetoedBy: String?
    public init(
        newIrkPub: String,
        oldIrkPub: String,
        initiatedAt: Int64,
        completesAt: Int64,
        objectedAt: Int64? = nil,
        vetoedBy: String? = nil
    ) {
        self.newIrkPub = newIrkPub; self.oldIrkPub = oldIrkPub
        self.initiatedAt = initiatedAt; self.completesAt = completesAt
        self.objectedAt = objectedAt; self.vetoedBy = vetoedBy
    }
}

/// M4 — the GET /re-pair snapshot. `pending == nil` means nothing is in
/// flight; `unavailable == true` means an older Worker doesn't implement
/// the endpoint (404/405) — the caller hides the banner gracefully,
/// exactly like the webapp's `{ pending: null, unavailable: true }`.
/// Built in code from the wire body (PendingRePairWireBody), never
/// decoded directly, so it isn't `Decodable`.
public struct PendingRePairSnapshot: Equatable, Sendable {
    public let pending: PendingRePairInfo?
    public let unavailable: Bool
    public init(pending: PendingRePairInfo?, unavailable: Bool = false) {
        self.pending = pending
        self.unavailable = unavailable
    }
}

public struct AuditEvent: Codable, Equatable, Sendable, Identifiable {
    public let seq: Int
    public let eventKind: String   // "device-disconnected" | "device-replaced" | …
    public let detail: String
    public let devicePrefix: String
    public let postedAt: Int64

    public var id: Int { seq }

    public init(seq: Int, eventKind: String, detail: String, devicePrefix: String, postedAt: Int64) {
        self.seq = seq; self.eventKind = eventKind
        self.detail = detail; self.devicePrefix = devicePrefix
        self.postedAt = postedAt
    }
}

public struct AuditEventListResponse: Codable, Equatable, Sendable {
    public let events: [AuditEvent]
    public init(events: [AuditEvent]) { self.events = events }
}

public struct AccountDirectoryAuthorization: Equatable, Sendable {
    public let deviceId: String
    public let signerPubHex: String
    public let requestId: String
    public let issuedAt: Int64
    public let signatureHex: String

    public init(deviceId: String, signerPubHex: String, requestId: String, issuedAt: Int64, signatureHex: String) {
        self.deviceId = deviceId
        self.signerPubHex = signerPubHex
        self.requestId = requestId
        self.issuedAt = issuedAt
        self.signatureHex = signatureHex
    }
}

public struct DirectoryProfileEnvelope: Codable, Equatable, Sendable {
    public let accountId: String
    public let deviceId: String?
    public let revision: Int64
    public let keyVersion: Int64
    public let nonceHex: String
    public let ciphertextHex: String
    public let issuedAt: Int64
    public let signerPubHex: String
    public let signatureHex: String
    public init(accountId: String, deviceId: String? = nil, revision: Int64, keyVersion: Int64, nonceHex: String, ciphertextHex: String, issuedAt: Int64, signerPubHex: String, signatureHex: String) {
        self.accountId = accountId; self.deviceId = deviceId; self.revision = revision
        self.keyVersion = keyVersion; self.nonceHex = nonceHex; self.ciphertextHex = ciphertextHex
        self.issuedAt = issuedAt; self.signerPubHex = signerPubHex; self.signatureHex = signatureHex
    }
}

public struct DirectoryManagedProfileEnvelope: Codable, Equatable, Sendable {
    public let accountId: String
    public let deviceId: String
    public let revision: Int64
    public let keyVersion: Int64
    public let nonceHex: String
    public let ciphertextHex: String
    public let locked: Bool
    public let issuedAt: Int64
    public let signerPubHex: String
    public let signatureHex: String
    public init(accountId: String, deviceId: String, revision: Int64, keyVersion: Int64, nonceHex: String, ciphertextHex: String, locked: Bool, issuedAt: Int64, signerPubHex: String, signatureHex: String) {
        self.accountId = accountId; self.deviceId = deviceId; self.revision = revision
        self.keyVersion = keyVersion; self.nonceHex = nonceHex; self.ciphertextHex = ciphertextHex
        self.locked = locked; self.issuedAt = issuedAt; self.signerPubHex = signerPubHex
        self.signatureHex = signatureHex
    }
}

public struct DirectoryProfileWriteRequest: Codable, Equatable, Sendable {
    public let profile: DirectoryProfileEnvelope
    public let expectedRevision: Int64
    public init(profile: DirectoryProfileEnvelope, expectedRevision: Int64) {
        self.profile = profile; self.expectedRevision = expectedRevision
    }
}

public struct DirectoryManagedProfileWriteRequest: Codable, Equatable, Sendable {
    public let profile: DirectoryManagedProfileEnvelope
    public let expectedRevision: Int64
    public init(profile: DirectoryManagedProfileEnvelope, expectedRevision: Int64) {
        self.profile = profile; self.expectedRevision = expectedRevision
    }
}

private struct DirectoryDeleteRequest: Codable { let expectedRevision: Int64 }

public struct AccountDirectoryAccountProfile: Codable, Equatable, Sendable {
    public let accountId: String
    public let revision: Int64
    public let keyVersion: Int64
    public let nonceHex: String
    public let ciphertextHex: String
    public let signerPubHex: String
    public let signatureHex: String
    public let issuedAt: Int64
    public let updatedAt: Int64
}

public struct AccountDirectoryDevice: Codable, Equatable, Sendable, Identifiable {
    public let accountId: String
    public let deviceId: String
    public let devicePubHex: String
    public let platformClass: String?
    public let createdAt: Int64
    public let lastSeenAt: Int64
    public let revokedAt: Int64?
    public let supportCode: String
    public var id: String { deviceId }
}

public struct AccountDirectoryGrant: Codable, Equatable, Sendable {
    public let grantId: String
    public let username: String
    public let deviceId: String
    public let devicePubHex: String
    public let scopesJson: String
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let signatureHex: String
    public let revokedAt: Int64?
    public let signerRoot: String

    public var scopes: Set<String> {
        guard let data = scopesJson.data(using: .utf8),
              let values = try? JSONDecoder().decode([String].self, from: data)
        else { return [] }
        return Set(values)
    }
}

public struct AccountDirectorySelfProfile: Codable, Equatable, Sendable {
    public let accountId: String
    public let deviceId: String
    public let revision: Int64
    public let keyVersion: Int64
    public let nonceHex: String
    public let ciphertextHex: String
    public let signerPubHex: String
    public let signatureHex: String
    public let issuedAt: Int64
    public let updatedAt: Int64
}

public struct AccountDirectoryManagedProfile: Codable, Equatable, Sendable {
    public let accountId: String
    public let deviceId: String
    public let revision: Int64
    public let keyVersion: Int64
    public let nonceHex: String
    public let ciphertextHex: String
    public let locked: Bool
    public let signerPubHex: String
    public let signatureHex: String
    public let issuedAt: Int64
    public let updatedAt: Int64
}

public struct AccountDirectoryResponse: Codable, Equatable, Sendable {
    public let accountId: String
    public let accountProfile: AccountDirectoryAccountProfile?
    public let devices: [AccountDirectoryDevice]
    public let grants: [AccountDirectoryGrant]
    public let selfProfiles: [AccountDirectorySelfProfile]
    public let managedProfiles: [AccountDirectoryManagedProfile]
    /// Each device's X-Wing receive key (docs/account-key-rotation.md); nil from a `.com` that predates them.
    public let receiveKeys: [DeviceReceiveKeyRecord]?

    public init(
        accountId: String,
        accountProfile: AccountDirectoryAccountProfile?,
        devices: [AccountDirectoryDevice],
        grants: [AccountDirectoryGrant],
        selfProfiles: [AccountDirectorySelfProfile],
        managedProfiles: [AccountDirectoryManagedProfile],
        receiveKeys: [DeviceReceiveKeyRecord]? = nil
    ) {
        self.accountId = accountId
        self.accountProfile = accountProfile
        self.devices = devices
        self.grants = grants
        self.selfProfiles = selfProfiles
        self.managedProfiles = managedProfiles
        self.receiveKeys = receiveKeys
    }
}

/// v1.2 Phase 4 — GET /api/users/:u response shape. The Worker
/// returns the canonical claimedAt + accountType + totpEnrolledAt
/// columns; nothing else security-sensitive is echoed. Used by the
/// Settings → Account security screen to render the account-type
/// badge ("Single-device" vs "Multi-device + 2FA") without a
/// separate roundtrip.
public struct UsernameLookupResponse: Codable, Equatable, Sendable {
    public let username: String
    public let irkPub: String
    public let claimedAt: Int64
    /// "single" or "multi". Pre-migration rows default to "single".
    public let accountType: String
    /// Wall-clock ms of the successful TOTP enroll-confirm, or nil.
    public let totpEnrolledAt: Int64?
    /// The admin root `.com` pins (nil: none yet, or an older `.com`).
    public let adminRootPub: String?
    /// The account key epoch (docs/account-key-rotation.md); nil from an older `.com` (= 0).
    public let keyEpoch: Int64?

    public init(
        username: String,
        irkPub: String,
        claimedAt: Int64,
        accountType: String,
        totpEnrolledAt: Int64?,
        adminRootPub: String? = nil,
        keyEpoch: Int64? = nil
    ) {
        self.username = username
        self.irkPub = irkPub
        self.claimedAt = claimedAt
        self.accountType = accountType
        self.totpEnrolledAt = totpEnrolledAt
        self.adminRootPub = adminRootPub
        self.keyEpoch = keyEpoch
    }
}

/// v1.2 Phase 3 — POST /api/users/:u/totp/enroll-begin. The signed
/// body's canonical-bytes spec lives in @flagship/protocol
/// `TAG_TOTP_ENROLL_BEGIN`. The Worker rejects unless the IRK
/// signature matches the row's stored irkPubHex AND the issuedAt
/// is within the 5-minute freshness window.
public struct TotpEnrollBeginRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let issuedAt: Int64
        public init(username: String, issuedAt: Int64) {
            self.username = username; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String  // hex Ed25519 by the user's IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

public struct TotpEnrollBeginResponse: Decodable, Equatable, Sendable {
    /// Base32 secret the user can paste into an authenticator app
    /// that doesn't support QR scanning.
    public let secret: String
    /// Full otpauth:// URL — used for "Copy link" affordances and as
    /// the source of the QR rendering.
    public let otpauthUrl: String
    /// PNG-encoded QR code, base64-encoded WITHOUT a data-URL prefix.
    /// SwiftUI clients prepend `data:image/png;base64,` before
    /// feeding it into an Image view (see AccountSecurityEnableSheet).
    public let qrPngBase64: String
    /// "Flagship" — surfaced as the authenticator app's issuer label.
    public let issuer: String
}

/// v1.2 Phase 3 — POST /api/users/:u/totp/enroll-confirm. Canonical
/// bytes match `TAG_TOTP_ENROLL_CONFIRM`. The 6-digit `code` is
/// validated against the staged secret synchronously beside the
/// signature check; the code is NOT in the canonical bytes (codes
/// are ephemeral, see RePairInitiate.totpProof for the same
/// rationale).
public struct TotpEnrollConfirmRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let issuedAt: Int64
        public init(username: String, issuedAt: Int64) {
            self.username = username; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String  // hex
    public let code: String       // 6-digit TOTP sample
    public init(request: Inner, signature: String, code: String) {
        self.request = request; self.signature = signature; self.code = code
    }
}

public struct TotpEnrollConfirmResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    /// Always "multi" on success.
    public let accountType: String
    public let totpEnrolledAt: Int64
    /// 10 plaintext recovery codes. This is the ONE time they leave
    /// the Worker — losing this response means the user has to
    /// re-enroll. The UI MUST gate dismissal of the codes screen
    /// behind an explicit "I've saved these" confirmation.
    public let recoveryCodes: [String]
}

/// v1.2 Phase 3 — POST /api/users/:u/totp/disable.
public struct TotpDisableRequest: Encodable, Sendable {
    public struct Inner: Encodable, Sendable {
        public let username: String
        public let issuedAt: Int64
        public init(username: String, issuedAt: Int64) {
            self.username = username; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String
    /// Live 6-digit TOTP OR a 10-char recovery code. Same dual-mode
    /// shape as RePairInitiate.totpProof.
    public let code: String
    public init(request: Inner, signature: String, code: String) {
        self.request = request; self.signature = signature; self.code = code
    }
}

public struct TotpDisableResponse: Decodable, Equatable, Sendable {
    public let ok: Bool
    /// Always "single" on success.
    public let accountType: String
}

/// On-wire body for GET /api/users/:u/re-pair — the Worker wraps the
/// row (or null) under `pending`. Kept private so the public surface is
/// the flattened `PendingRePairSnapshot`.
private struct PendingRePairWireBody: Decodable {
    let pending: PendingRePairInfo?
}

/// Worker-side install-event row. The daemon (and the Alpine
/// installer scripts) POST these as `{ event, detail }`; the Worker
/// assigns a `seq` and `postedAt` and lists them back.
public struct InstallEventRecord: Codable, Equatable, Sendable {
    public let seq: Int
    public let eventName: String       // "registered" | "boot" | "tunnel-online" | "cert-issued" | "ready" | "failed" …
    public let detail: String          // for "ready" carries serverFqdn; for "failed" carries the reason
    public let postedAt: Int64

    public init(seq: Int, eventName: String, detail: String, postedAt: Int64) {
        self.seq = seq; self.eventName = eventName
        self.detail = detail; self.postedAt = postedAt
    }
}

public struct InstallEventsPollResponse: Codable, Equatable, Sendable {
    public let serial: String
    public let events: [InstallEventRecord]
    public let cursor: Int

    public init(serial: String, events: [InstallEventRecord], cursor: Int) {
        self.serial = serial; self.events = events; self.cursor = cursor
    }
}

// MARK: - Provisioning status (per-order install timeline)

/// One ordered step of the provisioning timeline. Mirrors
/// `PROVISION_STATUS_PHASES` in
/// packages/control-plane/src/provisionStatus.ts. The string raw value
/// IS the wire phase the box reports; `.unknown` is the forward-compat
/// fallback for a phase a newer Worker introduces that this binary
/// doesn't yet know about (it is decoded but never appears in the
/// canonical `ordered` ladder so the timeline still renders cleanly).
public enum ProvisionStatusPhase: String, Codable, Equatable, Sendable, CaseIterable {
    case booting
    case partitioning
    case installing
    /// The flagship bootstrap (git clone + apt + nodejs) — the post-install
    /// software fetch. The base OS is already on the USB, so this follows
    /// `installing` on the wire.
    case downloading
    case registering
    case sealing
    /// The install finished + the box has registered + sealed: it powered off
    /// awaiting the user to unplug the USB + power back on. ACTION-NEEDED, the
    /// final pre-poweroff checkpoint — sorts AFTER sealing (`live` is success).
    case installed
    case pairing
    case live
    case error
    /// Forward-compat sentinel for an unrecognised wire phase. Never
    /// part of `ordered`.
    case unknown

    /// The happy-path ladder, in order, EXCLUDING the terminal `error`
    /// (and the `unknown` sentinel). The timeline renders one row per
    /// entry here; `live` is the terminal success state. `installed`
    /// sits between `sealing` and `pairing` — the final pre-poweroff
    /// action-needed rung, not a done state.
    public static let ordered: [ProvisionStatusPhase] = [
        .booting, .partitioning, .installing, .downloading,
        .registering, .sealing, .installed, .pairing, .live,
    ]

    /// Human, on-brand title for each step. THE single source of phase
    /// titles for every iOS/watch/widget/push surface — byte-identical
    /// to `PHASE_TITLES` in packages/control-plane/src/provisionStatus.ts
    /// so the in-app copy matches the push banner the user just tapped.
    public var title: String {
        switch self {
        case .booting:      return "Booting up"
        case .downloading:  return "Downloading"
        case .partitioning: return "Partitioning disk"
        case .installing:   return "Installing"
        case .installed:    return "Install complete"
        case .registering:  return "Registering with Flagship"
        case .sealing:      return "Sealing your disk key"
        case .pairing:      return "Pairing with your phone"
        case .live:         return "Your server is live"
        case .error:        return "Setup hit a problem"
        case .unknown:      return "Working…"
        }
    }

    /// Longer body copy per phase — byte-identical to `PHASE_BODIES` in
    /// provisionStatus.ts (the push body source). The error body is
    /// "Setup failed: <detail>" when a detail is present; consumers
    /// compose that themselves.
    public var body: String {
        switch self {
        case .booting:      return "Your server has booted and started setting itself up."
        case .downloading:  return "Downloading the server software."
        case .partitioning: return "Preparing the disk."
        case .installing:   return "Installing the server software."
        case .installed:    return "The install finished. If it ran from a USB stick, unplug it and power the server back on."
        case .registering:  return "Your server is checking in with Flagship."
        case .sealing:      return "Sealing your encrypted disk key."
        case .pairing:      return "Your server is pairing with your phone."
        case .live:         return "Your server is live and ready to use."
        case .error:        return "Setup ran into a problem."
        case .unknown:      return ""
        }
    }

    /// The canonical UI group this phase rolls up into. Mirrors the
    /// contract projection table (design §1.2) — every iOS/Android/
    /// webapp grouped ladder derives the SAME grouping from this:
    ///   Booting     ← booting, partitioning
    ///   Installing  ← installing, downloading
    ///   Registering ← registering, pairing
    ///   Securing    ← sealing
    ///   Installed   ← installed  (ACTION-NEEDED: unplug the USB)
    ///   Ready       ← live
    /// (`error` fails the currently-active group; it has no group of its
    /// own and is handled separately by the renderer.)
    public enum Group: String, Sendable, Equatable, CaseIterable {
        case booting, installing, registering, securing, installed, ready

        public var label: String {
            switch self {
            case .booting:      return "Booting"
            case .installing:   return "Installing"
            case .registering:  return "Registering"
            case .securing:     return "Securing"
            case .installed:    return "Install complete"
            case .ready:        return "Ready"
            }
        }
    }

    /// Maps a ladder phase onto its canonical UI group. `error`/`unknown`
    /// have no own group → nil (the renderer fails the active group).
    public var group: Group? {
        switch self {
        case .booting, .partitioning:               return .booting
        case .installing, .downloading:             return .installing
        case .registering, .pairing:                return .registering
        case .sealing:                              return .securing
        case .installed:                            return .installed
        case .live:                                 return .ready
        case .error, .unknown:                      return nil
        }
    }

    /// Forward-compatible decode: an unrecognised wire string decodes to
    /// `.unknown` rather than throwing so an older client doesn't crash
    /// on a newer Worker.
    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = ProvisionStatusPhase(rawValue: raw) ?? .unknown
    }

    /// Terminal phases stop the poller (success or failure).
    public var isTerminal: Bool { self == .live || self == .error }
}

/// One entry in a provision-status row's append-only history. Mirrors
/// `ProvisionStatusHistoryEntry` in packages/storage/src/types.ts
/// EXACTLY: `{ phase, detail?, ts }`.
public struct ProvisionStatusEntry: Codable, Equatable, Sendable, Identifiable {
    public let phase: ProvisionStatusPhase
    public let detail: String?
    /// Wall-clock ms of the report.
    public let ts: Int64

    /// Stable id for SwiftUI lists — phase + timestamp uniquely
    /// identifies a checkpoint (the box never posts two of the same
    /// phase at the same ms).
    public var id: String { "\(phase.rawValue)-\(ts)" }

    public init(phase: ProvisionStatusPhase, detail: String? = nil, ts: Int64) {
        self.phase = phase
        self.detail = detail
        self.ts = ts
    }
}

/// GET /api/order/<serial>/status response. Mirrors
/// `ProvisionStatusRecord` in packages/storage/src/types.ts EXACTLY:
/// `{ serial, serverDomain?, phase, detail?, updatedAt, history[] }`.
/// A 404 ("no status") is surfaced as `nil` by the client, not this
/// type — there is no separate "absent" sentinel.
public struct ProvisionStatus: Codable, Equatable, Sendable {
    public let serial: String
    /// The server FQDN once the box has registered it; nil before then.
    public let serverDomain: String?
    /// The latest reported phase.
    public let phase: ProvisionStatusPhase
    /// Free-form latest detail (error text, percentage, etc.).
    public let detail: String?
    /// Wall-clock ms of the latest report.
    public let updatedAt: Int64
    /// Append-only history of every phase report, oldest first.
    public let history: [ProvisionStatusEntry]
    /// First contact (docs/first-contact.md 4): the keys Studio read on a hosted VM's console (up to
    /// four, newest last), each with its MAC under the confirm key the phone gave Studio. Unverified
    /// until the phone checks it.
    public let serverSeen: [ServerSeen]?

    public struct ServerSeen: Codable, Equatable, Sendable {
        public let stkPubHex: String
        public let macHex: String
        public let at: Int64?
        public init(stkPubHex: String, macHex: String, at: Int64? = nil) {
            self.stkPubHex = stkPubHex; self.macHex = macHex; self.at = at
        }
    }

    public init(
        serial: String,
        serverDomain: String? = nil,
        phase: ProvisionStatusPhase,
        detail: String? = nil,
        updatedAt: Int64,
        history: [ProvisionStatusEntry],
        serverSeen: [ServerSeen]? = nil
    ) {
        self.serverSeen = serverSeen
        self.serial = serial
        self.serverDomain = serverDomain
        self.phase = phase
        self.detail = detail
        self.updatedAt = updatedAt
        self.history = history
    }
}

/// POST /api/push/register — IRK-signed registration of a provider token
/// bound to the immutable account-scoped device identity.
public struct PushTokenRegisterRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let deviceId: String
        public let platform: String            // "apns" | "fcm" | "webpush"
        public let providerToken: String       // APNs hex token (lowercased)
        public let pushX25519Pub: String       // hex
        public let issuedAt: Int64
        public init(
            username: String, deviceId: String, platform: String,
            providerToken: String, pushX25519Pub: String, issuedAt: Int64
        ) {
            self.username = username; self.deviceId = deviceId; self.platform = platform
            self.providerToken = providerToken
            self.pushX25519Pub = pushX25519Pub
            self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String               // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

public struct PushTokenRegisterResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let tokenId: String
    public init(ok: Bool, tokenId: String) { self.ok = ok; self.tokenId = tokenId }
}

/// `{ request, signature }` body for `DELETE /api/push/<token-id>`. Revoke
/// is IRK-signed (SEC): `.com` resolves the token owner from the stored row
/// and verifies this signature over `flagship/push-token-revoke/v1` before
/// deleting the tether. The `tokenId` here MUST equal the URL segment.
/// Mirrors the Worker's `RevokeBody` in packages/control-plane/src/push.ts.
public struct PushTokenRevokeRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let tokenId: String
        public let issuedAt: Int64
        public init(tokenId: String, issuedAt: Int64) {
            self.tokenId = tokenId; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String               // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// Phase 3b — POST /api/users/<account>/devices/admit body. Carries the
/// admin-signed `DeviceAdmit` envelope + the incoming device's own
/// push-token registration. The Worker verifies `admitSig` under the
/// account's CURRENT IRK; the registration `signature` is carried for
/// storage but NOT verified (the incoming device holds no account IRK —
/// the admit is the IRK consent). Field names mirror the Worker's
/// `AdmitBody` exactly. See handleVouchedDeviceAdmit in
/// packages/control-plane/src/push.ts.
public struct DeviceAdmitRequest: Codable, Equatable, Sendable {
    public struct Admit: Codable, Equatable, Sendable {
        public let username: String
        public let deviceId: String
        public let newDevicePubHex: String   // lowercased hex, 32 bytes
        public let issuedAt: Int64
        public init(username: String, deviceId: String, newDevicePubHex: String, issuedAt: Int64) {
            self.username = username
            self.deviceId = deviceId
            self.newDevicePubHex = newDevicePubHex
            self.issuedAt = issuedAt
        }
    }
    public struct Grant: Codable, Equatable, Sendable {
        public let grantId: String
        public let username: String
        public let deviceId: String
        public let devicePubHex: String
        public let scopes: [String]
        public let issuedAt: Int64
        public let expiresAt: Int64
        public let signerRoot: String
        public init(grantId: String, username: String, deviceId: String, devicePubHex: String, scopes: [String], issuedAt: Int64, expiresAt: Int64, signerRoot: String) {
            self.grantId = grantId; self.username = username; self.deviceId = deviceId
            self.devicePubHex = devicePubHex; self.scopes = scopes; self.issuedAt = issuedAt
            self.expiresAt = expiresAt; self.signerRoot = signerRoot
        }
    }
    public let admit: Admit
    public let admitSig: String                    // hex; Ed25519 by account IRK
    public let grant: Grant
    public let grantSignature: String
    /// The signing root's hybrid companion over the grant (pq-suites.md §20), from the pairing bundle.
    public let grantPqSignature: PqSignatureWire?
    public let profile: AccountBootstrapRequest.Profile
    /// The push registration; nil when the device holds no push token yet (it registers once it has one).
    public let request: PushTokenRegisterRequest.Inner?
    public let signature: String?                  // hex; carried, not verified
    /// The device's kind for the Trusted devices lists, sent when `request` is nil.
    public let platformClass: String?
    public init(
        admit: Admit,
        admitSig: String,
        grant: Grant,
        grantSignature: String,
        grantPqSignature: PqSignatureWire? = nil,
        profile: AccountBootstrapRequest.Profile,
        request: PushTokenRegisterRequest.Inner?,
        signature: String?,
        platformClass: String? = nil
    ) {
        self.admit = admit
        self.admitSig = admitSig
        self.grant = grant
        self.grantSignature = grantSignature
        self.grantPqSignature = grantPqSignature
        self.profile = profile
        self.request = request
        self.signature = signature
        self.platformClass = platformClass
    }
}

/// Phase 3b — devices/admit success body. `quarantineUntil` is the
/// wall-clock ms (now + 14d) before which the freshly-admitted device
/// can't revoke others / reach `ukey.*`; the incoming UI renders the
/// countdown from it.
public struct DeviceAdmitResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    /// Absent when the join carried no push registration.
    public let tokenId: String?
    public let quarantineUntil: Int64?
    public init(ok: Bool, tokenId: String?, quarantineUntil: Int64?) {
        self.ok = ok
        self.tokenId = tokenId
        self.quarantineUntil = quarantineUntil
    }
}

// MARK: - Watch delegate keys (wire types)

/// POST /api/users/:u/watch-delegates body. `grant` mirrors the cloud's
/// `WatchDelegateKey` (the field names match the Worker's MintBody.grant) and
/// `signature` is the IRK Ed25519 signature over its canonical bytes.
public struct WatchDelegateMintRequest: Codable, Equatable, Sendable {
    public struct Grant: Codable, Equatable, Sendable {
        public let grantId: String
        public let username: String
        /// lowercased hex, 32 bytes.
        public let delegatePubKey: String
        public let scopes: [String]
        public let issuedAt: Int64
        public let expiresAt: Int64
        public init(grantId: String, username: String, delegatePubKey: String, scopes: [String], issuedAt: Int64, expiresAt: Int64) {
            self.grantId = grantId
            self.username = username
            self.delegatePubKey = delegatePubKey
            self.scopes = scopes
            self.issuedAt = issuedAt
            self.expiresAt = expiresAt
        }
    }
    public let grant: Grant
    /// hex; Ed25519 by account IRK over the grant's canonical bytes.
    public let signature: String
    public init(grant: Grant, signature: String) {
        self.grant = grant
        self.signature = signature
    }
}

/// POST /api/users/:u/watch-delegates success body.
public struct WatchDelegateMintResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let grantId: String
    public let expiresAt: Int64
    /// Present when the mint replaced a prior active delegate (one-per-user).
    public let replacedGrantId: String?
    public init(ok: Bool, grantId: String, expiresAt: Int64, replacedGrantId: String?) {
        self.ok = ok
        self.grantId = grantId
        self.expiresAt = expiresAt
        self.replacedGrantId = replacedGrantId
    }
}

/// One active delegate as returned by GET /api/users/:u/watch-delegates.
public struct WatchDelegateInfo: Codable, Equatable, Sendable, Identifiable {
    public let grantId: String
    public let delegatePubKey: String
    public let scopes: [String]
    public let issuedAt: Int64
    public let expiresAt: Int64
    public var id: String { grantId }
    public init(grantId: String, delegatePubKey: String, scopes: [String], issuedAt: Int64, expiresAt: Int64) {
        self.grantId = grantId
        self.delegatePubKey = delegatePubKey
        self.scopes = scopes
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }
}

/// GET /api/users/:u/watch-delegates body. The cloud lists only delegates
/// that are un-revoked AND still verify under the account's current IRK.
public struct WatchDelegatesListResponse: Codable, Equatable, Sendable {
    public let username: String
    public let delegates: [WatchDelegateInfo]
    public init(username: String, delegates: [WatchDelegateInfo]) {
        self.username = username
        self.delegates = delegates
    }
}

/// POST /api/users/:u/watch-delegates/revoke body.
public struct WatchDelegateRevokeRequest: Codable, Equatable, Sendable {
    public struct Request: Codable, Equatable, Sendable {
        public let grantId: String
        public let username: String
        public let issuedAt: Int64
        public init(grantId: String, username: String, issuedAt: Int64) {
            self.grantId = grantId
            self.username = username
            self.issuedAt = issuedAt
        }
    }
    public let request: Request
    /// hex; Ed25519 by account IRK over the revoke envelope's canonical bytes.
    public let signature: String
    public init(request: Request, signature: String) {
        self.request = request
        self.signature = signature
    }
}

/// POST /api/auth-code/<serial>/revoke — IRK-signed revocation. The
/// phone fires this when the user taps Cancel order on a pending pod.
/// Mirrors the canonical-bytes tag `flagship/auth-code-revoke/v1` +
/// the existing handler in packages/control-plane/src/authCode.ts.
public struct AuthCodeRevokeRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let serial: String
        public let username: String
        public let issuedAt: Int64
        public init(serial: String, username: String, issuedAt: Int64) {
            self.serial = serial; self.username = username; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// POST /api/server/release — IRK-signed release of a reserved server
/// name. The phone fires this when the user cancels a pending/abandoned
/// server. Mirrors the canonical-bytes tag
/// `flagship/release-server-name/v1` (`tag|username|serverDomain|issuedAt`)
/// + the @flagship/protocol `ReleaseServerName` shape. Authorization is
/// the IRK signature itself — only the account owner can produce it.
public struct ReleaseServerNameRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let serverDomain: String
        public let issuedAt: Int64
        public init(username: String, serverDomain: String, issuedAt: Int64) {
            self.username = username; self.serverDomain = serverDomain; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// #43 — POST /api/users/:u/outstanding-orders. IRK-signed envelope
/// listing the account's in-flight install orders. Canonical bytes =
/// `flagship/outstanding-orders/v1|username|issuedAt` (see
/// FlagshipCore.OutstandingOrders.canonicalBytes), matching the .com
/// handler. A read, but POST-with-signed-body is the IRK-auth shape.
public struct OutstandingOrdersRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let issuedAt: Int64
        public init(username: String, issuedAt: Int64) {
            self.username = username; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// One in-flight install order. `fqdn` is the predicted
/// `<serverName>.<username>.flagship.services` (identical whether or not
/// the box has registered). `phase` is the latest reported provisioning
/// phase, or nil if none reported yet.
public struct OutstandingOrder: Codable, Equatable, Sendable, Identifiable {
    public let serial: String
    public let serverName: String
    public let fqdn: String
    public let phase: ProvisionStatusPhase?
    public let createdAt: Int64
    public var id: String { serial }
    public init(serial: String, serverName: String, fqdn: String, phase: ProvisionStatusPhase?, createdAt: Int64) {
        self.serial = serial; self.serverName = serverName
        self.fqdn = fqdn; self.phase = phase; self.createdAt = createdAt
    }
}

public struct OutstandingOrdersResponse: Codable, Equatable, Sendable {
    public let username: String
    public let orders: [OutstandingOrder]
    public init(username: String, orders: [OutstandingOrder]) {
        self.username = username; self.orders = orders
    }
}

/// P13 — POST /api/server-registry/revoke. IRK-signed envelope that
/// declares a server DEAD (kill switch). The box will refuse to boot
/// on its next reboot — irreversible. Mirrors the canonical-bytes
/// tag `flagship/revoke/v1` (`tag|userId|revokedServerId|reason|issuedAt`)
/// + the @flagship/protocol `ServerRevocation` shape.
public struct ServerRevocationRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let userId: String
        public let revokedServerId: String
        /// One of {"lost", "stolen", "decommissioned"}.
        public let reason: String
        public let issuedAt: Int64
        public init(userId: String, revokedServerId: String, reason: String, issuedAt: Int64) {
            self.userId = userId; self.revokedServerId = revokedServerId
            self.reason = reason; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// POST /api/server-registry/unrevoke. Canonical bytes
/// `flagship/server-unrevoke/v1|username|serverDomain|issuedAt`
/// (FlagshipCore.ServerUnrevocation).
public struct ServerUnrevocationRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let serverDomain: String
        public let issuedAt: Int64
        public init(username: String, serverDomain: String, issuedAt: Int64) {
            self.username = username; self.serverDomain = serverDomain; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, sensitive-order key
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// `{ok, unrevokedAt, dnsRepublished}` on a restore, `{ok, alreadyActive}`
/// when the server wasn't revoked.
public struct ServerUnrevocationResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let unrevokedAt: Int64?
    public let dnsRepublished: Int?
    public let alreadyActive: Bool?
    public init(ok: Bool = true, unrevokedAt: Int64? = nil, dnsRepublished: Int? = nil, alreadyActive: Bool? = nil) {
        self.ok = ok; self.unrevokedAt = unrevokedAt
        self.dnsRepublished = dnsRepublished; self.alreadyActive = alreadyActive
    }
}

// MARK: - Wire types

/// POST /api/username/claim — idempotent. The Worker checks the IRK
/// signature and persists the binding {username → irkPub}. A 409 means
/// the same IRK already owns this username (still success on retry).
public struct UsernameClaimRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let irkPub: String       // hex
        public let issuedAt: Int64
        public init(username: String, irkPub: String, issuedAt: Int64) {
            self.username = username; self.irkPub = irkPub; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String        // hex, IRK over canonical bytes
    /// Slice D (docs/device-admin-tier-spec.md §1.2) — the account's pinned
    /// ADMIN MASTER ROOT pubkey (hex). A TOP-LEVEL sibling of `request` +
    /// `signature`, signed by the v2 claim (flagship/claim-username/v2; nil = the
    /// empty field). The Worker records it next to the IRK.
    public let adminRootPub: String?
    public init(request: Inner, signature: String, adminRootPub: String? = nil) {
        self.request = request; self.signature = signature
        self.adminRootPub = adminRootPub
    }
}

public struct AccountBootstrapRequest: Codable, Equatable, Sendable {
    public struct Claim: Codable, Equatable, Sendable {
        public let request: UsernameClaimRequest.Inner
        public let signature: String
        public init(request: UsernameClaimRequest.Inner, signature: String) {
            self.request = request
            self.signature = signature
        }
    }
    public struct Device: Codable, Equatable, Sendable {
        public let deviceId: String
        public let devicePubHex: String
        public let platformClass: String
        public init(deviceId: String, devicePubHex: String, platformClass: String) {
            self.deviceId = deviceId
            self.devicePubHex = devicePubHex
            self.platformClass = platformClass
        }
    }
    public struct Grant: Codable, Equatable, Sendable {
        public let grantId: String
        public let username: String
        public let deviceId: String
        public let devicePubHex: String
        public let scopes: [String]
        public let issuedAt: Int64
        public let expiresAt: Int64
        public let signatureHex: String
        /// The admin root's hybrid companion over the grant (pq-suites.md §20).
        public let pqSignature: PqSignatureWire?
        public init(grantId: String, username: String, deviceId: String, devicePubHex: String, scopes: [String], issuedAt: Int64, expiresAt: Int64, signatureHex: String,
                    pqSignature: PqSignatureWire? = nil) {
            self.grantId = grantId; self.username = username; self.deviceId = deviceId
            self.devicePubHex = devicePubHex; self.scopes = scopes; self.issuedAt = issuedAt
            self.expiresAt = expiresAt; self.signatureHex = signatureHex; self.pqSignature = pqSignature
        }
    }
    public struct Profile: Codable, Equatable, Sendable {
        public let accountId: String
        public let deviceId: String?
        public let revision: Int64
        public let keyVersion: Int64
        public let nonceHex: String
        public let ciphertextHex: String
        public let issuedAt: Int64
        public let signerPubHex: String
        public let signatureHex: String
        public init(accountId: String, deviceId: String? = nil, revision: Int64, keyVersion: Int64, nonceHex: String, ciphertextHex: String, issuedAt: Int64, signerPubHex: String, signatureHex: String) {
            self.accountId = accountId; self.deviceId = deviceId; self.revision = revision
            self.keyVersion = keyVersion; self.nonceHex = nonceHex; self.ciphertextHex = ciphertextHex
            self.issuedAt = issuedAt; self.signerPubHex = signerPubHex; self.signatureHex = signatureHex
        }
    }
    public let claim: Claim
    public let aidPub: String
    public let adminRootPub: String
    public let device: Device
    public let grant: Grant
    public let accountProfile: Profile
    public let deviceProfile: Profile
    public init(claim: Claim, aidPub: String, adminRootPub: String, device: Device, grant: Grant, accountProfile: Profile, deviceProfile: Profile) {
        self.claim = claim; self.aidPub = aidPub; self.adminRootPub = adminRootPub
        self.device = device; self.grant = grant; self.accountProfile = accountProfile
        self.deviceProfile = deviceProfile
    }
}

public struct AccountBootstrapResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let username: String
    public let accountId: String
    public let deviceId: String
    public let created: Bool
}

/// POST /api/auth-code/issue — registers a serial-keyed AuthCode that
/// authorizes the freshly-booted server to register itself.
public struct AuthCodeIssueRequest: Codable, Equatable, Sendable {
    public let code: AuthCodeWire
    public let signature: String        // hex, IRK over canonical bytes
    /// hex, the admin root over `AuthCode.adminCanonicalBytes()`. Adding a
    /// server is admin-only: `.com` refuses a code on an admin-pinned account
    /// without it. Nil only for a demo account (no admin root pinned).
    public let adminSignature: String?
    public init(code: AuthCodeWire, signature: String, adminSignature: String? = nil) {
        self.code = code; self.signature = signature; self.adminSignature = adminSignature
    }
}

public struct AuthCodeWire: Codable, Equatable, Sendable {
    public let version: Int
    public let serial: String
    public let username: String
    public let serverName: String
    public let serverDomain: String
    public let delegatedPubKey: String   // hex
    public let userPubKey: String        // hex (the IRK's public key)
    public let issuedAt: Int64
    public let expiresAt: Int64
    /// Slice D (docs/device-admin-tier-spec.md §1.3, D-1) — the account's pinned
    /// ADMIN MASTER ROOT pubkey (hex). Rides INSIDE the AuthCode so it is
    /// signature-covered by `authCodeUserSignature` and `.com`'s register gate;
    /// the box reads it at first boot into `ServerConfig.adminRootPub`. Optional
    /// + backward-compatible (absent ⇒ AuthCode canonical bytes are byte-identical
    /// to pre-D; present ⇒ appended `ar=<hex>` — see `AuthCode.canonicalBytes`).
    public let adminRootPubKey: String?
    public init(
        version: Int, serial: String, username: String, serverName: String,
        serverDomain: String, delegatedPubKey: String, userPubKey: String,
        issuedAt: Int64, expiresAt: Int64, adminRootPubKey: String? = nil
    ) {
        self.version = version; self.serial = serial; self.username = username
        self.serverName = serverName; self.serverDomain = serverDomain
        self.delegatedPubKey = delegatedPubKey; self.userPubKey = userPubKey
        self.issuedAt = issuedAt; self.expiresAt = expiresAt
        self.adminRootPubKey = adminRootPubKey
    }
}

/// POST /api/routing/register-rck — binds an Ed25519 routing-control
/// key to the server's subdomain.
public struct RckRegisterRequest: Codable, Equatable, Sendable {
    public struct Inner: Codable, Equatable, Sendable {
        public let username: String
        public let subdomain: String
        public let rckPubKey: String     // hex
        public let issuedAt: Int64
        public init(username: String, subdomain: String, rckPubKey: String, issuedAt: Int64) {
            self.username = username; self.subdomain = subdomain
            self.rckPubKey = rckPubKey; self.issuedAt = issuedAt
        }
    }
    public let request: Inner
    public let signature: String         // hex, IRK
    public init(request: Inner, signature: String) {
        self.request = request; self.signature = signature
    }
}

/// One sign-up handle suggestion. On a 200 `name` is set + `throttled` is false;
/// on a 429 `name` is nil + `throttled` is true. `retryAfterMs` is the cooldown
/// until the next regenerate is allowed either way.
public struct UsernameSuggestion: Codable, Equatable, Sendable {
    public let name: String?
    public let retryAfterMs: Int
    public let throttled: Bool
    public init(name: String?, retryAfterMs: Int, throttled: Bool) {
        self.name = name
        self.retryAfterMs = retryAfterMs
        self.throttled = throttled
    }
}

#if DEBUG
/// Small curated word pairs for the Mock suggestion (no DNS/queue offline).
enum MockSuggestWords {
    static let adjectives = ["happy", "brave", "calm", "clever", "lucky", "swift", "sunny", "witty", "golden", "jolly"]
    static let nouns = ["otter", "panda", "fox", "heron", "robin", "finch", "badger", "beaver", "gecko", "comet"]
    static func random() -> String {
        let a = adjectives.randomElement() ?? "happy"
        let n = nouns.randomElement() ?? "otter"
        return "\(a)-\(n)"
    }
}
#endif

public struct UsernameAvailabilityResponse: Codable, Equatable, Sendable {
    public let username: String
    public let available: Bool
    public let reason: String?
    /// When non-nil, the typed username matched a Worker-side test
    /// account (env.TEST_ACCOUNTS). iOS branches on this BEFORE
    /// looking at `available` — a test-account hit returns
    /// available=false to keep accidental claims impossible, while
    /// this field tells the client to enter the sandbox demo flow.
    public let testAccount: TestAccountMeta?
    /// Plan A — present when the typed username matches a `demo_users`
    /// row on the Worker. Drives the new "one real device" rendering
    /// in DemoAccount + the on-connect-provisioning flow. Absent ⇒
    /// legacy (testAccount-only) behaviour preserved. See
    /// docs/sample-users.md §10.9.
    public let demoServer: DemoServerBlock?
    public init(
        username: String,
        available: Bool,
        reason: String?,
        testAccount: TestAccountMeta? = nil,
        demoServer: DemoServerBlock? = nil
    ) {
        self.username = username; self.available = available; self.reason = reason
        self.testAccount = testAccount
        self.demoServer = demoServer
    }
}

public struct TestAccountMeta: Codable, Equatable, Sendable {
    public let display: String
    public let ttlHours: Int
    public init(display: String, ttlHours: Int = 24) {
        self.display = display; self.ttlHours = ttlHours
    }
}

/// Plan A — embedded into the /api/users/check response when a typed
/// username matches a `demo_users` row on the Worker. Mirrors the
/// shape produced by `demoServerBlockFromRow` in
/// packages/control-plane/src/demoUsers.ts. See
/// docs/sample-users.md §10.9.
public struct DemoServerBlock: Codable, Equatable, Hashable, Sendable {
    /// e.g. `home.demoalice.flagship.services`. The single device the
    /// new demo-mode renders.
    public let fqdn: String
    /// Server-lifecycle state surfaced to clients. The Worker collapses
    /// the internal four-state machine into three public statuses (see
    /// docs/sample-users.md §10.9 mapping table):
    ///   "none"         — no Hetzner VPS yet; tap connect to provision.
    ///   "provisioning" — POST /connect issued; client should poll.
    ///   "up"           — VPS booted and registered; safe to open.
    public let status: String
    /// Operator-set idle-teardown horizon in minutes. UIs can surface
    /// this in a tooltip; the cron lives on the Worker.
    public let ttlIdleMinutes: Int
    /// Fine-grained provisioning observability — the latest named PHASE
    /// checkpoint the box pushed (one of `@flagship/protocol`
    /// PROVISION_PHASES), or nil when no checkpoint has arrived yet.
    /// The coarse `status` is the three-state lifecycle; `phase` is the
    /// step WITHIN provisioning so the install-progress UI can render a
    /// real list instead of a spinner. Mirror of
    /// packages/control-plane/src/demoUsers.ts `DemoServerBlock.phase`.
    public let phase: String?
    /// Wall-clock ms the latest phase landed; nil when `phase` is nil.
    public let phaseAt: Double?
    /// Failure detail, present only when `phase == "failed"`.
    public let lastError: String?
    /// Device-identifying metadata (migration 0036) so the user can
    /// confirm the box they're watching is theirs. Each is nil when the
    /// provider hasn't returned it / pre-0036 row. Mirror of the Worker's
    /// `DemoServerBlock` ip/region/serverType/image fields.
    public let ip: String?
    public let region: String?
    public let serverType: String?
    public let image: String?
    public init(
        fqdn: String,
        status: String,
        ttlIdleMinutes: Int = 30,
        phase: String? = nil,
        phaseAt: Double? = nil,
        lastError: String? = nil,
        ip: String? = nil,
        region: String? = nil,
        serverType: String? = nil,
        image: String? = nil
    ) {
        self.fqdn = fqdn
        self.status = status
        self.ttlIdleMinutes = ttlIdleMinutes
        self.phase = phase
        self.phaseAt = phaseAt
        self.lastError = lastError
        self.ip = ip
        self.region = region
        self.serverType = serverType
        self.image = image
    }

    /// Typed convenience over the raw string. Forward-compatible: an
    /// unknown future value parses as `.provisioning` so a client that
    /// hasn't been updated still polls instead of opening an unhealthy
    /// pod.
    public var lifecycle: Lifecycle {
        switch status {
        case "up":   return .up
        case "none": return .none
        default:     return .provisioning
        }
    }

    public enum Lifecycle: String, Sendable, Equatable, Hashable {
        case none, provisioning, up
    }
}

public struct DemoPairSessionResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let fqdn: String

    public init(ok: Bool, fqdn: String) {
        self.ok = ok
        self.fqdn = fqdn
    }
}

/// Immutable account-scoped machine identity and its capability grant.
public struct DeviceCapabilityBlock: Codable, Equatable, Sendable {
    public let deviceId: String
    /// Device's Ed25519 pubkey, 32 bytes hex. Identifies the device
    /// across re-issuance. Not displayed in the UI; the client uses
    /// it when signing requests on behalf of this device.
    public let devicePubKey: String
    /// Authorized scopes for this device. The Worker may return ANY
    /// subset of `DeviceScope`; the UI greys out actions absent from
    /// this set. Unknown future scope strings are parsed as nil and
    /// silently dropped so an older client doesn't crash on a newer
    /// Worker.
    public let scopes: [DeviceScope]
    /// Grant identifier (v4 UUID). Audit / debugging only.
    public let grantId: String
    /// ms since epoch. The client SHOULD treat the block as expired
    /// after this and prompt re-enrollment.
    public let expiresAt: Int64
    /// Owner-IRK Ed25519 signature over the canonical bytes of the
    /// underlying DeviceCapabilityGrant. 64 bytes hex. Verification
    /// happens at the daemon layer; surfaced here for forward-compat
    /// and parity with the Worker wire shape.
    public let signature: String

    public init(
        deviceId: String,
        devicePubKey: String,
        scopes: [DeviceScope],
        grantId: String,
        expiresAt: Int64,
        signature: String
    ) {
        self.deviceId = deviceId
        self.devicePubKey = devicePubKey
        self.scopes = scopes
        self.grantId = grantId
        self.expiresAt = expiresAt
        self.signature = signature
    }

    /// Forward-compat decoder: unknown scope strings (a newer Worker
    /// emitting a scope this binary doesn't know about) are silently
    /// dropped so the client falls open to whatever it CAN parse. The
    /// daemon does the authoritative enforcement; this UI-layer parse
    /// is best-effort for rendering.
    private enum CodingKeys: String, CodingKey {
        case deviceId, devicePubKey, scopes, grantId, expiresAt, signature
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.devicePubKey = try c.decode(String.self, forKey: .devicePubKey)
        self.grantId = try c.decode(String.self, forKey: .grantId)
        self.expiresAt = try c.decode(Int64.self, forKey: .expiresAt)
        self.signature = try c.decode(String.self, forKey: .signature)
        let rawScopes = try c.decode([String].self, forKey: .scopes)
        self.scopes = rawScopes.compactMap(DeviceScope.init(rawValue:))
    }

    /// Convenience: scopes as a Set for membership checks. Stable
    /// across decode order; UI rendering callsites use this.
    public var scopeSet: Set<DeviceScope> { Set(scopes) }

    /// True iff this device's scopes cover the full DeviceScope set
    /// — i.e. the device is a primary device with no restrictions.
    /// The chip + button-disable surfaces hide when this is true.
    public var isFullyScoped: Bool {
        DeviceScope.allCases.allSatisfy(scopes.contains)
    }
}

/// v2 device-addressing — scopes mirror the Worker wire strings in
/// `packages/protocol/src/auth.ts` (`DEVICE_SCOPES`). Order MUST
/// match the canonical sort order so a future audit-trail render
/// stays stable. Unknown future values decode to nil and are dropped
/// (forward-compat).
public enum DeviceScope: String, Codable, Equatable, Sendable, CaseIterable {
    case browse = "browse"
    case installService = "install-service"
    case vibeCode = "vibe-code"
    case addDevice = "add-device"
    case manageServices = "manage-services"
    case revokeOthers = "revoke-others"
    case viewDirectory = "view-directory"
    case demoProvision = "demo-provision"

    /// Decoder that tolerates unknown future strings: an unrecognised
    /// scope returns nil so `Array<DeviceScope?>.compactMap` drops it.
    /// Used by the array decoder via a wrapper.
    public init?(wire: String) {
        self.init(rawValue: wire)
    }
}

/// Login/join preflight result. Mirrors the Worker's `AccountResolution`
/// in packages/control-plane/src/accountResolve.ts EXACTLY (the
/// iOS-Mock-matches-Worker-wire invariant). Returned by
/// `GET /api/account/resolve/<username>`, which is **200 always** —
/// every "absent" is a field, never an HTTP status. The client login
/// state machine branches on `kind`:
///   - "demo"    → skip all credentials; attach a new device + open the
///                 sandbox via DemoAccount.activate(demoServer:).
///   - "unknown" → render "No Flagship account by that name" (not a 404).
///   - "single" / "multi" → real-account recovery branches (Phase 3).
public struct AccountResolution: Codable, Equatable, Hashable, Sendable {
    /// The recovery sub-block: whether a cloud-stored recovery envelope
    /// exists for the account, whether it can be fetched (`hasFetchGate`:
    /// the record holds the passkey's key; false = set up before the
    /// passkey check, never released), and (when present) the credentialId.
    public struct Recovery: Codable, Equatable, Hashable, Sendable {
        public let present: Bool
        public let hasFetchGate: Bool
        public let credentialId: String?
        public init(present: Bool, hasFetchGate: Bool, credentialId: String? = nil) {
            self.present = present
            self.hasFetchGate = hasFetchGate
            self.credentialId = credentialId
        }
    }

    /// Forward-compatible decode of the account `kind`. An unknown
    /// future value parses to `.unknown` so an older client renders the
    /// "no account" state instead of crashing on a newer Worker.
    public enum Kind: String, Codable, Equatable, Hashable, Sendable {
        case demo
        case single
        case multi
        case unknown

        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Kind(rawValue: raw) ?? .unknown
        }
    }

    /// Server-derived recovery-speed hint so every client renders
    /// identical copy without re-deriving the account-type matrix.
    /// Unknown future values parse to `.none`.
    public enum GraceModel: String, Codable, Equatable, Hashable, Sendable {
        case instant
        case threeDay = "3d"
        case twentyFourHourTotp = "24h-totp"
        case none

        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = GraceModel(rawValue: raw) ?? .none
        }
    }

    /// Normalized handle the lookup ran against.
    public let username: String
    public let exists: Bool
    public let kind: Kind
    public let recovery: Recovery
    public let totpEnrolled: Bool
    /// Present only for demo accounts. Same shape /api/users/check
    /// returns today.
    public let demoServer: DemoServerBlock?
    public let graceModel: GraceModel

    public init(
        username: String,
        exists: Bool,
        kind: Kind,
        recovery: Recovery,
        totpEnrolled: Bool,
        demoServer: DemoServerBlock? = nil,
        graceModel: GraceModel
    ) {
        self.username = username
        self.exists = exists
        self.kind = kind
        self.recovery = recovery
        self.totpEnrolled = totpEnrolled
        self.demoServer = demoServer
        self.graceModel = graceModel
    }

    /// The zeroed `kind:"unknown"` result the Worker returns for a
    /// non-existent (or label-invalid) name. Surfaced as a state, never
    /// an error. Matches the Worker's `unknown(username)` helper.
    public static func unknown(_ username: String) -> AccountResolution {
        AccountResolution(
            username: username,
            exists: false,
            kind: .unknown,
            recovery: Recovery(present: false, hasFetchGate: false),
            totpEnrolled: false,
            demoServer: nil,
            graceModel: .none
        )
    }
}

/// POST /api/recovery — SIGNED cloud-recovery upload (N03, record v3). Encodes to
/// `{ claim, signature, wrappedUmk, wrappedAdminRoot?, wrappedAcmeAccountKey?, passkeyAttestationObject? }`.
///
/// - `claim` is the complete signed record (`RecoveryRecordV2`): it names the digest of every
///   ciphertext, the record's generation and the digest of the record it replaces (nothing
///   derived from the recovery passphrase). `.com` checks each ciphertext against its signed digest and the chain
///   by compare-and-swap, so no valid signature authorizes a different record.
/// - `wrappedUmk` is a SINGLE self-contained base64 blob (nonce‖ct‖tag from AES-GCM `.combined`).
/// - The admin-root and ACME ciphertexts accompany exactly the fields the claim `replace`s.
/// - `signature` is hex Ed25519 by the account IRK over `claim.canonicalBytes()`.
public struct RecoveryUploadRequest: Codable, Equatable, Sendable {
    public let claim: RecoveryRecordV2
    public let signature: String
    public let wrappedUmk: String
    public let wrappedAdminRoot: String?
    public let wrappedAcmeAccountKey: String?
    /// SEC-REPAIR-001: the passkey's attestation object from its creation (base64url), so `.com` keeps
    /// its public key and checks it before releasing the record. Absent only when the credential is the
    /// stored one; otherwise `.com` refuses the write (400 `passkey-attestation-required`).
    public let passkeyAttestationObject: String?
    /// An admin's signature over the same claim (the admin root, or an admin by grant's device key): an account that
    /// pins an admin root needs it (docs/account-key-rotation.md).
    public let adminSignature: String?
    public init(claim: RecoveryRecordV2, signature: String, wrappedUmk: String, wrappedAdminRoot: String? = nil,
                wrappedAcmeAccountKey: String? = nil, passkeyAttestationObject: String? = nil, adminSignature: String? = nil) {
        self.claim = claim; self.signature = signature; self.wrappedUmk = wrappedUmk
        self.wrappedAdminRoot = wrappedAdminRoot; self.wrappedAcmeAccountKey = wrappedAcmeAccountKey
        self.passkeyAttestationObject = passkeyAttestationObject
        self.adminSignature = adminSignature
    }
}

public struct RecoveryEnvelopeResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    /// Whether the upsert replaced an existing record. The Worker returns
    /// `{ ok, updated }`; absent on the Mock's synthetic success.
    public let updated: Bool?
    public init(ok: Bool, updated: Bool? = nil) { self.ok = ok; self.updated = updated }
}

/// Recovery-envelope fetch response, aligned to the Worker's gated-fetch
/// body (`handleGatedRecoveryFetch`): `{ username, credentialId,
/// wrappedUmk, wrappedAcmeAccountKey?, updatedAt }`. The
/// ciphertext field is `wrappedUmk` (single self-contained blob); there is
/// no separate `nonceBase64`.
public struct RecoveryEnvelope: Codable, Equatable, Sendable {
    public let credentialId: String
    public let wrappedUmk: String
    /// #28 — the escrow-wrapped ACME account key the Worker releases on
    /// fetch. Absent when the account never minted an account key. A
    /// recovering device unwraps this with the same PRF secret and imports
    /// it via `Keystore.importAcmeAccountKey`.
    public let wrappedAcmeAccountKey: String?
    /// Slice D (D-3) — the escrow-wrapped admin master root the Worker releases
    /// on fetch. Absent for accounts with no escrowed admin root. The deferred
    /// recovery-rotation path unwraps it with the same PRF secret.
    public let wrappedAdminRoot: String?
    public init(
        credentialId: String,
        wrappedUmk: String,
        wrappedAcmeAccountKey: String? = nil,
        wrappedAdminRoot: String? = nil
    ) {
        self.credentialId = credentialId
        self.wrappedUmk = wrappedUmk
        self.wrappedAcmeAccountKey = wrappedAcmeAccountKey
        self.wrappedAdminRoot = wrappedAdminRoot
    }
}

/// Body of the gated fetch (`POST /api/recovery/by-username/<u>/fetch`),
/// mirroring the Worker's `handleGatedRecoveryFetch` response:
/// `{ username, credentialId, wrappedUmk, wrappedAcmeAccountKey?, recoveryProof, signed?, passkeyChecked, totpChecked?, updatedAt }`.
///
/// `credentialId` is hex (the form `navigator.credentials.get`'s
/// `allowCredentials` needs after a hex→bytes decode). A swapped salt or
/// ciphertext shows up as the AES-GCM unwrap failing on the device, and the
/// signed claim names every ciphertext's digest.
public struct RecoveryFetchResponse: Codable, Equatable, Sendable {
    public let username: String
    public let credentialId: String
    public let wrappedUmk: String
    public let wrappedAcmeAccountKey: String?
    /// Slice D (D-3) — the escrow-wrapped admin master root (base64), released on
    /// the gated fetch. Absent for accounts with no escrowed admin root.
    public let wrappedAdminRoot: String?
    /// On an account that pins an admin root `.com` holds the escrow back for a vetoable wait instead
    /// (docs/account-key-rotation.md "Lost the device that held the admin key").
    public var adminRootHeldBack: Bool? = nil
    public let updatedAt: Int64?
    /// Recovery Phase B — the account's CURRENTLY registered IRK pubkey (hex).
    /// The recovered UMK deterministically yields the IRK it had at enrollment,
    /// so the client compares this against the recovered IRK: equal ⇒ the key
    /// never moved (instant pair); different ⇒ the key rotated and this device
    /// must re-pair with `oldIrkPub = registeredIrkPubHex` + the grace window.
    /// Absent on pre-Phase-B Workers.
    public let registeredIrkPubHex: String?
    /// `.com`'s short-lived attestation that this fetch cleared the
    /// passkey gate. It is the credential a follow-on re-pair
    /// initiate must present on a single-device account: that request
    /// is otherwise signed only by the key it asks to install, over a
    /// publicly-readable `oldIrkPub`. Absent when the deployment has no
    /// `FLAGSHIP_RECOVERY_PROOF_SECRET` (in which case the initiate fails
    /// closed rather than proceeding unauthenticated).
    public let recoveryProof: RecoveryProofToken?
    /// N03 — the owner's signed record, served exactly as stored. Check every ciphertext above
    /// against its digests BEFORE unwrapping, and its signature once the key is recovered. Absent
    /// for a legacy (v1) record, whose escrow extras carry no signature.
    public let signed: SignedRecoveryRecord?
    public let legacy: Bool?
    /// SEC-REPAIR-001: `.com` checked the passkey before releasing this record.
    public let passkeyChecked: Bool?
    /// `.com` checked the admin's authenticator code too.
    public let totpChecked: Bool?
    public init(
        username: String,
        credentialId: String,
        wrappedUmk: String,
        wrappedAcmeAccountKey: String? = nil,
        wrappedAdminRoot: String? = nil,
        updatedAt: Int64? = nil,
        registeredIrkPubHex: String? = nil,
        recoveryProof: RecoveryProofToken? = nil,
        signed: SignedRecoveryRecord? = nil,
        legacy: Bool? = nil,
        passkeyChecked: Bool? = nil,
        totpChecked: Bool? = nil
    ) {
        self.signed = signed
        self.legacy = legacy
        self.passkeyChecked = passkeyChecked
        self.totpChecked = totpChecked
        self.username = username
        self.credentialId = credentialId
        self.wrappedUmk = wrappedUmk
        self.wrappedAcmeAccountKey = wrappedAcmeAccountKey
        self.wrappedAdminRoot = wrappedAdminRoot
        self.updatedAt = updatedAt
        self.registeredIrkPubHex = registeredIrkPubHex
        self.recoveryProof = recoveryProof
    }
}

/// The gated fetch's recovery-session attestation (see
/// `RecoveryFetchResponse.recoveryProof`). Opaque to the client.
public struct RecoveryProofToken: Codable, Equatable, Sendable {
    public let token: String
    public let expiresAt: Int64?
    public init(token: String, expiresAt: Int64? = nil) {
        self.token = token
        self.expiresAt = expiresAt
    }
}

// MARK: - Mock

#if DEBUG
public final class MockFlagshipServerClient: FlagshipServerClient, @unchecked Sendable {
    public var simulatedLatency: TimeInterval = 0.2
    public var shouldFail: Bool = false
    public var reservedUsernames: Set<String> = ["root", "admin", "flagship", "system", "support"]
    /// Mirror of the Worker's env.TEST_ACCOUNTS map. Set in tests to
    /// exercise the test-account branch; production talks to the real
    /// Worker which reads its own off-git secret.
    public var testAccounts: [String: TestAccountMeta] = [:]
    /// Plan A — mirror of the Worker's `demo_users` D1 table. When a
    /// typed username is present here, `usernameAvailable` embeds the
    /// corresponding `demoServer` block. Independent of `testAccounts`
    /// — a username may carry both (legacy reviewer compat) or just
    /// the new block (live demo only).
    public var demoServers: [String: DemoServerBlock] = [:]
    /// The plan `accountTier(username:)` answers (nil = unknown).
    public var accountTierAnswer: String?
    public func accountTier(username: String) async throws -> String? { accountTierAnswer }
    /// Orders sent through the proxy lane, and an error to throw once.
    public private(set) var proxyLaneCalls: [(serverDomain: String, req: OutboundProxyLaneRequest)] = []
    public var proxyLaneError: Error?
    public func sendProxyOrderLane(serverDomain: String, _ req: OutboundProxyLaneRequest) async throws {
        proxyLaneCalls.append((serverDomain, req))
        GymProbe.note("lane proxy \(req.proxy.kind) for \(serverDomain)")
        if let e = proxyLaneError { proxyLaneError = nil; throw e }
    }
    private var recoveryStore: [String: RecoveryEnvelope] = [:]
    /// Username-keyed mirror of the Worker's `webauthn_recovery` row, so the
    /// gated fetch can be exercised end-to-end (enroll → gated-fetch → unwrap)
    /// in tests. It holds nothing derived from the passphrase, like `.com`.
    /// Lower-cased username → stored record.
    private struct MockRecoveryRow: Sendable {
        var credentialId: String
        var wrappedUmk: String
        var wrappedAcmeAccountKey: String?
        var wrappedAdminRoot: String?  // Slice D (D-3) escrow-wrapped admin root
        var signed: SignedRecoveryRecord?   // N03 — nil = a legacy (v1) row
        var updatedAt: Int64
        /// SEC-REPAIR-001: `.com` holds the passkey's public key, so the fetch needs its assertion.
        var passkey: Bool = false
    }
    private var recoveryRowsByUser: [String: MockRecoveryRow] = [:]
    /// Every passkey field the gated fetch received, oldest first (tests read the order of events).
    public private(set) var recoveryFetchPasskeys: [RecoveryPasskeyAssertion?] = []
    /// Challenges handed out by `recoveryChallenge`, oldest first.
    public private(set) var recoveryChallengesIssued: [String] = []
    /// Test hook: the `/challenge` route answers 503 `passkey-unavailable`.
    public var recoveryChallengeUnavailable = false
    /// Test hook: the next passkey-checked fetch is refused with this `.com` code.
    public var recoveryPasskeyRefusalCode: String?
    /// Seed a record as `.com` holds it (gym and tests): `passkey` false = from before the check, which
    /// is never released (409 `recovery-set-up-again`).
    public func seedRecoveryRecord(username: String, credentialId: String, wrappedUmk: String, passkey: Bool) {
        recoveryRowsByUser[username.lowercased()] = MockRecoveryRow(
            credentialId: credentialId, wrappedUmk: wrappedUmk, wrappedAcmeAccountKey: nil, wrappedAdminRoot: nil,
            signed: nil, updatedAt: Int64(Date().timeIntervalSince1970 * 1000), passkey: passkey)
        cloudRecoveryByUser[username.lowercased()] = true
    }
    /// The admin's code check, per lower-cased username: the base32 secret `.com` would hold while it is on.
    public var recoveryTotpSecretByUser: [String: String] = [:]
    /// The code the mock accepts for the code check (a real `.com` checks the time-based code).
    public var recoveryTotpValidCode = "123456"
    /// Every code-check change the mock received, oldest first.
    public private(set) var recoveryTotpChanges: [RecoveryTotpChangeRequest] = []
    /// Every `totpCode` the gated fetch received, oldest first.
    public private(set) var recoveryFetchTotpCodes: [String?] = []
    /// Test hook: the next code-check change is refused with this `.com` code.
    public var recoveryTotpChangeRefusalCode: String?
    /// Whether the stored record holds the passkey key (what `.com` would check).
    public func recoveryRecordHoldsPasskey(username: String) -> Bool {
        recoveryRowsByUser[username.lowercased()]?.passkey ?? false
    }

    /// Tracks usernames that have been claimed so the mock can return
    /// 409 on a second different-IRK claim (idempotent under same IRK).
    public private(set) var claimedUsernames: [String: String] = [:]   // username → irkPub
    public private(set) var bootstrappedAccounts: [String: AccountBootstrapRequest] = [:]
    /// Every device id each username was bootstrapped with, in order — lets a
    /// test see whether a retry re-used the device or minted a second one.
    public private(set) var bootstrapDeviceIds: [String: [String]] = [:]
    public private(set) var issuedAuthCodes: [String: AuthCodeWire] = [:]   // serial → wire
    public private(set) var issuedAdminSignatures: [String: String] = [:]   // serial → admin approval hex
    public private(set) var revokedAuthCodes: Set<String> = []        // serial set
    public private(set) var releasedServerNames: [ReleaseServerNameRequest] = [] // recorded releases
    /// Told the server domain of each accepted release, so a mock `/pods` can
    /// leave deleted servers out like `.com` does.
    public var onServerNameReleased: ((String) -> Void)?
    public private(set) var revokedServers: [ServerRevocationRequest] = [] // recorded P13 kill-switch calls
    public private(set) var unrevokedServers: [ServerUnrevocationRequest] = [] // recorded un-revoke calls
    /// Domains whose recorded revoke hasn't been undone yet. A domain listed
    /// here with a non-owner reason (`nonRestorableRevokes`) 409s like the Worker.
    private var revokedDomains: Set<String> = []
    public var nonRestorableRevokes: Set<String> = []
    /// When set, `unrevokeServer` throws this instead of recording.
    public var unrevokeError: Error? = nil
    /// When set, `releaseServerName` throws this instead of releasing the name
    /// (a refused or failing Cancel order); `releaseErrorOnce` clears it after
    /// one use so a retry goes through.
    public var releaseError: Error? = nil
    public var releaseErrorOnce = false
    public private(set) var selfDeleteBundles: [AccountSelfDeleteBundleRequest] = [] // recorded deletion-ceremony bundles
    public private(set) var adminRootRotations: [AdminRootRotationRequest] = [] // Slice D — recorded rotation proofs
    /// When set, `selfDeleteAccount` throws this instead of recording — lets a
    /// test exercise the 403 "not the last device" failure branch.
    public var selfDeleteError: Error? = nil
    public private(set) var registeredRcks: [String: String] = [:]    // serverDomain → rckPubKey
    public private(set) var registeredPushTokens: [String: PushTokenRegisterRequest.Inner] = [:] // tokenId → inner
    private var nextPushTokenId = 1
    /// What `abuseNotices` answers (docs/abuse-handling.md); empty by default.
    public var abuseNoticesResponse = AbuseNoticesResponse()
    /// Recorded "I've done this" notes, oldest first.
    public private(set) var abuseNoticesDone: [AbuseNoticeDoneRequest] = []
    /// When set, `markAbuseNoticeDone` throws this instead of recording (e.g. 403 not-admin).
    public var abuseNoticeDoneError: Error? = nil

    public init() {}

    public func abuseNotices(username: String) async throws -> AbuseNoticesResponse {
        try await tick()
        return abuseNoticesResponse
    }

    public func markAbuseNoticeDone(_ req: AbuseNoticeDoneRequest) async throws {
        try await tick()
        if let abuseNoticeDoneError { throw abuseNoticeDoneError }
        try MockOrderSigners.shared.require(.sensitive, kind: "abuse-notice-done", signatureHex: req.signature, payload: req)
        abuseNoticesDone.append(req)
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        abuseNoticesResponse = AbuseNoticesResponse(
            notices: abuseNoticesResponse.notices.map { n in
                guard n.id == req.request.noticeId, n.doneAt == nil else { return n }
                return AbuseNoticeWire(id: n.id, subjectKind: n.subjectKind, subject: n.subject, serviceId: n.serviceId,
                                       category: n.category, action: n.action, detail: n.detail, deadlineAt: n.deadlineAt,
                                       issuedAt: n.issuedAt, doneAt: now, doneNote: req.request.note)
            },
            suspension: abuseNoticesResponse.suspension
        )
    }

    private func tick() async throws {
        if simulatedLatency > 0 {
            try? await Task.sleep(nanoseconds: UInt64(simulatedLatency * 1_000_000_000))
        }
        if shouldFail {
            throw ScreensClientError.http(status: 503, message: String(localized: "simulated failure"))
        }
    }

    /// Gym: an account that already exists on `.com` (Join → sign in).
    public func seedClaimedUsername(_ username: String, irkPubHex: String) {
        claimedUsernames[username.lowercased()] = irkPubHex
    }

    public func claimUsername(_ req: UsernameClaimRequest) async throws {
        try await tick()
        let u = req.request.username.lowercased()
        if let prior = claimedUsernames[u], prior != req.request.irkPub {
            throw ScreensClientError.http(status: 409, message: String(localized: "username taken"))
        }
        claimedUsernames[u] = req.request.irkPub
    }

    public func bootstrapAccount(_ req: AccountBootstrapRequest) async throws -> AccountBootstrapResponse {
        try await tick()
        let username = req.claim.request.username.lowercased()
        // Mirrors the Worker (`D1AccountProvisioningStorage.initialize`): the
        // same IRK + admin root is the proof of ownership, so a retried
        // bootstrap is accepted as "already created"; anyone else gets 409.
        if let prior = bootstrappedAccounts[username] {
            guard prior.claim.request.irkPub.lowercased() == req.claim.request.irkPub.lowercased(),
                  prior.adminRootPub.lowercased() == req.adminRootPub.lowercased() else {
                throw ScreensClientError.http(status: 409, message: String(localized: "username unavailable"))
            }
            bootstrapDeviceIds[username, default: []].append(req.device.deviceId)
            return .init(ok: true, username: username, accountId: username, deviceId: req.device.deviceId, created: false)
        }
        bootstrappedAccounts[username] = req
        bootstrapDeviceIds[username] = [req.device.deviceId]
        claimedUsernames[username] = req.claim.request.irkPub
        return .init(ok: true, username: username, accountId: username, deviceId: req.device.deviceId, created: true)
    }

    /// Box keys registered through `registerBoxClaimKey`, by AuthCode serial (first one wins, as `.com`).
    public var boxClaimKeys: [String: BoxClaimKeyRequest] = [:]

    public func registerBoxClaimKey(_ req: BoxClaimKeyRequest) async throws {
        try await tick()
        try MockOrderSigners.shared.require(.sensitive, kind: "box-claim-key", signatureHex: req.signature, payload: req)
        if let held = boxClaimKeys[req.key.serial], held.key.stkPubHex != req.key.stkPubHex {
            throw ScreensClientError.http(status: 409, message: #"{"error":"another box key is already registered for this server","code":"box-key-already-registered"}"#)
        }
        if boxClaimKeys[req.key.serial] == nil { boxClaimKeys[req.key.serial] = req }
    }

    public func issueAuthCode(_ req: AuthCodeIssueRequest) async throws {
        try await tick()
        // Adding a server is admin-only on an admin-pinned account.
        if MockOrderSigners.shared.isEnforcing {
            try MockOrderSigners.shared.require(.sensitive, kind: "auth-code-admin",
                                                signatureHex: req.adminSignature ?? "", payload: req)
        }
        issuedAuthCodes[req.code.serial] = req.code
        if let adminSignature = req.adminSignature {
            issuedAdminSignatures[req.code.serial] = adminSignature
        }
    }

    public func registerRck(_ req: RckRegisterRequest) async throws {
        try await tick()
        // Like `.com`: a name is pinned to the first RCK registered for it
        // until the name is released.
        if let pinned = registeredRcks[req.request.subdomain], pinned != req.request.rckPubKey {
            throw ScreensClientError.http(
                status: 409,
                message: String(localized: #"{"error":"subdomain already controlled by a different RCK"}"#)
            )
        }
        registeredRcks[req.request.subdomain] = req.request.rckPubKey
    }

    public func revokeAuthCode(_ req: AuthCodeRevokeRequest) async throws {
        try await tick()
        revokedAuthCodes.insert(req.request.serial)
        GymProbe.note("auth code revoked")
    }

    public func releaseServerName(_ req: ReleaseServerNameRequest) async throws {
        try await tick()
        if let releaseError {
            if releaseErrorOnce { self.releaseError = nil }
            throw releaseError
        }
        try MockOrderSigners.shared.require(.sensitive, kind: "release-server-name", signatureHex: req.signature, payload: req)
        releasedServerNames.append(req)
        registeredRcks.removeValue(forKey: req.request.serverDomain)
        onServerNameReleased?(req.request.serverDomain)
    }

    public func revokeServer(_ req: ServerRevocationRequest) async throws {
        try await tick()
        try MockOrderSigners.shared.require(.irk, kind: "server-revoke", signatureHex: req.signature, payload: req)
        revokedServers.append(req)
        revokedDomains.insert(req.request.revokedServerId.lowercased())
    }

    public func unrevokeServer(_ req: ServerUnrevocationRequest) async throws -> ServerUnrevocationResponse {
        try await tick()
        if let unrevokeError { throw unrevokeError }
        try MockOrderSigners.shared.require(.sensitive, kind: "server-unrevoke", signatureHex: req.signature, payload: req)
        let domain = req.request.serverDomain.lowercased()
        if nonRestorableRevokes.contains(domain) {
            throw ScreensClientError.http(status: 409, message: String(localized: "this server was deleted, transferred or retired and can't be restored"))
        }
        unrevokedServers.append(req)
        guard revokedDomains.remove(domain) != nil else {
            return ServerUnrevocationResponse(ok: true, alreadyActive: true)
        }
        return ServerUnrevocationResponse(
            ok: true,
            unrevokedAt: Int64(Date().timeIntervalSince1970 * 1000),
            dnsRepublished: 2
        )
    }

    /// Mock suggestion — a fresh random `<adjective>-<noun>` each call, fixed
    /// 2 s cooldown, never throttled (offline/dev convenience; no DNS).
    public func suggestUsername(deviceKey _: String) async throws -> UsernameSuggestion {
        try await tick()
        return .init(name: MockSuggestWords.random(), retryAfterMs: 2000, throttled: false)
    }

    public func usernameAvailable(_ username: String) async throws -> UsernameAvailabilityResponse {
        try await tick()
        let lower = username.lowercased()
        // Plan A — every return branch folds in the demoServer block
        // when present. Independent of the testAccount / claim
        // branches; the Worker behaves the same way.
        let demoBlock = demoServers[lower]
        // Test-account match precedes every other rule so a value
        // that would otherwise look invalid still surfaces the
        // testAccount block (Worker side does the same).
        if let meta = testAccounts[lower] {
            return .init(
                username: lower,
                available: false,
                reason: String(localized: "test account"),
                testAccount: meta,
                demoServer: demoBlock
            )
        }
        // Username rules: the voi.ci namespace format (D12, `VoiciName`), so the Mock's
        // wire shape (reason strings + ordering) matches what the Worker's
        // validateUserLabel in labels.ts returns. 3–30 chars, interior single dashes,
        // no leading/trailing dash, no `--` (the slug-creator delimiter).
        if VoiciName.problem(lower) != nil {
            return .init(
                username: lower,
                available: false,
                reason: String(localized: "username must be 3–30 lowercase letters/digits with interior single dashes (no leading/trailing or double dash)"),
                demoServer: demoBlock
            )
        }
        if reservedUsernames.contains(lower) {
            return .init(
                username: lower,
                available: false,
                reason: String(localized: "username \"\(lower)\" is reserved"),
                demoServer: demoBlock
            )
        }
        if let prior = claimedUsernames[lower], prior != "_self" {
            return .init(
                username: lower,
                available: false,
                reason: String(localized: "already claimed"),
                demoServer: demoBlock
            )
        }
        return .init(
            username: lower,
            available: true,
            reason: nil,
            demoServer: demoBlock
        )
    }

    /// Login/join preflight. Mirrors the Worker's
    /// `handleAccountResolve` decision order:
    ///   1. demo_users (here: `demoServers`) checked FIRST — a hit is
    ///      `kind:"demo"` + the demoServer block + `graceModel:"instant"`.
    ///      Demo crypto is a no-op so no other field matters.
    ///   2. otherwise project the claimed-username row: `kind` is
    ///      "multi" iff `accountTypeByUser[u] == "multi"`, else "single";
    ///      recovery presence from `cloudRecoveryByUser`; totpEnrolled
    ///      from `totpEnrolledAtByUser`; trustedDeviceCount from
    ///      `devicesByUser`; graceModel derived per the matrix.
    ///   3. a name with no claim (and no demo row) resolves to
    ///      `kind:"unknown"` with zeroed factors — NEVER throws / 404s.
    /// The Live client GETs the endpoint; this keeps the two wire-shapes
    /// byte-aligned.
    public func resolveAccount(username: String) async throws -> AccountResolution {
        try await tick()
        let u = username.lowercased()
        // 1. Demo first. The username IS the capability for a demo
        // account; any seeded demo username opens with crypto skipped.
        if let demo = demoServers[u] {
            return AccountResolution(
                username: u,
                exists: true,
                kind: .demo,
                recovery: .init(present: false, hasFetchGate: false),
                totpEnrolled: false,
                demoServer: demo,
                graceModel: .instant
            )
        }
        // 2. Real claimed account.
        guard claimedUsernames[u] != nil else {
            // 3. No account by that name — a STATE, not an error.
            return .unknown(u)
        }
        let kind: AccountResolution.Kind =
            (accountTypeByUser[u] == "multi") ? .multi : .single
        let hasRecovery = cloudRecoveryByUser[u] ?? false
        return AccountResolution(
            username: u,
            exists: true,
            kind: kind,
            recovery: .init(present: hasRecovery, hasFetchGate: false),
            totpEnrolled: totpEnrolledAtByUser[u] != nil,
            demoServer: nil,
            graceModel: kind == .multi ? .twentyFourHourTotp : .threeDay
        )
    }

    public func pairDemoSession(username: String, token: String) async throws -> DemoPairSessionResponse {
        try await tick()
        let u = username.lowercased()
        guard token.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil else {
            throw ScreensClientError.http(status: 400, message: String(localized: "invalid paired-session token"))
        }
        guard let demo = demoServers[u] else {
            throw ScreensClientError.http(status: 404, message: String(localized: "demo user not found"))
        }
        guard demo.lifecycle == .up else {
            throw ScreensClientError.http(status: 409, message: String(localized: "demo server is not ready"))
        }
        return DemoPairSessionResponse(ok: true, fqdn: demo.fqdn)
    }

    public func registerRecoveryEnvelope(_ req: RecoveryUploadRequest) async throws -> RecoveryEnvelopeResponse {
        try await tick()
        let claim = req.claim
        let u = claim.username.lowercased()
        RecoveryStatusCache.shared.invalidate(username: u)
        let existing = recoveryRowsByUser[u]
        // Mirror the Worker's chain rule: the record must name the stored digest and the next
        // generation, and each escrow is keep (must match what is held) / replace / remove / none.
        let heldDigest = existing.map { $0.signed?.digestHex ?? "legacy" } ?? "genesis"
        guard claim.priorDigestHex == heldDigest else {
            throw ScreensClientError.http(status: 409, message: String(localized: "the stored recovery record changed since this was signed; refresh and retry"))
        }
        let expectedGeneration = (existing?.signed?.generation ?? 0) + 1
        guard claim.generation == expectedGeneration else {
            throw ScreensClientError.http(status: 409, message: String(localized: "the record generation is not the next one"))
        }
        guard RecoveryRecordV2.sha256Hex(ofBase64: req.wrappedUmk) == claim.wrappedUmkDigestHex else {
            throw ScreensClientError.http(status: 403, message: String(localized: "the wrapped UMK is not the one that was signed"))
        }
        func resolve(_ change: RecoveryEscrowChange, sent: String?, held: String?) throws -> String? {
            switch change {
            case .replace(let d):
                guard let sent, RecoveryRecordV2.sha256Hex(ofBase64: sent) == d else {
                    throw ScreensClientError.http(status: 403, message: String(localized: "an escrow is not the one that was signed"))
                }
                return sent
            case .keep(let d):
                guard let held, RecoveryRecordV2.sha256Hex(ofBase64: held) == d, sent == nil else {
                    throw ScreensClientError.http(status: 409, message: String(localized: "the signed escrow state does not match what is stored"))
                }
                return held
            case .remove:
                guard held != nil, sent == nil else { throw ScreensClientError.http(status: 409, message: String(localized: "there is no such escrow to remove")) }
                return nil
            case .none:
                guard held == nil, sent == nil else { throw ScreensClientError.http(status: 409, message: String(localized: "the signed escrow state does not match what is stored")) }
                return nil
            }
        }
        let adminRoot = try resolve(claim.adminRoot, sent: req.wrappedAdminRoot, held: existing?.wrappedAdminRoot)
        let acme = try resolve(claim.acmeKey, sent: req.wrappedAcmeAccountKey, held: existing?.wrappedAcmeAccountKey)
        let updated = existing != nil
        recoveryStore[claim.credentialIdHex] = RecoveryEnvelope(
            credentialId: claim.credentialIdHex,
            wrappedUmk: req.wrappedUmk,
            wrappedAcmeAccountKey: acme,
            wrappedAdminRoot: adminRoot
        )
        let digest = try claim.digestHex()
        let keepsPasskey = existing?.passkey == true && existing?.credentialId == claim.credentialIdHex
        // Like `.com` since 0.5: every write names the passkey (its attestation, or the stored one kept).
        guard req.passkeyAttestationObject != nil || keepsPasskey else {
            throw ScreensClientError.http(status: 400, message: #"{"error":"Cloud recovery needs a passkey. Set it up again from the newest version of Flagship.","code":"passkey-attestation-required"}"#)
        }
        recoveryRowsByUser[u] = MockRecoveryRow(
            credentialId: claim.credentialIdHex,
            wrappedUmk: req.wrappedUmk,
            wrappedAcmeAccountKey: acme,
            wrappedAdminRoot: adminRoot,
            signed: SignedRecoveryRecord(claim: claim, signatureHex: req.signature, digestHex: digest, generation: claim.generation),
            updatedAt: Int64(Date().timeIntervalSince1970 * 1000),
            passkey: req.passkeyAttestationObject != nil || keepsPasskey
        )
        if req.passkeyAttestationObject != nil { GymProbe.note("recovery passkey enrolled") }
        cloudRecoveryByUser[u] = true
        return RecoveryEnvelopeResponse(ok: true, updated: updated)
    }

    public func recoveryRecordState(username: String) async throws -> RecoveryRecordState? {
        try await tick()
        recoveryRecordStateCalls += 1
        guard let row = recoveryRowsByUser[username.lowercased()] else {
            // A world that only flags the account as enrolled (no seeded record) still reads as enrolled.
            guard cloudRecoveryByUser[username.lowercased()] == true else { return nil }
            return RecoveryRecordState(credentialId: "mock-credential", wrappedUmkHash: "", legacy: true)
        }
        func digest(_ b64: String?) -> String? { b64.flatMap { RecoveryRecordV2.sha256Hex(ofBase64: $0) } }
        return RecoveryRecordState(
            credentialId: row.credentialId,
            wrappedUmkHash: RecoveryRecordV2.sha256Hex(ofBase64: row.wrappedUmk) ?? "",
            legacy: row.signed == nil,
            generation: row.signed?.generation,
            digestHex: row.signed?.digestHex,
            adminRootDigestHex: digest(row.wrappedAdminRoot),
            acmeKeyDigestHex: digest(row.wrappedAcmeAccountKey),
            passkeyRequired: true,
            passkeyMissing: row.passkey ? nil : true,
            totpRequired: recoveryTotpSecretByUser[username.lowercased()] != nil ? true : nil
        )
    }

    public func pinnedAdminRoot(username: String) async throws -> String? {
        pinnedAdminRoots[username.lowercased()]
    }

    public func registeredIrkPub(username: String) async throws -> String? {
        try await tick()
        // nil when the account wasn't claimed in this harness: the client keeps its own lineage.
        return claimedUsernames[username.lowercased()]?.lowercased()
    }

    /// Test hook — the admin root `.com` would report as pinned for an account.
    public var pinnedAdminRoots: [String: String] = [:]

    public func fetchRecoveryEnvelope(credentialId: String) async throws -> RecoveryEnvelope {
        try await tick()
        if let env = recoveryStore[credentialId] { return env }
        throw ScreensClientError.http(status: 404, message: String(localized: "no envelope"))
    }

    public func recoveryChallenge(username: String) async throws -> RecoveryChallenge {
        try await tick()
        if recoveryChallengeUnavailable {
            throw ScreensClientError.http(status: 503, message: #"{"error":"passkey recovery is not configured","code":"passkey-unavailable"}"#)
        }
        let challenge = Data((0..<48).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        recoveryChallengesIssued.append(challenge)
        return RecoveryChallenge(challenge: challenge, expiresAt: Int64(Date().timeIntervalSince1970 * 1000) + 5 * 60_000)
    }

    public func fetchWrappedUmk(username: String, passkey: RecoveryPasskeyAssertion, totpCode: String?) async throws -> RecoveryFetchResponse {
        try await tick()
        recoveryFetchPasskeys.append(passkey)
        recoveryFetchTotpCodes.append(totpCode)
        let u = username.lowercased()
        guard let row = recoveryRowsByUser[u] else {
            throw ScreensClientError.http(status: 404, message: String(localized: "no recovery record"))
        }
        // Like `.com`: a record without the passkey's key is never released; every other one needs the
        // passkey's assertion over a challenge it issued, then the code when the admin turned the check on.
        guard row.passkey else {
            throw ScreensClientError.http(status: 409, message: RecoveryPasskeyCopy.setUpAgain)
        }
        if let code = recoveryPasskeyRefusalCode {
            recoveryPasskeyRefusalCode = nil
            throw ScreensClientError.http(status: 403, message: RecoveryPasskeyCopy.message(forCode: code) ?? code)
        }
        guard recoveryChallengesIssued.contains(passkey.challenge) else {
            throw ScreensClientError.http(status: 403, message: RecoveryPasskeyCopy.message(forCode: "passkey-required")!)
        }
        GymProbe.note("recovery passkey checked")
        let totpOn = recoveryTotpSecretByUser[u] != nil
        if totpOn {
            let code = (totpCode ?? "").filter { !$0.isWhitespace }
            guard code.count == 6, code.allSatisfy(\.isNumber) else {
                throw ScreensClientError.http(status: 403, message: RecoveryPasskeyCopy.message(forCode: "recovery-totp-required")!)
            }
            guard code == recoveryTotpValidCode else {
                throw ScreensClientError.http(status: 403, message: RecoveryPasskeyCopy.message(forCode: "recovery-totp-invalid")!)
            }
            GymProbe.note("recovery code checked")
        }
        return RecoveryFetchResponse(
            username: u,
            credentialId: row.credentialId,
            wrappedUmk: row.wrappedUmk,
            wrappedAcmeAccountKey: row.wrappedAcmeAccountKey,
            wrappedAdminRoot: row.wrappedAdminRoot,
            updatedAt: row.updatedAt,
            // Recovery Phase B — mirror the Worker, which returns the currently
            // registered IRK from the usernames table. The Mock's analog is
            // `claimedUsernames`; nil when the account wasn't claimed in this
            // test harness (the client then stays on the instant path).
            registeredIrkPubHex: claimedUsernames[u],
            // Like the Worker, a cleared passkey gate mints the short-lived
            // credential the re-pair initiate presents as `recoveryProof`.
            recoveryProof: mintsRecoveryProofOnFetch ? RecoveryProofToken(
                token: "mock-recovery-proof-\(u)",
                expiresAt: Int64(Date().timeIntervalSince1970 * 1000) + 5 * 60 * 1000
            ) : nil,
            signed: row.signed,
            legacy: row.signed == nil ? true : nil,
            passkeyChecked: true,
            totpChecked: totpOn ? true : nil
        )
    }

    public func recoveryTotpBegin(username: String) async throws -> RecoveryTotpBeginResponse {
        try await tick()
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        let u = username.lowercased()
        return RecoveryTotpBeginResponse(
            secret: secret,
            otpauthUrl: "otpauth://totp/Flagship:\(u)?secret=\(secret)&issuer=Flagship&algorithm=SHA1&digits=6&period=30",
            qrPngBase64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
            issuer: "Flagship",
            pending: "mock-pending-\(u)-\(secret)",
            expiresAt: Int64(Date().timeIntervalSince1970 * 1000) + 60 * 60_000)
    }

    public func setRecoveryTotp(username: String, body: RecoveryTotpChangeRequest) async throws -> RecoveryTotpChangeResponse {
        try await tick()
        recoveryTotpChanges.append(body)
        let u = username.lowercased()
        func refuse(_ status: Int, _ code: String) -> ScreensClientError {
            .http(status: status, message: RecoveryTotpCopy.message(forCode: code) ?? code)
        }
        if let code = recoveryTotpChangeRefusalCode {
            recoveryTotpChangeRefusalCode = nil
            throw refuse(403, code)
        }
        guard body.change.username.lowercased() == u, (try? body.change.canonicalBytes()) != nil,
              body.signature.count == 128 else { throw refuse(400, "malformed") }
        if body.change.enabled {
            let prefix = "mock-pending-\(u)-"
            guard let pending = body.pending, pending.hasPrefix(prefix) else { throw refuse(409, "recovery-totp-pending-expired") }
            let secret = String(pending.dropFirst(prefix.count))
            guard RecoveryTotpChange.secretDigestHex(secret) == body.change.secretDigestHex else {
                throw refuse(403, "recovery-totp-secret-mismatch")
            }
            guard body.code == recoveryTotpValidCode else { throw refuse(401, "invalid-totp-code") }
            recoveryTotpSecretByUser[u] = secret
        } else {
            recoveryTotpSecretByUser[u] = nil
        }
        RecoveryStatusCache.shared.invalidate(username: u)
        return RecoveryTotpChangeResponse(ok: true, totpRequired: body.change.enabled)
    }

    private static func hexToBytes(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var out = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let b = UInt8(hex[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        return out
    }

    /// Flagship Inference credits the mock hands out (demo mode + previews + tests).
    public var freeAiCredits = FreeAiCredits(
        usedTokens: 660_000, allowanceTokens: 2_500_000, remainingTokens: 1_840_000,
        week: .init(used: 160_000, allowance: 500_000, remaining: 340_000),
        starter: .init(used: 500_000, allowance: 2_000_000, remaining: 1_500_000),
        remainingCredits: 1_840, weeklyCredits: 500, tokensPerCredit: 1_000)
    public var freeAiAvailable = true
    /// The promotion is over: status says `ended`, minting refuses.
    public var freeAiEnded = false
    /// "no-server" / "busy-today": why free AI can't be used right now.
    public var freeAiReason: String?
    public private(set) var freeAiTokenRequests: [FreeAiSignedRequest] = []
    public private(set) var freeAiStatusRequests: [FreeAiSignedRequest] = []

    public func freeAiToken(_ req: FreeAiSignedRequest) async throws -> FreeAiTokenResponse {
        try await tick()
        freeAiTokenRequests.append(req)
        guard freeAiAvailable else { throw FreeAiError.unavailable(message: FreeAiCopy.unavailable) }
        if freeAiEnded { throw FreeAiError.ended(message: FreeAiCopy.ended) }
        if freeAiReason == "no-server" { throw FreeAiError.noServer(message: FreeAiCopy.noServer) }
        if freeAiReason == "busy-today" { throw FreeAiError.busyToday(message: FreeAiCopy.busyToday) }
        guard freeAiCredits.remainingTokens > 0 else {
            throw FreeAiError.usedUp(message: FreeAiCopy.usedUp, credits: freeAiCredits)
        }
        return FreeAiTokenResponse(
            credential: LlmProviderCredential(
                provider: "flagship", apiKey: "v1.mock-free-ai-\(freeAiTokenRequests.count).mac",
                baseUrl: "https://inference.flagshipserver.com", relay: true, source: "promo"),
            model: "flagship-free",
            expiresAt: req.request.issuedAt + 12 * 3_600_000,
            credits: freeAiCredits)
    }

    /// What `inferenceModels` answers; nil ⇒ the call fails.
    public var inferenceCatalog: InferenceCatalogResponse? = .mock
    public func inferenceModels() async throws -> InferenceCatalogResponse {
        try await tick()
        guard let inferenceCatalog else { throw ScreensClientError.http(status: 503, message: "") }
        return inferenceCatalog
    }

    public func freeAiStatus(_ req: FreeAiSignedRequest) async throws -> FreeAiStatusResponse {
        try await tick()
        freeAiStatusRequests.append(req)
        let available = freeAiAvailable && !freeAiEnded
        return FreeAiStatusResponse(
            available: available, credits: freeAiAvailable ? freeAiCredits : nil,
            ended: freeAiEnded, reason: available ? freeAiReason : nil)
    }

    public func registerPushToken(_ req: PushTokenRegisterRequest) async throws -> PushTokenRegisterResponse {
        try await tick()
        let id = String(format: "tok_%06d", nextPushTokenId); nextPushTokenId += 1
        registeredPushTokens[id] = req.request
        return PushTokenRegisterResponse(ok: true, tokenId: id)
    }

    public func revokePushToken(_ req: PushTokenRevokeRequest) async throws {
        try await tick()
        // 404 is intentionally success: revoking an already-revoked
        // (or never-registered) token shouldn't fail the caller's
        // sign-out flow.
        registeredPushTokens.removeValue(forKey: req.request.tokenId)
    }

    /// Phase 3b — the 14-day quarantine the Worker stamps on a vouched
    /// admit (matches QUARANTINE_MS in packages/control-plane/src/push.ts).
    public static let quarantineMs: Int64 = 14 * 24 * 60 * 60 * 1000

    /// Phase 3b — admitted devices, keyed by account → list of admit
    /// bodies, so tests can assert the incoming device's pubkey + the
    /// registration landed. The Mock applies the Worker's username-match
    /// gates; the admit-signature verify is exercised directly against
    /// the `Flagship.DeviceAdmit` crypto in the test target (FlagshipAPI
    /// has no dependency on the Flagship crypto module).
    public private(set) var admittedDevices: [String: [DeviceAdmitRequest]] = [:]

    /// Injectable clock for the quarantine deadline (tests can pin it).
    public var nowProvider: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }

    public func admitDevice(account: String, body: DeviceAdmitRequest) async throws -> DeviceAdmitResponse {
        try await tick()
        let acct = account.lowercased()
        // Worker gate: admit username must match the path + the register
        // body's username.
        if body.admit.username.lowercased() != acct {
            throw ScreensClientError.http(status: 403, message: String(localized: "admit username / url mismatch"))
        }
        if let push = body.request, push.username.lowercased() != body.admit.username.lowercased() {
            throw ScreensClientError.http(status: 403, message: String(localized: "register username does not match admit"))
        }
        if let push = body.request, push.providerToken.trimmingCharacters(in: .whitespaces).isEmpty {
            throw ScreensClientError.http(status: 400, message: "providerToken required")
        }
        admittedDevices[acct, default: []].append(body)
        var id: String?
        if let push = body.request {
            let next = String(format: "tok_%06d", nextPushTokenId); nextPushTokenId += 1
            registeredPushTokens[next] = push
            id = next
        }
        let until = nowProvider() + Self.quarantineMs
        return DeviceAdmitResponse(ok: true, tokenId: id, quarantineUntil: until)
    }

    /// Active watch delegates per user. The Mock holds only the un-revoked
    /// rows (the list endpoint shows active-only), mirroring the Worker's
    /// one-active-per-user invariant: a mint replaces the prior.
    public var watchDelegatesByUser: [String: [WatchDelegateInfo]] = [:]

    public func mintWatchDelegate(username: String, body: WatchDelegateMintRequest) async throws -> WatchDelegateMintResponse {
        try await tick()
        let u = username.lowercased()
        // The Worker rejects a scope set other than ["boot-approval"]
        // (FlagshipCore's WatchDelegateKeyEnvelope.bootApprovalScope; inlined
        // here so the API module needn't depend on FlagshipCore).
        guard body.grant.scopes == ["boot-approval"] else {
            throw ScreensClientError.http(status: 400, message: String(localized: "invalid scopes"))
        }
        guard body.grant.expiresAt > nowProvider() else {
            throw ScreensClientError.http(status: 400, message: String(localized: "delegate already expired"))
        }
        try MockOrderSigners.shared.require(.sensitive, kind: "watch-delegate", signatureHex: body.signature, payload: body)
        // One active per user — replace the prior (matches the Worker, which
        // revokes the existing active row before insert).
        let prior = watchDelegatesByUser[u]?.first
        watchDelegatesByUser[u] = [
            WatchDelegateInfo(
                grantId: body.grant.grantId,
                delegatePubKey: body.grant.delegatePubKey.lowercased(),
                scopes: body.grant.scopes,
                issuedAt: body.grant.issuedAt,
                expiresAt: body.grant.expiresAt
            )
        ]
        return WatchDelegateMintResponse(
            ok: true,
            grantId: body.grant.grantId,
            expiresAt: body.grant.expiresAt,
            replacedGrantId: prior?.grantId
        )
    }

    public func listWatchDelegates(username: String) async throws -> WatchDelegatesListResponse {
        try await tick()
        let u = username.lowercased()
        let active = (watchDelegatesByUser[u] ?? []).filter { $0.expiresAt > nowProvider() }
        return WatchDelegatesListResponse(username: u, delegates: active)
    }

    public func revokeWatchDelegate(username: String, body: WatchDelegateRevokeRequest) async throws {
        try await tick()
        try MockOrderSigners.shared.require(.sensitive, kind: "watch-delegate-revoke", signatureHex: body.signature, payload: body)
        let u = username.lowercased()
        watchDelegatesByUser[u]?.removeAll { $0.grantId == body.request.grantId }
    }

    /// Scripted install-event log per serial. Tests configure
    /// `installEventScripts[serial]` with a sequence of (eventName,
    /// detail, postedAt) tuples; each `getInstallEvents` call serves
    /// from index `since` onward and rolls the cursor forward by the
    /// number of new events.
    public var installEventScripts: [String: [(eventName: String, detail: String, postedAt: Int64)]] = [:]

    public var accountDirectories: [String: AccountDirectoryResponse] = [:]
    /// Answers `accountKeyCall` (method, path, body) → (status, JSON body); nil answers 501.
    public var accountKeyHandler: (@Sendable (String, String, Data?) -> (Int, Data))?
    public private(set) var accountKeyCalls: [(method: String, path: String, body: Data?)] = []

    public func accountKeyCall(method: String, path: String, authorization: AccountDirectoryAuthorization?, body: Data?) async throws -> (status: Int, data: Data) {
        try await tick()
        accountKeyCalls.append((method, path, body))
        GymProbe.note("account key \(method) \(path)")
        // The account receive key a create publishes (pq-suites.md §24): kept, unless a test answers it itself.
        if accountKeyHandler == nil, path.hasSuffix("/account-kem") { return (method == "PUT" ? 200 : 404, Data("{}".utf8)) }
        guard let accountKeyHandler else { throw ScreensClientError.http(status: 501, message: String(localized: "account key change unavailable")) }
        let (status, data) = accountKeyHandler(method, path, body)
        return (status, data)
    }

    // Account-directory writes: accepted and noted for the gym; a device
    // revoke drops it from the scripted directory.
    public func putAccountProfile(accountId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws {
        try await tick()
        GymProbe.note("put account profile")
    }
    public func putDeviceSelfProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws {
        try await tick()
        GymProbe.note("put device profile \(deviceId)")
    }
    public func putDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryManagedProfileWriteRequest) async throws {
        try await tick()
        GymProbe.note("put managed profile \(deviceId)")
    }
    public func deleteDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, expectedRevision: Int64) async throws {
        try await tick()
        GymProbe.note("removed managed profile \(deviceId)")
    }
    public func revokeAccountDevice(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization) async throws {
        try await tick()
        let key = accountId.lowercased()
        if let d = accountDirectories[key] {
            accountDirectories[key] = AccountDirectoryResponse(
                accountId: d.accountId, accountProfile: d.accountProfile,
                devices: d.devices.filter { $0.deviceId != deviceId },
                grants: d.grants.filter { $0.deviceId != deviceId },
                selfProfiles: d.selfProfiles, managedProfiles: d.managedProfiles)
        }
        GymProbe.note("revoked account device \(deviceId)")
    }

    /// Thrown by `totpEnrollBegin` while set (e.g. `.com`'s 429).
    public var totpEnrollBeginError: Error?
    /// Thrown by `totpEnrollConfirm` / `totpDisable` while set (a refusal with its `code`).
    public var totpEnrollConfirmError: Error?
    public var totpDisableError: Error?

    /// Scripted audit log per username. Tests configure the array
    /// to drive ActivityViewModel renders without hitting the
    /// Worker. Defaults to empty so unconfigured tests see a clean
    /// (no Account events) section.
    public var auditEventsByUser: [String: [AuditEvent]] = [:]

    public func listAuditEvents(username: String, sinceSeq: Int, limit: Int) async throws -> AuditEventListResponse {
        try await tick()
        let all = auditEventsByUser[username.lowercased()] ?? []
        let filtered = all.filter { $0.seq > sinceSeq }.sorted { $0.seq > $1.seq }
        return AuditEventListResponse(events: Array(filtered.prefix(max(0, min(limit, 50)))))
    }

    /// Scripted recovery enrollment state per username. Tests set this
    /// to drive the Home recovery-setup nudge (B9). Unconfigured users
    /// default to `false` (no envelope on .com) — the "fresh install,
    /// hasn't enrolled yet" baseline. Set to `true` to suppress the
    /// nudge in tests that aren't exercising the B9 path.
    public var cloudRecoveryByUser: [String: Bool] = [:]
    /// How many times `recoveryRecordState` reached the mock (tests of the one-read-per-session cache).
    public private(set) var recoveryRecordStateCalls = 0
    /// Whether the gated fetch mints a `recoveryProof` (current Workers do).
    /// Tests turn it off to exercise the prompt-for-a-code fallback.
    public var mintsRecoveryProofOnFetch = true

    public func hasCloudRecovery(username: String) async throws -> Bool {
        try await tick()
        return cloudRecoveryByUser[username.lowercased()] ?? false
    }

    /// Scripted re-pair behavior per username. Tests configure
    /// `rePairBehavior` to drive happy-path / 412 / 409 outcomes
    /// without spinning up a real Worker.
    public enum RePairBehavior: Sendable {
        case ok                        // initiate returns 200 + grace
        case staleEtag(currentEtag: String) // 412 → throws as http(412)
        case alreadyPending            // 409
        case rateLimited(body: String) // 429 with `.com`'s rate-limit body
        /// A refusal with a stable code (security report F3: `re-pair-replay`, `re-pair-vetoed-recently`, …).
        case refused(status: Int, code: String)
    }
    public var rePairBehavior: RePairBehavior = .ok
    /// Captures the last initiate call so tests can assert on the
    /// signed request shape.
    public private(set) var lastRePairInitiate: (
        username: String,
        body: RePairInitiateRequest,
        ifMatch: String?
    )?

    public func initiateRePair(
        username: String,
        body: RePairInitiateRequest,
        ifMatch: String?
    ) async throws -> RePairInitiateResponse {
        try await tick()
        lastRePairInitiate = (username, body, ifMatch)
        // Mirror the Worker's credential gate exactly (the Mock's whole
        // job is wire fidelity). Recovery is credential-only: the
        // envelope's own signature is made by the key being installed
        // and `oldIrkPub` is public, so one of three proofs is
        // required —
        //   - a registered-key signature (`oldIrkSignature`): always
        //     acceptable, since holding the account's current key IS
        //     ownership (the key-file / signed-in-device route),
        //   - a live code (`totpProof`): MANDATORY on multi-device,
        //     also accepted on single when one is enrolled,
        //   - the cloud-recovery proof (`recoveryProof`): single-device
        //     accounts with a recovery credential.
        // Nothing presented and nothing enrolled ⇒ 409 no-credential.
        let u = username.lowercased()
        // Worker (rePair.ts): the body's oldIrkPub must be the registered key.
        if let registered = claimedUsernames[u], registered.count == 64,
           registered.lowercased() != body.request.oldIrkPub.lowercased() {
            throw ScreensClientError.http(status: 403, message: #"{"error":"oldIrkPub does not match the current registered IRK"}"#)
        }
        let isMulti = accountTypeByUser[u] == "multi"
        let registeredKeyProven = !(body.oldIrkSignature?.isEmpty ?? true) || !(body.adminSignature?.isEmpty ?? true)
        let codeEnrolled = totpEnrolledAtByUser[u] != nil
            || !(recoveryCodesByUser[u] ?? []).isEmpty
        let cloudEnrolled = !isMulti && (cloudRecoveryByUser[u] ?? false)
        let proof = body.totpProof
        // The Mock holds no TOTP secret, so a structurally-valid code
        // counts — real verification is covered by the control-plane
        // tests. What the Mock mirrors faithfully is the gate itself:
        // SOMETHING must be presented.
        let codeOk = proof != nil
            && !(proof?.code.isEmpty ?? true)
            && (proof?.method == "totp" || proof?.method == "recovery")
        let cloudOk = cloudEnrolled && !(body.recoveryProof?.token.isEmpty ?? true)
        if !registeredKeyProven && !codeOk && !(!isMulti && cloudOk) {
            if isMulti {
                throw ScreensClientError.http(
                    status: 401,
                    message: String(localized: "totpProof required for multi-device re-pair")
                )
            }
            if codeEnrolled {
                throw ScreensClientError.http(
                    status: 401,
                    message: String(localized: "totpProof required for single-device recovery (a second factor is enrolled)")
                )
            }
            if cloudEnrolled {
                throw ScreensClientError.http(
                    status: 401,
                    message: String(localized: "recoveryProof required: complete the cloud-recovery passphrase step, then retry")
                )
            }
            throw ScreensClientError.http(
                status: 409,
                message: String(localized: "this account has no recovery credential enrolled; recovery is credential-only")
            )
        }
        switch rePairBehavior {
        case .staleEtag(let etag):
            throw ScreensClientError.http(status: 412, message: String(localized: "{\"error\":\"stale\",\"currentEtag\":\"\(etag)\"}"))
        case .alreadyPending:
            throw ScreensClientError.http(status: 409, message: String(localized: "already pending"))
        case .rateLimited(let body):
            throw ScreensClientError.http(status: 429, message: body)
        case .refused(let status, let code):
            throw ScreensClientError.http(status: status, message: #"{"error":"refused","code":"\#(code)"}"#)
        case .ok:
            return RePairInitiateResponse(ok: true, completesAt: Int64(Date().timeIntervalSince1970 * 1000) + 24 * 3600 * 1000, graceMs: 24 * 3600 * 1000)
        }
    }

    /// Records the last finalization body so tests can assert the
    /// envelope was signed (the Worker 401s an unsigned call).
    public var lastRePairComplete: (username: String, body: RePairCompleteRequest)?

    public func completeRePair(
        username: String,
        body: RePairCompleteRequest
    ) async throws -> RePairCompleteResponse {
        try await tick()
        lastRePairComplete = (username, body)
        guard !body.signature.isEmpty, !body.request.newIrkPub.isEmpty else {
            throw ScreensClientError.http(
                status: 401,
                message: String(localized: "a RePairComplete envelope signed by the new IRK is required")
            )
        }
        return RePairCompleteResponse(
            ok: true,
            newIrkPub: body.request.newIrkPub,
            swappedAt: Int64(Date().timeIntervalSince1970 * 1000)
        )
    }

    /// M4 — scripted pending re-pair snapshot per username. Tests set
    /// this to drive the Trusted-devices banner. Unconfigured users
    /// default to `{ pending: nil }` (nothing in flight). Set
    /// `pendingRePairUnavailable` to model an older Worker (404).
    public var pendingRePairByUser: [String: PendingRePairInfo] = [:]
    public private(set) var lastRePairVeto: (username: String, body: RePairVetoRequest)?
    public var rePairVetoError: ScreensClientError?

    public func vetoRePair(username: String, body: RePairVetoRequest) async throws {
        try await tick()
        lastRePairVeto = (username, body)
        if let e = rePairVetoError { throw e }
        if let p = pendingRePairByUser[username.lowercased()] {
            pendingRePairByUser[username.lowercased()] = PendingRePairInfo(
                newIrkPub: p.newIrkPub, oldIrkPub: p.oldIrkPub, initiatedAt: p.initiatedAt, completesAt: p.completesAt,
                objectedAt: body.request.issuedAt, vetoedBy: body.request.vetoerPub)
        }
    }
    public private(set) var lastRePairObject: (username: String, body: RePairObjectRequest)?

    /// Mirrors `.com`'s handleObjectRePair: 404 (gone) with no row, 409 when the body names another new key or the
    /// row is already objected, 403 when the signature isn't the new key's; otherwise the row is marked objected.
    public func objectRePair(username: String, body: RePairObjectRequest) async throws -> RePairObjectOutcome {
        try await tick()
        lastRePairObject = (username, body)
        let u = username.lowercased()
        guard body.request.username.lowercased() == u else { throw ScreensClientError.http(status: 403, message: "username / url mismatch") }
        guard let p = pendingRePairByUser[u] else { return .gone }
        guard p.newIrkPub.lowercased() == body.request.newIrkPub.lowercased() else {
            throw ScreensClientError.http(status: 409, message: "newIrkPub does not match the pending re-pair")
        }
        // flagship/re-pair-object/v1 (FlagshipCore RePairObject; this module can't import it).
        let bytes = Data(["flagship/re-pair-object/v1", body.request.username, body.request.newIrkPub.lowercased(),
                          String(body.request.issuedAt)].joined(separator: "|").utf8)
        guard let pubRaw = Self.hexToBytes(body.request.newIrkPub), let sig = Self.hexToBytes(body.signature),
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: pubRaw), pub.isValidSignature(sig, for: bytes) else {
            throw ScreensClientError.http(status: 403, message: "bad signature")
        }
        guard p.objectedAt == nil else { throw ScreensClientError.http(status: 409, message: "already objected") }
        pendingRePairByUser[u] = PendingRePairInfo(newIrkPub: p.newIrkPub, oldIrkPub: p.oldIrkPub, initiatedAt: p.initiatedAt,
                                                   completesAt: p.completesAt, objectedAt: body.request.issuedAt)
        return .cancelled
    }

    public var pendingRePairUnavailable: Bool = false

    public func fetchPendingRePair(username: String) async throws -> PendingRePairSnapshot {
        try await tick()
        if pendingRePairUnavailable {
            return PendingRePairSnapshot(pending: nil, unavailable: true)
        }
        return PendingRePairSnapshot(pending: pendingRePairByUser[username.lowercased()])
    }

    /// Drives wipe-restart outcomes in tests.
    public enum WipeRestartBehavior: Sendable {
        case ok
        case rateLimited
        case staleEtag(String)
        case concurrentRotation
    }
    public var wipeRestartBehavior: WipeRestartBehavior = .ok
    public private(set) var lastWipeRestart: (
        username: String,
        body: WipeRestartRequest,
        ifMatch: String?
    )?

    public func wipeRestart(
        username: String,
        body: WipeRestartRequest,
        ifMatch: String?
    ) async throws -> WipeRestartResponse {
        try await tick()
        lastWipeRestart = (username, body, ifMatch)
        if body.newPasskeyAttestationObject != nil { GymProbe.note("wipe-restart new passkey attested") }
        if body.adminRootSignature != nil { GymProbe.note("wipe-restart admin signed") }
        switch wipeRestartBehavior {
        case .ok:
            return WipeRestartResponse(
                ok: true,
                auditSeq: 42,
                newIrkPub: body.request.newIrkPub,
                etag: "W/\"post-wipe\""
            )
        case .rateLimited:
            throw ScreensClientError.http(status: 429, message: String(localized: "wipe-restart rate-limited"))
        case .staleEtag(let etag):
            throw ScreensClientError.http(status: 412, message: String(localized: "{\"currentEtag\":\"\(etag)\"}"))
        case .concurrentRotation:
            throw ScreensClientError.http(status: 409, message: String(localized: "concurrent rotation won"))
        }
    }

    /// V2 — scripted Replace behaviour. Same shape as the other
    /// scripted enums.
    public enum AppRenameBehavior: Sendable {
        case ok
        case collision
        case staleSignature
    }
    public var appRenameBehavior: AppRenameBehavior = .ok
    public private(set) var lastAppRename: (
        username: String,
        serviceId: String,
        body: AppRenameRequest
    )?
    /// Scripted alias map per (username, serviceId). The links endpoint
    /// returns these; the rename endpoint writes into them.
    public var appAliasByUser: [String: [String: (displayLabel: String, canonicalUrl: String)]] = [:]
    /// Bound external domains, keyed [user][serviceId]. A Replace never
    /// clears this — it's deliberately a separate store from aliases.
    public var customDomainByUser: [String: [String: String]] = [:]
    /// Store screenshots: a fixed voi.ci link per service (serviceId -> code or custom name) instead of the synthesised code.
    public var storeShortCodes: [String: String] = [:]
    /// Server-side rate limit mirror: [user][serviceId] → last change.
    public var customDomainLastChangedByUser: [String: [String: Date]] = [:]
    /// Min seconds between custom-domain changes (server-enforced).
    public var customDomainMinInterval: TimeInterval = 300
    /// Demo only: how long after a request the Mock pretends .com
    /// finished the out-of-band CNAME verification. A real server
    /// pushes the outcome; the Mock just flips confirmed after this.
    public var customDomainConfirmDelay: TimeInterval = 6

    public func renameApp(
        username: String,
        serviceId: String,
        body: AppRenameRequest
    ) async throws -> AppRenameResponse {
        try await tick()
        lastAppRename = (username, serviceId, body)
        GymProbe.note("renamed \(serviceId) to \(body.request.newDisplayLabel)")
        switch appRenameBehavior {
        case .collision:
            throw ScreensClientError.http(status: 409, message: String(localized: "label collision"))
        case .staleSignature:
            throw ScreensClientError.http(status: 403, message: String(localized: "bad signature"))
        case .ok:
            let newLabel = body.request.newDisplayLabel
            let canonical = "https://\(Endpoints.serverFqdn(server: newLabel, user: username.lowercased()))"
            appAliasByUser[username.lowercased(), default: [:]][serviceId] = (newLabel, canonical)
            return AppRenameResponse(
                ok: true,
                displayLabel: newLabel,
                canonicalUrl: canonical,
                shortUrl: "https://voi.ci/\(synthesizeMockShortCode(forServiceId: serviceId, label: newLabel))",
                shortCode: synthesizeMockShortCode(forServiceId: serviceId, label: newLabel),
                unchanged: false
            )
        }
    }

    public func getAppLinks(
        username: String,
        serviceId: String
    ) async throws -> AppLinksResponse {
        try await tick()
        let alias = appAliasByUser[username.lowercased()]?[serviceId]
        // Mirrors @flagship/protocol deriveUrlFragment: serviceId is
        // `<creator>--<slug>` (DOUBLE dash splits — both halves may carry single
        // dashes; docs/service-addressing-double-dash.md). The fragment is
        // CONDITIONAL on who runs it: just `<slug>` when the running user
        // authored it, else `<slug>--<creator>`.
        let defaultLabel: String = {
            if let r = serviceId.range(of: "--"),
               r.lowerBound != serviceId.startIndex,
               r.upperBound != serviceId.endIndex {
                let creator = serviceId[serviceId.startIndex..<r.lowerBound].lowercased()
                let slug = String(serviceId[r.upperBound...]).lowercased()
                return creator == username.lowercased() ? slug : "\(slug)--\(creator)"
            }
            return serviceId.lowercased()
        }()
        let label = alias?.displayLabel ?? defaultLabel
        let host = Endpoints.userZoneHost(username.lowercased())
        let canonical = alias?.canonicalUrl ?? "https://\(label).\(host)"
        // V6 — Mock now mirrors the Worker's lazy-mint contract:
        // /links always returns a populated shortUrl. The code is a
        // deterministic 6-char hex prefix of serviceId so the same app
        // surfaces the same link across calls (so a copy-paste in
        // demo mode is stable + previews stay snapshot-friendly).
        let shortCode = storeShortCodes[serviceId] ?? synthesizeMockShortCode(forServiceId: serviceId, label: label)
        let lastChanged = customDomainLastChangedByUser[username.lowercased()]?[serviceId]
        // Demo: .com "confirms" the CNAME customDomainConfirmDelay
        // seconds after the request (a real server pushes the outcome).
        // The server keeps its own lastChanged timer for the rate
        // limit; it is NOT echoed to the client (the client stores its
        // own local timestamp for the countdown).
        let confirmed = lastChanged.map {
            Date().timeIntervalSince($0) >= customDomainConfirmDelay
        }
        return AppLinksResponse(
            serviceId: serviceId,
            displayLabel: label,
            canonicalUrl: canonical,
            instances: [
                AppLinkInstance(
                    serverDomain: host,
                    url: canonical
                ),
            ],
            shortUrl: "https://voi.ci/\(shortCode)",
            shortCode: shortCode,
            link: VoiciLinkState(name: nil, held: 0, limit: 5, changesLeft: 3),
            customDomain: customDomainByUser[username.lowercased()]?[serviceId],
            customDomainConfirmed: confirmed
        )
    }

    public func setCustomDomain(
        username: String,
        serviceId: String,
        body: SetCustomDomainRequest
    ) async throws -> AppLinksResponse {
        try await tick()
        let u = username.lowercased()
        // Server-side rate limit (the lastChanged column). The client
        // mirrors this with a cooldown, but the server is the backstop.
        if let last = customDomainLastChangedByUser[u]?[serviceId] {
            let elapsed = Date().timeIntervalSince(last)
            if elapsed < customDomainMinInterval {
                let wait = Int((customDomainMinInterval - elapsed).rounded(.up))
                throw ScreensClientError.http(
                    status: 429,
                    message: String(localized: "Too soon — try again in \(wait)s.")
                )
            }
        }
        // Synchronous confirmation: a real server fetches the CNAME
        // here and only commits if it points at the user's stub. The
        // Mock has no DNS, so it accepts the claim (the demo can't
        // exercise a real failure path). Record from the signed body.
        customDomainByUser[u, default: [:]][serviceId] =
            body.request.fqdn.trimmingCharacters(in: .whitespaces).lowercased()
        customDomainLastChangedByUser[u, default: [:]][serviceId] = Date()
        return try await getAppLinks(username: username, serviceId: serviceId)
    }

    /// FNV-1a over (serviceId|label) → first 6 hex digits, lowercased.
    /// Deterministic + stable across calls; not crypto-strong (it
    /// only feeds the Mock surface). The Worker's mintShortLink
    /// uses crypto.getRandomValues so production codes are random.
    private static func synthesizeMockShortCode(forServiceId serviceId: String, label: String) -> String {
        var h: UInt64 = 14695981039346656037
        for byte in (serviceId + "|" + label).utf8 {
            h ^= UInt64(byte)
            h &*= 1099511628211
        }
        let hex = String(h, radix: 16)
        // 6 chars; pad with the serviceId hash's own bits if short.
        return String((hex + "000000").prefix(6))
    }

    private func synthesizeMockShortCode(forServiceId serviceId: String, label: String) -> String {
        Self.synthesizeMockShortCode(forServiceId: serviceId, label: label)
    }

    public func accountDirectory(
        accountId: String,
        authorization: AccountDirectoryAuthorization
    ) async throws -> AccountDirectoryResponse {
        try await tick()
        if let directory = accountDirectories[accountId.lowercased()] { return directory }
        return AccountDirectoryResponse(
            accountId: accountId.lowercased(),
            accountProfile: nil,
            devices: [],
            grants: [],
            selfProfiles: [],
            managedProfiles: []
        )
    }

    public func getInstallEvents(serial: String, since: Int) async throws -> InstallEventsPollResponse {
        try await tick()
        let script = installEventScripts[serial] ?? []
        let starting = max(since, 0)
        let slice = script.enumerated()
            .filter { $0.offset >= starting }
            .map { idx, e in
                InstallEventRecord(
                    seq: idx + 1,
                    eventName: e.eventName,
                    detail: e.detail,
                    postedAt: e.postedAt
                )
            }
        return InstallEventsPollResponse(
            serial: serial,
            events: slice,
            cursor: starting + slice.count
        )
    }

    // v1.2 Phase 4 — scripted account-type + TOTP state per username,
    // mirroring the Worker's `usernames` row + the four /totp/*
    // handlers. Tests drive these to exercise the Mobile flow without
    // a live Worker.

    /// Per-username `account_type`. Defaults to "single" when absent
    /// (matching the column DEFAULT). Tests set this to "multi" to
    /// drive the multi-device badge / re-pair branch.
    public var accountTypeByUser: [String: String] = [:]

    /// Per-username `totp_enrolled_at` (ms epoch). Nil while the row
    /// is still single-device.
    public var totpEnrolledAtByUser: [String: Int64] = [:]

    /// Per-username staged TOTP secret (base32). Set on enroll-begin
    /// + cleared on disable; mirrors the Worker's
    /// `totp_secret_encrypted` row column.
    public var totpSecretByUser: [String: String] = [:]

    /// Per-username recovery codes (plaintext mirror). The Worker
    /// stores argon2id hashes — for the Mock we store plaintexts so
    /// tests can assert on the round-trip without standing up a
    /// hashing primitive.
    public var recoveryCodesByUser: [String: [String]] = [:]

    /// Scripted enroll-confirm code that the Mock accepts. Tests set
    /// this to drive happy-path (match) vs sad-path (mismatch) flows.
    public var totpExpectedConfirmCode: String = "123456"

    /// Scripted recovery codes to hand back on enroll-confirm. Tests
    /// can assert on these directly; the default is deterministic.
    public var totpRecoveryCodesToIssue: [String] = [
        "AAAA-BBBB", "CCCC-DDDD", "EEEE-FFFF", "GGGG-HHHH", "IIII-JJJJ",
        "KKKK-LLLL", "MMMM-NNNN", "OOOO-PPPP", "QQQQ-RRRR", "SSSS-TTTT",
    ]

    public func getUsernameRecord(username: String) async throws -> UsernameLookupResponse {
        try await tick()
        let u = username.lowercased()
        guard claimedUsernames[u] != nil else {
            throw ScreensClientError.http(status: 404, message: String(localized: "not found"))
        }
        return UsernameLookupResponse(
            username: u,
            irkPub: claimedUsernames[u] ?? "",
            claimedAt: 0,
            accountType: accountTypeByUser[u] ?? "single",
            totpEnrolledAt: totpEnrolledAtByUser[u]
        )
    }

    public func totpEnrollBegin(
        username: String,
        body: TotpEnrollBeginRequest
    ) async throws -> TotpEnrollBeginResponse {
        try await tick()
        if let totpEnrollBeginError { throw totpEnrollBeginError }
        let u = username.lowercased()
        // Synthesize a deterministic base32 secret per username so
        // tests can assert on it without depending on Mock-internal
        // randomness.
        let secret = "JBSWY3DPEHPK3PXP\(u.prefix(4).uppercased().padding(toLength: 4, withPad: "X", startingAt: 0))"
        totpSecretByUser[u] = secret
        let issuer = "Flagship"
        let otpauthUrl = "otpauth://totp/\(issuer):\(u)?secret=\(secret)&issuer=\(issuer)&algorithm=SHA1&digits=6&period=30"
        // 4×4 hex sample (44 bytes) -> "fake QR" base64 placeholder
        // the iOS Image renderer can decode as a 1×1 PNG. Real Worker
        // returns a 4×-scale PNG; tests don't pixel-compare.
        let qrPngBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        return TotpEnrollBeginResponse(
            secret: secret,
            otpauthUrl: otpauthUrl,
            qrPngBase64: qrPngBase64,
            issuer: issuer
        )
    }

    public func totpEnrollConfirm(
        username: String,
        body: TotpEnrollConfirmRequest
    ) async throws -> TotpEnrollConfirmResponse {
        try await tick()
        if let totpEnrollConfirmError { throw totpEnrollConfirmError }
        let u = username.lowercased()
        guard totpSecretByUser[u] != nil else {
            throw ScreensClientError.http(status: 409, message: String(localized: "no staged TOTP secret; call enroll-begin first"))
        }
        guard body.code == totpExpectedConfirmCode else {
            throw ScreensClientError.http(status: 401, message: String(localized: "invalid TOTP code"))
        }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        accountTypeByUser[u] = "multi"
        totpEnrolledAtByUser[u] = now
        recoveryCodesByUser[u] = totpRecoveryCodesToIssue
        return TotpEnrollConfirmResponse(
            ok: true,
            accountType: "multi",
            totpEnrolledAt: now,
            recoveryCodes: totpRecoveryCodesToIssue
        )
    }

    public func totpDisable(
        username: String,
        body: TotpDisableRequest
    ) async throws -> TotpDisableResponse {
        try await tick()
        if let totpDisableError { throw totpDisableError }
        let u = username.lowercased()
        guard body.code == totpExpectedConfirmCode else {
            throw ScreensClientError.http(status: 401, message: String(localized: "invalid TOTP code"))
        }
        accountTypeByUser[u] = "single"
        totpEnrolledAtByUser.removeValue(forKey: u)
        totpSecretByUser.removeValue(forKey: u)
        recoveryCodesByUser.removeValue(forKey: u)
        return TotpDisableResponse(ok: true, accountType: "single")
    }

    // MARK: - Provisioning status (Mock)

    /// Fixed provision-status records keyed by serial. When a serial is
    /// present here, `fetchProvisionStatus` returns this record verbatim
    /// (so tests can pin an exact wire shape). A serial that is neither
    /// here nor in `provisionStatusScripts` returns nil (the Worker's
    /// 404 → "no status").
    public var provisionStatusFixtures: [String: ProvisionStatus] {
        get { provisionStatusLock.withLock { _provisionStatusFixtures } }
        set { provisionStatusLock.withLock { _provisionStatusFixtures = newValue } }
    }
    private var _provisionStatusFixtures: [String: ProvisionStatus] = [:]
    // A view model polls `fetchProvisionStatus` off the main actor while a
    // test seeds fixtures from it; unguarded, that races the dictionary.
    private let provisionStatusLock = NSLock()

    /// Scripted phase PROGRESSION per serial. Each `fetchProvisionStatus`
    /// call advances one step along the script and returns a record whose
    /// `phase` is the current step + a `history` built from every step
    /// served so far (oldest first), matching the Worker's append-only
    /// history. The poller drives the timeline pending → … → live this
    /// way without real time. `provisionStatusFixtures` takes precedence.
    public var provisionStatusScripts: [String: [(phase: ProvisionStatusPhase, detail: String?)]] = [:]

    /// serverDomain echoed by the scripted progression (the box usually
    /// learns it at `registering`). Keyed by serial; optional.
    public var provisionStatusServerDomains: [String: String] = [:]

    /// Per-serial cursor into `provisionStatusScripts`, advanced one step
    /// per call.
    private var provisionStatusCursors: [String: Int] = [:]

    public func fetchProvisionStatus(serial: String) async throws -> ProvisionStatus? {
        try await tick()
        return provisionStatusLock.withLock { nextProvisionStatus(serial: serial) }
    }

    private func nextProvisionStatus(serial: String) -> ProvisionStatus? {
        if let fixed = _provisionStatusFixtures[serial] { return fixed }
        guard let script = provisionStatusScripts[serial], !script.isEmpty else {
            // No checkpoint yet — the Worker would 404; we map that to nil.
            return nil
        }
        // Advance one step per call; clamp at the final step so a poller
        // that keeps polling after the terminal phase keeps seeing it.
        let prev = provisionStatusCursors[serial] ?? -1
        let idx = min(prev + 1, script.count - 1)
        provisionStatusCursors[serial] = idx
        let baseTs: Int64 = 1_000
        let history = script[0...idx].enumerated().map { (i, step) in
            ProvisionStatusEntry(phase: step.phase, detail: step.detail, ts: baseTs + Int64(i))
        }
        let current = script[idx]
        return ProvisionStatus(
            serial: serial,
            serverDomain: provisionStatusServerDomains[serial],
            phase: current.phase,
            detail: current.detail,
            updatedAt: baseTs + Int64(idx),
            history: Array(history)
        )
    }

    /// #43 — mirror of the Worker's outstanding-orders response, keyed by
    /// lower-cased username. Tests seed this to model orders the account has
    /// in flight server-side (including ones the phone has NO local record
    /// of, the home2-invisible bug). `listOutstandingOrders` returns the
    /// rows for the requested user; an unseeded user yields an empty list.
    public var outstandingOrdersByUser: [String: [OutstandingOrder]] = [:]

    public func listOutstandingOrders(_ req: OutstandingOrdersRequest) async throws -> OutstandingOrdersResponse {
        try await tick()
        let u = req.request.username.lowercased()
        return OutstandingOrdersResponse(username: u, orders: outstandingOrdersByUser[u] ?? [])
    }

    public func selfDeleteAccount(_ req: AccountSelfDeleteBundleRequest) async throws -> AccountSelfDeleteResponse {
        try await tick()
        if let err = selfDeleteError { throw err }
        // Mirrors `.com`'s last-device check (accountDeletion.ts): the caller is
        // one live device of the account's directory, any further one blocks the
        // delete with the same 403 body. No directory seeded = a single device.
        let owner = req.accountSelfDelete.request.username.lowercased()
        let others = (accountDirectories[owner]?.devices.filter { $0.revokedAt == nil }.count ?? 1) - 1
        if others > 0 {
            throw ScreensClientError.http(
                status: 403,
                message: String(localized: #"{"error":"Another device is still on this account. Remove it in Settings, Trusted devices, then delete the account.","code":"other-devices-remain","otherDevices":\#(others)}"#)
            )
        }
        selfDeleteBundles.append(req)
        GymProbe.note("deleted account \(req.accountSelfDelete.request.username.lowercased())")
        let u = req.accountSelfDelete.request.username.lowercased()
        // Mirror the Worker's hard-delete side effects for the in-memory mock so
        // a follow-on resolveAccount/usernameAvailable reflects the freed name.
        claimedUsernames[u] = nil
        return AccountSelfDeleteResponse(
            ok: true,
            username: u,
            deletedAt: Int64(Date().timeIntervalSince1970 * 1000),
            serversTornDown: 0,
            serversSelfDeleteForwarded: req.serversSelfDelete != nil ? 1 : 0,
            contentWipeRequested: req.serversSelfDelete != nil
        )
    }

    public func postAdminRootRotation(
        username: String,
        body: AdminRootRotationRequest
    ) async throws -> AdminRootRotationResponse {
        try await tick()
        adminRootRotations.append(body)
        // Mirror the Worker: record the new admin root as the account's current
        // one so a follow-on read reflects the rotation.
        let u = username.lowercased()
        if claimedUsernames[u] != nil {
            // (claimedUsernames stores the IRK; the admin root has its own home
            // in a real backend — for the mock we simply acknowledge.)
        }
        return AdminRootRotationResponse(ok: true, newAdminRootPubHex: body.rotation.newAdminRootPub)
    }
}
#endif

// MARK: - Live

public final class LiveFlagshipServerClient: FlagshipServerClient, @unchecked Sendable {
    /// The control-plane apex. Derived from `Endpoints` (prod-default, with a
    /// test-build override) so the gym build retargets with one knob; prod is
    /// byte-identical.
    public static var defaultBaseUrl: URL { Endpoints.controlBaseUrl }

    private let urlSession: URLSession
    private let baseUrl: URL
    /// Maintainer-trust short-circuit. Returns the app's current
    /// `isServerTrusted` foundation boolean; when it returns false EVERY
    /// backend call throws `controlServerUntrusted` BEFORE any bytes leave the
    /// device. nil ⇒ no gate installed (every call proceeds — the default, so
    /// existing call sites + tests are unaffected). `.unknown`/`.trusted`
    /// verdicts and a network-error "no verdict" all return true here (we never
    /// halt on the absence of a positive-untrusted verdict).
    private let trustGate: (@Sendable () async -> Bool)?
    /// The account read token `/audit` and `/apps/<id>/links` require
    /// (docs/account-read-token.md); nil sends none.
    private let readTokens: (any AccountReadTokenSource)?

    public init(
        urlSession: URLSession = .shared,
        baseUrl: URL = defaultBaseUrl,
        trustGate: (@Sendable () async -> Bool)? = nil,
        readTokens: (any AccountReadTokenSource)? = nil
    ) {
        self.urlSession = urlSession
        self.baseUrl = baseUrl
        self.trustGate = trustGate
        self.readTokens = readTokens
    }

    /// The single gate-checked transport every request routes through. The
    /// trust gate is consulted FIRST so an untrusted control server halts the
    /// call before it touches the network.
    private func send(_ req: URLRequest) async throws -> (Data, URLResponse) {
        if let trustGate, await trustGate() == false {
            throw ScreensClientError.controlServerUntrusted
        }
        return try await urlSession.gatedData(for: req)
    }

    private func postJson(_ path: String, body: Data, acceptStatuses: Set<Int> = [200, 201, 204]) async throws {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if acceptStatuses.contains(status) { return }
        let text = String(data: data, encoding: .utf8) ?? ""
        throw ScreensClientError.http(status: status, message: text)
    }

    private func postJsonReturning<Resp: Decodable>(_ path: String, body: Data) async throws -> Resp {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    public func claimUsername(_ req: UsernameClaimRequest) async throws {
        let body = try JSONEncoder().encode(req)
        // 409 = idempotent retake under same IRK; treat as success.
        try await postJson("/api/username/claim", body: body, acceptStatuses: [200, 201, 204, 409])
    }

    public func bootstrapAccount(_ req: AccountBootstrapRequest) async throws -> AccountBootstrapResponse {
        let body = try JSONEncoder().encode(req)
        return try await postJsonReturning("/api/accounts", body: body)
    }

    public func issueAuthCode(_ req: AuthCodeIssueRequest) async throws {
        let body = try JSONEncoder().encode(req)
        try await postJson("/api/auth-code/issue", body: body)
    }

    public func registerRck(_ req: RckRegisterRequest) async throws {
        let body = try JSONEncoder().encode(req)
        try await postJson("/api/routing/register-rck", body: body)
    }

    public func revokeAuthCode(_ req: AuthCodeRevokeRequest) async throws {
        let body = try JSONEncoder().encode(req)
        // The serial lives in the path; the body still carries it so
        // the Worker can refuse mismatched envelopes. 403 covers every
        // authentication-or-existence failure (the Worker collapses
        // these to one response to avoid an enumeration oracle). We
        // accept 200/204 and treat 403/404 as "already gone" so the
        // user's UI experience stays consistent.
        let encodedSerial = req.request.serial.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? req.request.serial
        try await postJson(
            "/api/auth-code/\(encodedSerial)/revoke",
            body: body,
            acceptStatuses: [200, 201, 204, 403, 404]
        )
    }

    public func releaseServerName(_ req: ReleaseServerNameRequest) async throws {
        let body = try JSONEncoder().encode(req)
        try await postJson("/api/server/release", body: body)
    }

    public func revokeServer(_ req: ServerRevocationRequest) async throws {
        // P13 — the matching `.com` Worker route is not yet wired (a
        // precedent endpoint exists on the apps/web Fastify server).
        // The URL path is fixed per the orchestrator handoff so the
        // wire shape is ready once the Worker handler lands.
        let body = try JSONEncoder().encode(req)
        try await postJson("/api/server-registry/revoke", body: body)
    }

    public func unrevokeServer(_ req: ServerUnrevocationRequest) async throws -> ServerUnrevocationResponse {
        let body = try JSONEncoder().encode(req)
        return try await postJsonReturning("/api/server-registry/unrevoke", body: body)
    }

    public func usernameAvailable(_ username: String) async throws -> UsernameAvailabilityResponse {
        let body = try JSONEncoder().encode(["username": username])
        return try await postJsonReturning("/api/users/check", body: body)
    }

    public func suggestUsername(deviceKey: String) async throws -> UsernameSuggestion {
        struct Wire: Decodable { let name: String?; let retryAfterMs: Int? }
        let body = try JSONEncoder().encode(["deviceKey": deviceKey])
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/username/suggest"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = body
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if RateLimitedRefusal.from(status: status, body: data) != nil {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        if status == 429 {
            let w = try? JSONDecoder().decode(Wire.self, from: data)
            return .init(name: nil, retryAfterMs: w?.retryAfterMs ?? 3000, throttled: true)
        }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        let w = try JSONDecoder().decode(Wire.self, from: data)
        return .init(name: w.name, retryAfterMs: w.retryAfterMs ?? 2000, throttled: false)
    }

    public func resolveAccount(username: String) async throws -> AccountResolution {
        // GET /api/account/resolve/<username> — 200 always. We still
        // surface a non-2xx as an error (a 5xx is a real outage, not a
        // login-state node) but the Worker never 404s a missing account:
        // that comes back as kind:"unknown" in the body.
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/account/resolve/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AccountResolution.self, from: data)
    }

    public func pairDemoSession(username: String, token: String) async throws -> DemoPairSessionResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let body = try JSONEncoder().encode(["token": token])
        return try await postJsonReturning("/api/dev/sample-user/\(encoded)/pair", body: body)
    }

    public func registerRecoveryEnvelope(_ req: RecoveryUploadRequest) async throws -> RecoveryEnvelopeResponse {
        let body = try JSONEncoder().encode(req)
        defer { RecoveryStatusCache.shared.invalidate(username: req.claim.username) }
        return try await postJsonReturning("/api/recovery", body: body)
    }

    /// LEGACY — there is no live `GET /api/recovery/fetch` on the Worker;
    /// the native cloud-recovery flow uses `fetchWrappedUmk` (the gated
    /// POST) instead. This method survives only for the Mock-only takeover
    /// VMs (RealAccountLogin / WipeRestart), whose live ASAuthorization
    /// wiring is a separate task. Do NOT use it on the live recovery path.
    public func fetchRecoveryEnvelope(credentialId: String) async throws -> RecoveryEnvelope {
        var comps = URLComponents(url: baseUrl.appendingPathComponent("/api/recovery/fetch"), resolvingAgainstBaseURL: false)!
        comps.queryItems = [URLQueryItem(name: "credentialId", value: credentialId)]
        var req = URLRequest(url: comps.url!)
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(RecoveryEnvelope.self, from: data)
    }

    public func recoveryChallenge(username: String) async throws -> RecoveryChallenge {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/recovery/by-username/\(encoded)/challenge"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = Data("{}".utf8)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(RecoveryChallenge.self, from: data)
    }

    public func fetchWrappedUmk(username: String, passkey: RecoveryPasskeyAssertion, totpCode: String?) async throws -> RecoveryFetchResponse {
        // The passkey's assertion (and the admin's code when asked) is the whole gate: `.com` holds
        // nothing derived from the passphrase. `.com`'s refusal codes become the shared sentences.
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/recovery/by-username/\(encoded)/fetch"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        let code = (totpCode ?? "").filter { !$0.isWhitespace }
        req.httpBody = try JSONEncoder().encode(RecoveryGatedFetchBody(issuedAt: issuedAt, passkey: passkey, totpCode: code.isEmpty ? nil : code))
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if !(200..<300).contains(status), let message = RecoveryPasskeyCopy.message(forBody: data) {
            throw ScreensClientError.http(status: status, message: message)
        }
        switch status {
        case 200..<300:
            return try JSONDecoder().decode(RecoveryFetchResponse.self, from: data)
        case 404:
            throw ScreensClientError.http(status: 404, message: String(localized: "no cloud recovery for that username"))
        case 409:
            throw ScreensClientError.http(status: 409, message: RecoveryPasskeyCopy.setUpAgain)
        case 429:
            if RateLimitedRefusal.from(status: status, body: data) != nil {
                throw ScreensClientError.http(status: 429, message: String(data: data, encoding: .utf8) ?? "")
            }
            throw ScreensClientError.http(status: 429, message: String(localized: "too many attempts — wait 15 minutes before retrying"))
        default:
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
    }

    public func registerPushToken(_ req: PushTokenRegisterRequest) async throws -> PushTokenRegisterResponse {
        let body = try JSONEncoder().encode(req)
        return try await postJsonReturning("/api/push/register", body: body)
    }

    public func freeAiToken(_ req: FreeAiSignedRequest) async throws -> FreeAiTokenResponse {
        try await postFreeAi("/api/free-ai/token", req)
    }

    public func inferenceModels() async throws -> InferenceCatalogResponse {
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/inference/models"))
        req.setValue("application/json", forHTTPHeaderField: "accept")
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(InferenceCatalogResponse.self, from: data)
    }

    public func freeAiStatus(_ req: FreeAiSignedRequest) async throws -> FreeAiStatusResponse {
        try await postFreeAi("/api/free-ai/status", req)
    }

    private func postFreeAi<Resp: Decodable>(_ path: String, _ body: FreeAiSignedRequest) async throws -> Resp {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            if let e = FreeAiError.from(status: status, body: data) { throw e }
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    public func revokePushToken(_ req: PushTokenRevokeRequest) async throws {
        let encoded = req.request.tokenId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? req.request.tokenId
        var httpReq = URLRequest(url: baseUrl.appendingPathComponent("/api/push/\(encoded)"))
        httpReq.httpMethod = "DELETE"
        httpReq.setValue("application/json", forHTTPHeaderField: "content-type")
        httpReq.httpBody = try JSONEncoder().encode(req)
        let (data, resp) = try await send(httpReq)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 200 || status == 204 || status == 404 { return }
        let text = String(data: data, encoding: .utf8) ?? ""
        throw ScreensClientError.http(status: status, message: text)
    }

    public func admitDevice(account: String, body: DeviceAdmitRequest) async throws -> DeviceAdmitResponse {
        let encoded = account.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? account
        let payload = try JSONEncoder().encode(body)
        return try await postJsonReturning("/api/users/\(encoded)/devices/admit", body: payload)
    }

    public func mintWatchDelegate(username: String, body: WatchDelegateMintRequest) async throws -> WatchDelegateMintResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let payload = try JSONEncoder().encode(body)
        return try await postJsonReturning("/api/users/\(encoded)/watch-delegates", body: payload)
    }

    public func listWatchDelegates(username: String) async throws -> WatchDelegatesListResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/watch-delegates"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(WatchDelegatesListResponse.self, from: data)
    }

    public func revokeWatchDelegate(username: String, body: WatchDelegateRevokeRequest) async throws {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let payload = try JSONEncoder().encode(body)
        try await postJson("/api/users/\(encoded)/watch-delegates/revoke", body: payload)
    }

    public func getInstallEvents(serial: String, since: Int) async throws -> InstallEventsPollResponse {
        let encoded = serial.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serial
        var comps = URLComponents(url: baseUrl.appendingPathComponent("/api/install-events/\(encoded)"), resolvingAgainstBaseURL: false)!
        comps.queryItems = [URLQueryItem(name: "since", value: String(since))]
        var req = URLRequest(url: comps.url!)
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(InstallEventsPollResponse.self, from: data)
    }

    public func accountDirectory(
        accountId: String,
        authorization: AccountDirectoryAuthorization
    ) async throws -> AccountDirectoryResponse {
        let normalized = accountId.lowercased()
        let encoded = normalized.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? normalized
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/accounts/\(encoded)/directory"))
        req.httpMethod = "GET"
        req.setValue(authorization.deviceId, forHTTPHeaderField: "x-flagship-device-id")
        req.setValue(authorization.signerPubHex, forHTTPHeaderField: "x-flagship-device-pub")
        req.setValue(authorization.requestId, forHTTPHeaderField: "x-flagship-request-id")
        req.setValue(String(authorization.issuedAt), forHTTPHeaderField: "x-flagship-issued-at")
        req.setValue(authorization.signatureHex, forHTTPHeaderField: "x-flagship-signature")
        req.setValue("no-store", forHTTPHeaderField: "cache-control")
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AccountDirectoryResponse.self, from: data)
    }

    public func putAccountProfile(accountId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws {
        try await directoryMutation(
            method: "PUT",
            path: "/api/accounts/\(accountId.lowercased())/profile",
            authorization: authorization,
            body: body
        )
    }

    public func putDeviceSelfProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryProfileWriteRequest) async throws {
        try await directoryMutation(
            method: "PUT",
            path: "/api/accounts/\(accountId.lowercased())/devices/\(deviceId.lowercased())/profile",
            authorization: authorization,
            body: body
        )
    }

    public func putDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, body: DirectoryManagedProfileWriteRequest) async throws {
        try await directoryMutation(
            method: "PUT",
            path: "/api/accounts/\(accountId.lowercased())/devices/\(deviceId.lowercased())/managed-profile",
            authorization: authorization,
            body: body
        )
    }

    public func deleteDeviceManagedProfile(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization, expectedRevision: Int64) async throws {
        try await directoryMutation(
            method: "DELETE",
            path: "/api/accounts/\(accountId.lowercased())/devices/\(deviceId.lowercased())/managed-profile",
            authorization: authorization,
            body: DirectoryDeleteRequest(expectedRevision: expectedRevision)
        )
    }

    public func revokeAccountDevice(accountId: String, deviceId: String, authorization: AccountDirectoryAuthorization) async throws {
        try await directoryMutation(
            method: "DELETE",
            path: "/api/accounts/\(accountId.lowercased())/devices/\(deviceId.lowercased())",
            authorization: authorization,
            body: DirectoryDeleteRequest(expectedRevision: 0)
        )
    }

    public func accountKeyCall(method: String, path: String, authorization: AccountDirectoryAuthorization?, body: Data?) async throws -> (status: Int, data: Data) {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = method
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "content-type")
            req.httpBody = body
        }
        if let authorization {
            req.setValue(authorization.deviceId, forHTTPHeaderField: "x-flagship-device-id")
            req.setValue(authorization.signerPubHex, forHTTPHeaderField: "x-flagship-device-pub")
            req.setValue(authorization.requestId, forHTTPHeaderField: "x-flagship-request-id")
            req.setValue(String(authorization.issuedAt), forHTTPHeaderField: "x-flagship-issued-at")
            req.setValue(authorization.signatureHex, forHTTPHeaderField: "x-flagship-signature")
        }
        req.setValue("no-store", forHTTPHeaderField: "cache-control")
        let (data, response) = try await send(req)
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
    }

    private func directoryMutation<Body: Encodable>(
        method: String,
        path: String,
        authorization: AccountDirectoryAuthorization,
        body: Body
    ) async throws {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.setValue(authorization.deviceId, forHTTPHeaderField: "x-flagship-device-id")
        req.setValue(authorization.signerPubHex, forHTTPHeaderField: "x-flagship-device-pub")
        req.setValue(authorization.requestId, forHTTPHeaderField: "x-flagship-request-id")
        req.setValue(String(authorization.issuedAt), forHTTPHeaderField: "x-flagship-issued-at")
        req.setValue(authorization.signatureHex, forHTTPHeaderField: "x-flagship-signature")
        req.setValue("no-store", forHTTPHeaderField: "cache-control")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await send(req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
    }

    public func hasCloudRecovery(username: String) async throws -> Bool {
        // The .com endpoint is GET /api/recovery/by-username/<u>; 200
        // means an envelope exists, 404 means it doesn't, anything
        // else is a transient failure the caller should surface.
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/recovery/by-username/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 200 { return true }
        if status == 404 { return false }
        let text = String(data: data, encoding: .utf8) ?? ""
        throw ScreensClientError.http(status: status, message: text)
    }

    public func recoveryRecordState(username: String) async throws -> RecoveryRecordState? {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/recovery/by-username/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard status == 200 else { throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "") }
        struct Body: Decodable {
            let credentialId: String
            let wrappedUmkHash: String
            let legacy: Bool?
            let generation: Int?
            let digestHex: String?
            let adminRootDigestHex: String?
            let acmeKeyDigestHex: String?
            let passkeyRequired: Bool?
            let passkeyMissing: Bool?
            let totpRequired: Bool?
        }
        let b = try JSONDecoder().decode(Body.self, from: data)
        return RecoveryRecordState(
            credentialId: b.credentialId, wrappedUmkHash: b.wrappedUmkHash, legacy: b.legacy ?? (b.digestHex == nil),
            generation: b.generation, digestHex: b.digestHex,
            adminRootDigestHex: b.adminRootDigestHex, acmeKeyDigestHex: b.acmeKeyDigestHex,
            passkeyRequired: b.passkeyRequired,
            passkeyMissing: b.passkeyMissing,
            totpRequired: b.totpRequired
        )
    }

    public func recoveryTotpBegin(username: String) async throws -> RecoveryTotpBeginResponse {
        let encoded = username.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        return try await postRecoveryTotp("/api/users/\(encoded)/recovery-totp/begin", body: Data("{}".utf8))
    }

    public func setRecoveryTotp(username: String, body: RecoveryTotpChangeRequest) async throws -> RecoveryTotpChangeResponse {
        let encoded = username.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        defer { RecoveryStatusCache.shared.invalidate(username: username) }
        return try await postRecoveryTotp("/api/users/\(encoded)/recovery-totp", body: try JSONEncoder().encode(body))
    }

    /// The code-check routes: `.com`'s refusal codes become the shared sentences; a rate limit keeps its body.
    private func postRecoveryTotp<Resp: Decodable>(_ path: String, body: Data) async throws -> Resp {
        var req = URLRequest(url: baseUrl.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = body
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            if RateLimitedRefusal.from(status: status, body: data) == nil, let message = RecoveryTotpCopy.message(forBody: data) {
                throw ScreensClientError.http(status: status, message: message)
            }
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    public func pinnedAdminRoot(username: String) async throws -> String? {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/username/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else { throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "") }
        struct Body: Decodable { let adminRootPub: String? }
        return try JSONDecoder().decode(Body.self, from: data).adminRootPub?.lowercased()
    }

    public func registeredIrkPub(username: String) async throws -> String? {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/username/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else { throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "") }
        struct Body: Decodable { let irkPub: String }
        return try JSONDecoder().decode(Body.self, from: data).irkPub.lowercased()
    }

    public func initiateRePair(
        username: String,
        body: RePairInitiateRequest,
        ifMatch: String?
    ) async throws -> RePairInitiateResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/re-pair"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let ifMatch { req.setValue(ifMatch, forHTTPHeaderField: "If-Match") }
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(RePairInitiateResponse.self, from: data)
    }

    public func completeRePair(
        username: String,
        body: RePairCompleteRequest
    ) async throws -> RePairCompleteResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/re-pair/complete"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(RePairCompleteResponse.self, from: data)
    }

    public func objectRePair(username: String, body: RePairObjectRequest) async throws -> RePairObjectOutcome {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/re-pair/object"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return .gone }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return .cancelled
    }

    public func vetoRePair(username: String, body: RePairVetoRequest) async throws {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/re-pair/veto"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
    }

    public func fetchPendingRePair(username: String) async throws -> PendingRePairSnapshot {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/re-pair"))
        req.httpMethod = "GET"
        // An account read since security report F3: the read token goes with it, as on /pods.
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await send($0)
        }
        // 404/405 = an older Worker that doesn't wire the GET; treat it
        // the same as "no pending row" but flag it so the caller hides
        // the banner gracefully (mirrors the webapp's `unavailable`).
        // 401/403 = no read token could be had: the banner hides, as a
        // paused /pods read does.
        if status == 404 || status == 405 || status == 401 || status == 403 {
            return PendingRePairSnapshot(pending: nil, unavailable: true)
        }
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        // The Worker wraps the row as `{ pending: {...} | null }`.
        let body = try JSONDecoder().decode(PendingRePairWireBody.self, from: data)
        return PendingRePairSnapshot(pending: body.pending)
    }

    public func wipeRestart(
        username: String,
        body: WipeRestartRequest,
        ifMatch: String?
    ) async throws -> WipeRestartResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/wipe-restart"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let ifMatch { req.setValue(ifMatch, forHTTPHeaderField: "If-Match") }
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(WipeRestartResponse.self, from: data)
    }

    public func renameApp(
        username: String,
        serviceId: String,
        body: AppRenameRequest
    ) async throws -> AppRenameResponse {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let a = serviceId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serviceId
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/apps/\(a)/rename"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AppRenameResponse.self, from: data)
    }

    public func accountTier(username: String) async throws -> String? {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/plan-attestation"))
        req.httpMethod = "GET"
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await send($0)
        }
        guard (200..<300).contains(status) else { return nil }
        struct Attestation: Decodable { let tier: String? }
        return try? JSONDecoder().decode(Attestation.self, from: data).tier
    }

    public func sendProxyOrderLane(serverDomain: String, _ req: OutboundProxyLaneRequest) async throws {
        let d = serverDomain.lowercased().addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serverDomain
        try await postJson("/api/server/\(d)/proxy-order", body: try JSONEncoder().encode(req))
    }

    public func getAppLinks(
        username: String,
        serviceId: String
    ) async throws -> AppLinksResponse {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let a = serviceId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serviceId
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/apps/\(a)/links"))
        req.httpMethod = "GET"
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await send($0)
        }
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AppLinksResponse.self, from: data)
    }

    public func setCustomDomain(
        username: String,
        serviceId: String,
        body: SetCustomDomainRequest
    ) async throws -> AppLinksResponse {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let a = serviceId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serviceId
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/apps/\(a)/custom-domain"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            // .com returns { "error": "…" } on the synchronous denials
            // (429 rate-limit / 400 apex / 403 sig). Surface .error
            // verbatim so the 429 message is byte-identical to the
            // Mock ("Too soon — try again in Ns.", U+2014); fall back
            // to the raw body if it isn't the {error} shape.
            struct ErrBody: Decodable { let error: String? }
            let decoded = try? JSONDecoder().decode(ErrBody.self, from: data)
            let message = decoded?.error
                ?? String(data: data, encoding: .utf8)
                ?? String(localized: "Couldn't request custom domain.")
            throw ScreensClientError.http(status: status, message: message)
        }
        // 200 = recorded only (the POST returns { recorded:true }, NOT
        // the links). Re-read links so the pending domain surfaces
        // optimistically; .com confirms the CNAME out-of-band.
        return try await getAppLinks(username: username, serviceId: serviceId)
    }

    public func customDomainConnect(username: String, serviceId: String, apex: String) async throws -> DomainConnectLink? {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let a = serviceId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serviceId
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/apps/\(a)/custom-domain/domain-connect"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["apex": apex == "relay" ? "relay" : "forward"])
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 || status == 503 { return nil }
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        return DomainConnectLink.parse(data)
    }

    public func listAuditEvents(username: String, sinceSeq: Int, limit: Int) async throws -> AuditEventListResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var comps = URLComponents(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/audit"), resolvingAgainstBaseURL: false)!
        comps.queryItems = [
            URLQueryItem(name: "since", value: String(max(0, sinceSeq))),
            URLQueryItem(name: "limit", value: String(max(1, min(limit, 50)))),
        ]
        var req = URLRequest(url: comps.url!)
        req.httpMethod = "GET"
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await send($0)
        }
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AuditEventListResponse.self, from: data)
    }

    public func getUsernameRecord(username: String) async throws -> UsernameLookupResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(UsernameLookupResponse.self, from: data)
    }

    public func totpEnrollBegin(
        username: String,
        body: TotpEnrollBeginRequest
    ) async throws -> TotpEnrollBeginResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/totp/enroll-begin"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(TotpEnrollBeginResponse.self, from: data)
    }

    public func totpEnrollConfirm(
        username: String,
        body: TotpEnrollConfirmRequest
    ) async throws -> TotpEnrollConfirmResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/totp/enroll-confirm"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(TotpEnrollConfirmResponse.self, from: data)
    }

    public func totpDisable(
        username: String,
        body: TotpDisableRequest
    ) async throws -> TotpDisableResponse {
        let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(encoded)/totp/disable"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(TotpDisableResponse.self, from: data)
    }

    public func fetchProvisionStatus(serial: String) async throws -> ProvisionStatus? {
        let encoded = serial.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? serial
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/order/\(encoded)/status"))
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        // 404 = no checkpoint has arrived yet ("no status"). A STATE, not
        // an error — map it to nil so the caller renders "waiting for the
        // box to phone home" rather than surfacing a failure.
        if status == 404 { return nil }
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(ProvisionStatus.self, from: data)
    }

    public func listOutstandingOrders(_ req: OutstandingOrdersRequest) async throws -> OutstandingOrdersResponse {
        let encoded = req.request.username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? req.request.username
        let body = try JSONEncoder().encode(req)
        return try await postJsonReturning("/api/users/\(encoded)/outstanding-orders", body: body)
    }

    public func selfDeleteAccount(_ req: AccountSelfDeleteBundleRequest) async throws -> AccountSelfDeleteResponse {
        // `serversSelfDelete` is omitted from the JSON entirely when nil — the
        // §5 bundling invariant means a standalone servers order is never sent.
        let body = try JSONEncoder().encode(req)
        return try await postJsonReturning("/api/account/self-delete", body: body)
    }

    public func postAdminRootRotation(
        username: String,
        body: AdminRootRotationRequest
    ) async throws -> AdminRootRotationResponse {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        let encoded = try JSONEncoder().encode(body)
        return try await postJsonReturning("/api/users/\(u)/admin-root-rotation", body: encoded)
    }
}

// MARK: - Abuse notices (docs/abuse-handling.md §4)

extension LiveFlagshipServerClient {
    public func registerBoxClaimKey(_ req: BoxClaimKeyRequest) async throws {
        try await postJson("/api/box-claim/key", body: try JSONEncoder().encode(req))
    }

    public func postBoxClaimMailbox(mailboxId: String, dir: String, body: String) async throws {
        try await postJson("/api/box-claim/mailbox/\(mailboxId)/\(dir)", body: try JSONEncoder().encode(["body": body]))
    }

    public func readBoxClaimMailbox(mailboxId: String, dir: String, after: Int) async throws -> [BoxClaimMailboxMessage] {
        var c = URLComponents(url: baseUrl.appendingPathComponent("/api/box-claim/mailbox/\(mailboxId)/\(dir)"), resolvingAgainstBaseURL: false)!
        c.queryItems = [URLQueryItem(name: "after", value: String(after))]
        var req = URLRequest(url: c.url!)
        req.httpMethod = "GET"
        let (data, resp) = try await send(req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw ScreensClientError.http(status: status, message: String(data: data, encoding: .utf8) ?? "")
        }
        struct R: Decodable { let messages: [BoxClaimMailboxMessage]? }
        return try JSONDecoder().decode(R.self, from: data).messages ?? []
    }
}

extension LiveFlagshipServerClient {
    public func abuseNotices(username: String) async throws -> AbuseNoticesResponse {
        let u = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? username
        var req = URLRequest(url: baseUrl.appendingPathComponent("/api/users/\(u)/abuse-notices"))
        req.httpMethod = "GET"
        let (data, status) = try await sendAccountRead(req, username: username, tokens: readTokens) {
            try await send($0)
        }
        guard (200..<300).contains(status) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw ScreensClientError.http(status: status, message: text)
        }
        return try JSONDecoder().decode(AbuseNoticesResponse.self, from: data)
    }

    public func markAbuseNoticeDone(_ req: AbuseNoticeDoneRequest) async throws {
        let u = req.request.username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? req.request.username
        let n = req.request.noticeId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? req.request.noticeId
        try await postJson("/api/users/\(u)/abuse-notices/\(n)/done", body: try JSONEncoder().encode(req))
    }
}
