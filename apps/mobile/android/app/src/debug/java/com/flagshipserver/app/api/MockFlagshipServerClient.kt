package com.flagshipserver.app.api

import com.flagshipserver.app.core.AccountReadTokens
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.RecoveryRecordV2
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.JsonHttpTransport
import com.flagshipserver.app.core.RateLimitedException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString

class MockFlagshipServerClient(
    var simulatedLatencyMs: Long = 200,
    var shouldFail: Boolean = false,
    var reservedUsernames: Set<String> = setOf("root", "admin", "flagship", "system", "support"),
    /** Mirror of the Worker's env.TEST_ACCOUNTS map. Mock tests can
     *  populate this to drive the test-account branch of the
     *  availability check; production uses the real Worker which reads
     *  its own off-git secret. */
    var testAccounts: Map<String, TestAccountMeta> = emptyMap(),
    /** Plan A — mirror of the Worker's `demo_users` D1 table. When a
     *  typed username is present here, `usernameAvailable` embeds the
     *  corresponding `demoServer` block. Independent of
     *  [testAccounts] — a username may carry both (legacy reviewer
     *  compat) or just the new block (live demo only). */
    var demoServers: MutableMap<String, DemoServerBlock> = mutableMapOf(),
    /** v2 device-addressing — mirror of the Worker's
     *  `device_capability_grants` D1 table. Keyed by the full
     *  `<u>.<label>` string the user types. When `usernameAvailable`
     *  is called with a key here AND the user-part has a [demoServers]
     *  row, the response carries the `deviceCapability` block + the
     *  `demoServer` block from the user-part row. See
     *  docs/v2-device-addressing-and-real-ticket.md §5.1. */
    /** Canonical provisioning channel — mirror of the Worker's
     *  `provision_status` table, keyed by auth-code SERIAL. When a serial
     *  is present here, [fetchProvisionStatus] returns the record; absent ⇒
     *  null (the Worker's 404 "no record yet"). Tests / previews script a
     *  progression by mutating this map. */
    var provisionStatuses: MutableMap<String, ProvisionStatusRecord> = mutableMapOf(),
) : FlagshipServerClient {
    /** The plan [accountTier] answers (null = unknown). */
    var accountTierAnswer: String? = null
    override suspend fun accountTier(username: String): String? =
        com.flagshipserver.app.core.GymSeams.listsPlan?.let { if (it == "pro") "hobby" else "free" } ?: accountTierAnswer

    /** Orders left on the proxy lane, in order; [proxyLaneStatus] other than 200 refuses them as `.com` would. */
    val proxyLaneOrders = java.util.concurrent.CopyOnWriteArrayList<Pair<String, com.flagshipserver.app.core.BoxProxyWire>>()
    var proxyLaneStatus: Int = 200
    override suspend fun postProxyOrder(serverDomain: String, order: com.flagshipserver.app.core.BoxProxyWire) {
        if (proxyLaneStatus != 200) throw com.flagshipserver.app.core.HttpException(proxyLaneStatus, """{"error":"refused"}""")
        proxyLaneOrders += serverDomain to order
    }

    /** Box keys registered through [registerBoxClaimKey], by AuthCode serial (first one wins, as `.com`). */
    val boxClaimKeys = java.util.concurrent.ConcurrentHashMap<String, BoxClaimKeyRequest>()

    override suspend fun registerBoxClaimKey(req: BoxClaimKeyRequest) {
        val held = boxClaimKeys[req.key.serial]
        if (held != null && held.key.stkPubHex != req.key.stkPubHex) {
            throw com.flagshipserver.app.core.HttpException(409, """{"error":"another box key is already registered for this server","code":"box-key-already-registered"}""")
        }
        boxClaimKeys.putIfAbsent(req.key.serial, req)
    }

    private val recoveryStore = mutableMapOf<String, RecoveryEnvelope>()

    /** Mirror of the Worker's webauthn_recovery row, keyed by lowercased
     *  username — the unit the gated /fetch endpoint reads. Like the Worker
     *  it holds nothing derived from the recovery passphrase. */
    private data class MockRecoveryRecord(
        val credentialId: String,
        val wrappedUmk: String,
        val wrappedAcmeAccountKey: String?,
        val wrappedAdminRoot: String?,
        /** N03 — null = a legacy (v1) row. */
        val signed: com.flagshipserver.app.core.SignedRecoveryRecord? = null,
        val updatedAt: Long,
        /** SEC-REPAIR-001: `.com` holds this passkey's public key and checks it at recovery. */
        val passkey: Boolean = false,
    )
    private val recoveryByUsername = mutableMapOf<String, MockRecoveryRecord>()

    private val _claimedUsernames = mutableMapOf<String, String>()       // username → irkPub
    private val _bootstrappedAccounts = mutableMapOf<String, AccountBootstrapRequest>()
    private val _bootstrapDeviceIds = mutableMapOf<String, MutableList<String>>()
    private val _issuedAuthCodes = mutableMapOf<String, AuthCodeWire>()  // serial → wire
    private val _revokedAuthCodes = mutableSetOf<String>()
    private val _releasedServerNames = mutableListOf<ReleaseServerNameRequest>()
    private val _revokedServers = mutableListOf<ServerRevocationRequest>()
    private val _activeRevocations = mutableMapOf<String, String>()   // fqdn → reason
    private val _unrevokedServers = mutableListOf<UnrevokeServerRequest>()
    private val _registeredRcks = mutableMapOf<String, String>()         // subdomain → rckPubKey
    private val _registeredPushTokens = mutableMapOf<String, PushTokenRegisterRequest.Inner>()
    private var nextPushTokenId = 1
    /** Settable clock so tests can drive TTL/expiry math deterministically. */
    var nowMs: () -> Long = { System.currentTimeMillis() }
    /** Active watch delegates per user (un-revoked only; the list endpoint
     *  shows active-only, one-active-per-user — a mint replaces the prior). */
    val watchDelegatesByUser = mutableMapOf<String, MutableList<WatchDelegateInfo>>()

    val claimedUsernames: Map<String, String> get() = _claimedUsernames
    /** Every device id each username was bootstrapped with, in order — lets a
     *  test see whether a retry re-used the device or minted a second one. */
    val bootstrapDeviceIds: Map<String, List<String>> get() = _bootstrapDeviceIds
    val issuedAuthCodes: Map<String, AuthCodeWire> get() = _issuedAuthCodes
    private val _issuedCommands = mutableMapOf<String, kotlinx.serialization.json.JsonElement>()  // serial → com.server-create
    val issuedCommands: Map<String, kotlinx.serialization.json.JsonElement> get() = _issuedCommands
    private val _registeredRckCommands = mutableMapOf<String, kotlinx.serialization.json.JsonElement>()  // domain → com.rck-register
    val registeredRckCommands: Map<String, kotlinx.serialization.json.JsonElement> get() = _registeredRckCommands
    val revokedAuthCodes: Set<String> get() = _revokedAuthCodes
    val releasedServerNames: List<ReleaseServerNameRequest> get() = _releasedServerNames
    val revokedServers: List<ServerRevocationRequest> get() = _revokedServers
    val unrevokedServers: List<UnrevokeServerRequest> get() = _unrevokedServers
    val registeredRcks: Map<String, String> get() = _registeredRcks
    val registeredPushTokens: Map<String, PushTokenRegisterRequest.Inner> get() = _registeredPushTokens

    /** The gym: a failure every call throws while set (any transport or HTTP error). */
    @Volatile var failure: Throwable? = null

    private suspend fun tick() {
        if (simulatedLatencyMs > 0) kotlinx.coroutines.delay(simulatedLatencyMs)
        failure?.let { throw it }
        if (shouldFail) throw HttpException(503, "simulated failure")
    }

    override suspend fun claimUsername(req: UsernameClaimRequest) {
        tick()
        val u = req.request.username.lowercase()
        val prior = _claimedUsernames[u]
        if (prior != null && prior != req.request.irkPub) throw HttpException(409, "username taken")
        _claimedUsernames[u] = req.request.irkPub
    }

    override suspend fun bootstrapAccount(req: AccountBootstrapRequest): AccountBootstrapResponse {
        tick()
        val username = req.claim.request.username.lowercase()
        // Mirrors the Worker (`D1AccountProvisioningStorage.initialize`): the
        // same IRK + admin root is the proof of ownership, so a retried
        // bootstrap is accepted as "already created"; anyone else gets 409.
        val prior = _bootstrappedAccounts[username]
        if (prior != null) {
            if (!prior.claim.request.irkPub.equals(req.claim.request.irkPub, ignoreCase = true) ||
                !prior.adminRootPub.equals(req.adminRootPub, ignoreCase = true)
            ) throw HttpException(409, "username unavailable")
            _bootstrapDeviceIds.getOrPut(username) { mutableListOf() } += req.device.deviceId
            return AccountBootstrapResponse(true, username, username, req.device.deviceId, false)
        }
        _bootstrappedAccounts[username] = req
        _bootstrapDeviceIds[username] = mutableListOf(req.device.deviceId)
        _claimedUsernames[username] = req.claim.request.irkPub
        return AccountBootstrapResponse(true, username, username, req.device.deviceId, true)
    }

    override suspend fun selfDeleteAccount(req: AccountSelfDeleteBundleRequest) {
        tick()
        // Mirrors `.com`'s last-device check (accountDeletion.ts): the caller is
        // one live device of the account's directory; any further one blocks the
        // delete with the same 403 body. No directory seeded = a single device.
        val user = req.accountSelfDelete.request.username.lowercase()
        val others = (accountDirectories[user]?.devices?.count { it.revokedAt == null } ?: 1) - 1
        if (others > 0) {
            throw HttpException(
                403,
                """{"error":"Another device is still on this account. Remove it in Settings, Trusted devices, then delete the account.","code":"other-devices-remain","otherDevices":$others}""",
            )
        }
        // Mock: hard-delete frees the name (mirrors .com dropping the row).
        _claimedUsernames.remove(req.accountSelfDelete.request.username.lowercase())
    }

    override suspend fun issueAuthCode(req: AuthCodeIssueRequest): kotlinx.serialization.json.JsonObject? {
        tick()
        _issuedAuthCodes[req.code.serial] = req.code
        req.command?.let { _issuedCommands[req.code.serial] = it }
        return null
    }

    override suspend fun registerRck(req: RckRegisterRequest) {
        tick()
        val domain = req.request?.subdomain ?: req.subdomain ?: error("no subdomain")
        _registeredRcks[domain] = req.request?.rckPubKey ?: (req.command?.let { rckPubOf(it) } ?: "")
        req.command?.let { _registeredRckCommands[domain] = it }
    }

    private fun rckPubOf(command: kotlinx.serialization.json.JsonElement): String? =
        (((command as? kotlinx.serialization.json.JsonObject)?.get("payload") as? kotlinx.serialization.json.JsonObject)?.get("rckPub") as? kotlinx.serialization.json.JsonPrimitive)?.content

    override suspend fun revokeAuthCode(req: AuthCodeRevokeRequest) {
        tick()
        _revokedAuthCodes += req.request.serial
    }

    /** The gym's rate limiter (GymSeams.rateLimited): `.com`'s 429 body. */
    private fun rateLimit(endpoint: String) {
        if (endpoint !in com.flagshipserver.app.core.GymSeams.rateLimited) return
        val body = """{"error":"rate-limited","endpoint":"$endpoint","limit":"ip","retryAfterSec":720,"message":"Too many tries from your network. Try again in about 12 minutes."}"""
        throw com.flagshipserver.app.core.RateLimitedException.parse(429, body)!!
    }

    /** The gym's admin-pinned `.com`: a sensitive order the IRK signed is a 403. */
    private fun requireAdmin(what: String, bytes: ByteArray, sig: String) {
        try {
            MockSignatures.requireAdmin(what, bytes, sig)
        } catch (e: ScreensError.Http) {
            throw HttpException(403, e.body)
        }
    }

    override suspend fun releaseServerName(req: ReleaseServerNameRequest) {
        tick()
        requireAdmin(
            "release-name",
            com.flagshipserver.app.core.ReleaseServerName.canonicalBytes(req.request.username, req.request.serverDomain, req.request.issuedAt),
            req.signature,
        )
        _releasedServerNames += req
    }

    override suspend fun revokeServer(req: ServerRevocationRequest) {
        tick()
        val r = req.request
        requireAdmin(
            "revoke",
            com.flagshipserver.app.core.ServerRevocationClaim.canonicalBytes(r.userId, r.revokedServerId, r.reason, r.issuedAt),
            req.signature,
        )
        _revokedServers += req
        _activeRevocations[req.request.revokedServerId.lowercase()] = req.request.reason
    }

    /** Mirrors the Worker's handleUnrevokeServer: a live server is a 200
     *  noop, a released (deleted) one can't be restored. */
    override suspend fun unrevokeServer(req: UnrevokeServerRequest): UnrevokeServerResponse {
        tick()
        val domain = req.request.serverDomain.lowercase()
        if (_releasedServerNames.any { it.request.serverDomain.lowercase() == domain }) {
            throw HttpException(409, """{"error":"this server was deleted, transferred or retired and can't be restored"}""")
        }
        requireAdmin(
            "unrevoke",
            com.flagshipserver.app.core.ServerUnrevocation.canonicalBytes(req.request.username, req.request.serverDomain, req.request.issuedAt),
            req.signature,
        )
        _activeRevocations.remove(domain) ?: return UnrevokeServerResponse(ok = true, alreadyActive = true)
        _unrevokedServers += req
        return UnrevokeServerResponse(ok = true, unrevokedAt = nowMs(), dnsRepublished = 0)
    }

    /** Mock suggestion — a fresh random `<adjective>-<noun>` each call, fixed
     *  2 s cooldown, never throttled (offline/dev convenience; no DNS). */
    override suspend fun suggestUsername(deviceKey: String): UsernameSuggestion {
        tick()
        val adj = listOf("happy", "brave", "calm", "clever", "lucky", "swift", "sunny", "witty", "golden", "jolly").random()
        val noun = listOf("otter", "panda", "fox", "heron", "robin", "finch", "badger", "beaver", "gecko", "comet").random()
        return UsernameSuggestion(name = "$adj-$noun", retryAfterMs = 2000, throttled = false)
    }

    override suspend fun usernameAvailable(username: String): UsernameAvailabilityResponse {
        tick()
        val lower = username.lowercase()
        // Plan A — every return branch folds in the demoServer block
        // when present. Independent of testAccount / claim branches;
        // the Worker behaves the same way.
        val demoBlock = demoServers[lower]
        // Test-account match precedes every other rule so a typed
        // value that looks "invalid" by length / regex (e.g. has
        // hyphens) still surfaces the testAccount block when the
        // Worker has it on the secret list.
        testAccounts[lower]?.let {
            return UsernameAvailabilityResponse(
                username = lower,
                available = false,
                reason = "test account",
                testAccount = it,
                demoServer = demoBlock,
            )
        }
        // Mirrors the Worker's username format (docs/voici-namespace-spec.md D12): 3–30 lowercase chars,
        // interior single dashes OK, no leading/trailing dash, and no `--` (the
        // `<slug>--<creator>` delimiter — docs/service-addressing-double-dash.md).
        if (lower.length < 3 || lower.length > 30) {
            return UsernameAvailabilityResponse(lower, false, "Must be 3–30 chars.", demoServer = demoBlock)
        }
        if (lower in reservedUsernames) {
            return UsernameAvailabilityResponse(lower, false, "Reserved.", demoServer = demoBlock)
        }
        if (!lower.matches(Regex("^[a-z0-9][a-z0-9-]*[a-z0-9]$")) || lower.contains("--")) {
            return UsernameAvailabilityResponse(lower, false, "Letters, digits, and interior dashes only (no double dash).", demoServer = demoBlock)
        }
        val prior = _claimedUsernames[lower]
        if (prior != null && prior != "_self") {
            return UsernameAvailabilityResponse(lower, false, "Already claimed.", demoServer = demoBlock)
        }
        return UsernameAvailabilityResponse(lower, true, null, demoServer = demoBlock)
    }

    override suspend fun fetchProvisionStatus(serial: String): ProvisionStatusRecord? {
        tick()
        // Absent serial mirrors the Worker's 404 "no record yet" → null.
        return provisionStatuses[serial]
    }

    override suspend fun registerRecoveryEnvelope(req: RecoveryEnvelopeRequest): RecoveryEnvelopeResponse {
        tick()
        val claim = req.claim
        val key = claim.username.lowercase()
        val prior = recoveryByUsername[key]
        // Mirror the Worker's chain rule: the record names the stored digest and the next
        // generation; each escrow is keep (must match what is held) / replace / remove / none.
        val held = if (prior == null) "genesis" else prior.signed?.digestHex ?: "legacy"
        if (claim.priorDigestHex != held) throw HttpException(409, "the stored recovery record changed since this was signed; refresh and retry")
        if (claim.generation != (prior?.signed?.generation ?: 0) + 1) throw HttpException(409, "the record generation is not the next one")
        if (RecoveryRecordV2.sha256HexOfBase64(req.wrappedUmk) != claim.wrappedUmkDigestHex) {
            throw HttpException(403, "the wrapped UMK is not the one that was signed")
        }
        fun resolve(c: com.flagshipserver.app.core.RecoveryEscrowChange, sent: String?, heldB64: String?): String? = when (c.change) {
            "replace" -> {
                if (sent == null || RecoveryRecordV2.sha256HexOfBase64(sent) != c.digestHex) throw HttpException(403, "an escrow is not the one that was signed")
                sent
            }
            "keep" -> {
                if (heldB64 == null || RecoveryRecordV2.sha256HexOfBase64(heldB64) != c.digestHex || sent != null) {
                    throw HttpException(409, "the signed escrow state does not match what is stored")
                }
                heldB64
            }
            "remove" -> {
                if (heldB64 == null || sent != null) throw HttpException(409, "there is no such escrow to remove")
                null
            }
            "none" -> {
                if (heldB64 != null || sent != null) throw HttpException(409, "the signed escrow state does not match what is stored")
                null
            }
            else -> throw HttpException(400, "unknown escrow change")
        }
        // Every record names its recovery passkey (0.5): a new attestation, or the same credential `.com` holds the key of.
        val keepsPasskey = prior?.passkey == true && prior.credentialId == claim.credentialIdHex
        if (req.passkeyAttestationObject == null && !keepsPasskey) {
            throw HttpException(400, """{"error":"Cloud recovery needs a passkey. Set it up again from the newest version of Flagship.","code":"passkey-attestation-required"}""")
        }
        val adminRoot = resolve(claim.adminRoot, req.wrappedAdminRoot, prior?.wrappedAdminRoot)
        val acme = resolve(claim.acmeKey, req.wrappedAcmeAccountKey, prior?.wrappedAcmeAccountKey)
        recoveryStore[claim.credentialIdHex] = RecoveryEnvelope(
            credentialId = claim.credentialIdHex,
            wrappedUmk = req.wrappedUmk,
            wrappedAcmeAccountKey = acme,
            wrappedAdminRoot = adminRoot,
        )
        if (req.passkeyAttestationObject != null) {
            val att = runCatching { com.flagshipserver.app.core.RecoveryPasskey.decode(req.passkeyAttestationObject) }.getOrNull()
            if (att == null || att.isEmpty()) throw HttpException(400, "passkeyAttestationObject must be base64")
            recoveryAttestations += req.passkeyAttestationObject
        }
        recoveryByUsername[key] = MockRecoveryRecord(
            passkey = req.passkeyAttestationObject != null || keepsPasskey,
            credentialId = claim.credentialIdHex,
            wrappedUmk = req.wrappedUmk,
            wrappedAcmeAccountKey = acme,
            wrappedAdminRoot = adminRoot,
            signed = com.flagshipserver.app.core.SignedRecoveryRecord(claim, req.signature, claim.digestHex(), claim.generation),
            updatedAt = nowMs(),
        )
        return RecoveryEnvelopeResponse(ok = true)
    }

    override suspend fun recoveryRecordState(username: String): com.flagshipserver.app.core.RecoveryRecordState? {
        tick()
        val row = recoveryByUsername[username.lowercase()] ?: return null
        return com.flagshipserver.app.core.RecoveryRecordState(
            credentialId = row.credentialId,
            wrappedUmkHash = RecoveryRecordV2.sha256HexOfBase64(row.wrappedUmk) ?: "",
            legacy = row.signed == null,
            generation = row.signed?.generation,
            digestHex = row.signed?.digestHex,
            adminRootDigestHex = row.wrappedAdminRoot?.let { RecoveryRecordV2.sha256HexOfBase64(it) },
            acmeKeyDigestHex = row.wrappedAcmeAccountKey?.let { RecoveryRecordV2.sha256HexOfBase64(it) },
            passkeyRequired = true,
            passkeyMissing = !row.passkey,
            totpRequired = recoveryTotpSecrets.containsKey(username.lowercase()),
        )
    }

    /** Every passkey attestation an enrolment sent, in order. */
    val recoveryAttestations = mutableListOf<String>()

    /** Challenges handed out and not yet spent; every passkey fetch, in order. */
    private val openChallenges = mutableSetOf<String>()
    val passkeyFetches = mutableListOf<kotlinx.serialization.json.JsonObject>()

    /** Gym: `.com` without the recovery secret (503 passkey-unavailable). */
    var recoveryChallengeUnavailable = false

    override suspend fun recoveryChallenge(username: String): RecoveryChallenge {
        tick()
        if (recoveryChallengeUnavailable) throw HttpException(503, """{"error":"passkey recovery is not configured","code":"passkey-unavailable"}""")
        val c = com.flagshipserver.app.core.RecoveryPasskey.base64url(ByteArray(48).also { java.security.SecureRandom().nextBytes(it) })
        openChallenges += c
        return RecoveryChallenge(c, nowMs() + 300_000)
    }

    /** Gym: a record made before the passkey check (no passkey key held): it can never be downloaded. */
    fun seedLegacyRecovery(username: String, @Suppress("UNUSED_PARAMETER") passphrase: String = "", credentialId: String = "0102030405060708090a0b0c0d0e0f10") {
        val wrapped = java.util.Base64.getEncoder().encodeToString(ByteArray(60) { 7 })
        recoveryStore[credentialId] = RecoveryEnvelope(credentialId = credentialId, wrappedUmk = wrapped)
        recoveryByUsername[username.lowercase()] = MockRecoveryRecord(
            credentialId = credentialId,
            wrappedUmk = wrapped,
            wrappedAcmeAccountKey = null,
            wrappedAdminRoot = null,
            signed = null,
            updatedAt = nowMs(),
        )
    }

    // ---- The admin's code check on the recovery download (recovery-totp) ----

    /** Accounts whose download asks for a code: username → the base32 secret turned on. */
    val recoveryTotpSecrets = mutableMapOf<String, String>()
    /** The one code the mock's "authenticator" shows for any secret. */
    var validRecoveryTotpCode = "123456"
    /** Every change request the app sent, in order. */
    val recoveryTotpChanges = mutableListOf<RecoveryTotpChangeRequest>()
    /** Every code a recovery fetch carried (null = none), in order. */
    val recoveryFetchCodes = mutableListOf<String?>()
    /** Test hook: refuse changes as a non-admin device. */
    var recoveryTotpAdminOnly = false

    override suspend fun recoveryTotpBegin(username: String): RecoveryTotpBeginResponse {
        tick()
        val secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        return RecoveryTotpBeginResponse(
            secret = secret,
            otpauthUrl = "otpauth://totp/Flagship:${username.lowercase()}?secret=$secret&issuer=Flagship",
            qrPngBase64 = "",
            issuer = "Flagship",
            pending = "mock-pending|${username.lowercase()}|$secret",
            expiresAt = nowMs() + 3_600_000,
        )
    }

    override suspend fun setRecoveryTotp(username: String, req: RecoveryTotpChangeRequest): RecoveryTotpChangeResponse {
        tick()
        recoveryTotpChanges += req
        val u = username.lowercase()
        if (req.change.username.lowercase() != u) throw HttpException(403, """{"error":"username / url mismatch","code":"username-mismatch"}""")
        runCatching { req.change.canonicalBytes() }.getOrElse { throw HttpException(400, """{"error":"malformed change","code":"malformed"}""") }
        if (!Regex("^[0-9a-f]{128}$").matches(req.signature)) throw HttpException(400, """{"error":"malformed change","code":"malformed"}""")
        if (recoveryTotpAdminOnly) {
            throw HttpException(403, """{"error":"Only an admin device of this account can change the code check on cloud recovery.","code":"recovery-totp-admin-only"}""")
        }
        if (req.change.enabled) {
            val parts = req.pending?.split("|")
            if (parts == null || parts.size != 3 || parts[0] != "mock-pending" || parts[1] != u) {
                throw HttpException(409, """{"error":"set-up expired; start again","code":"recovery-totp-pending-expired"}""")
            }
            val secret = parts[2]
            if (com.flagshipserver.app.core.RecoveryTotpChange.secretDigestHex(secret) != req.change.secretDigestHex) {
                throw HttpException(403, """{"error":"the change names another secret","code":"recovery-totp-secret-mismatch"}""")
            }
            if (req.code != validRecoveryTotpCode) {
                throw HttpException(401, """{"error":"that code isn't right","code":"invalid-totp-code"}""")
            }
            recoveryTotpSecrets[u] = secret
        } else {
            recoveryTotpSecrets.remove(u)
        }
        return RecoveryTotpChangeResponse(ok = true, totpRequired = req.change.enabled)
    }

    /** Test hook — the admin root `.com` would report as pinned, per account. */
    val pinnedAdminRoots = mutableMapOf<String, String>()

    override suspend fun pinnedAdminRoot(username: String): String? = pinnedAdminRoots[username.lowercase()]

    override suspend fun fetchRecoveryEnvelope(credentialId: String): RecoveryEnvelope {
        tick()
        return recoveryStore[credentialId] ?: throw HttpException(404, "no envelope")
    }

    override suspend fun fetchRecovery(
        username: String,
        issuedAt: Long,
        passkey: kotlinx.serialization.json.JsonObject,
        totpCode: String?,
    ): GatedRecoveryEnvelope {
        tick()
        val u = username.lowercase()
        val rec = recoveryByUsername[u]
            ?: throw HttpException(404, "no recovery record")
        passkeyFetches += passkey
        recoveryFetchCodes += totpCode
        // Mirrors handleGatedRecoveryFetch: a record without the passkey's key is never released.
        if (!rec.passkey) {
            throw HttpException(409, """{"error":"This cloud recovery was set up before the passkey check and can't be used.","code":"recovery-set-up-again"}""")
        }
        // An assertion over a live challenge, from the credential the record names.
        val challenge = (passkey["challenge"] as? kotlinx.serialization.json.JsonPrimitive)?.content
        if (challenge == null || challenge !in openChallenges) {
            throw HttpException(403, """{"error":"the passkey challenge expired; try again","code":"passkey-challenge"}""")
        }
        val credB64 = ((passkey["assertion"] as? kotlinx.serialization.json.JsonObject)?.get("credentialId") as? kotlinx.serialization.json.JsonPrimitive)?.content
        val credHex = credB64?.let { runCatching { HexUtil.encode(com.flagshipserver.app.core.RecoveryPasskey.decode(it)) }.getOrNull() }
        if (credHex == null || !credHex.equals(rec.credentialId, ignoreCase = true)) {
            throw HttpException(403, """{"error":"the assertion is for another passkey","code":"passkey-invalid"}""")
        }
        // The admin's code check, before the challenge is spent (a mistyped code costs a retry, not another sheet).
        val totpOn = recoveryTotpSecrets.containsKey(u)
        if (totpOn) {
            val code = totpCode?.filterNot { it.isWhitespace() }.orEmpty()
            if (!Regex("^[0-9]{6}$").matches(code)) {
                throw HttpException(403, """{"error":"this account's recovery asks for a code from your authenticator app","code":"recovery-totp-required"}""")
            }
            if (code != validRecoveryTotpCode) {
                throw HttpException(403, """{"error":"that code isn't right; check the time on your phone and try again","code":"recovery-totp-invalid"}""")
            }
        }
        if (!openChallenges.remove(challenge)) {
            throw HttpException(403, """{"error":"that passkey answer was already used; try again","code":"passkey-challenge"}""")
        }
        // The gate was just cleared, so attest it — the Worker does the
        // same, and the follow-on re-pair initiate requires it.
        val proofToken = "rp1.mock.$u.${RecoveryRecordV2.sha256HexOfBase64(rec.wrappedUmk)}"
        gatedProofsMinted += u
        return GatedRecoveryEnvelope(
            username = u,
            credentialId = rec.credentialId,
            wrappedUmk = rec.wrappedUmk,
            wrappedAcmeAccountKey = rec.wrappedAcmeAccountKey,
            wrappedAdminRoot = rec.wrappedAdminRoot,
            updatedAt = rec.updatedAt,
            recoveryProof = RecoveryProofToken(token = proofToken),
            signed = rec.signed,
            legacy = if (rec.signed == null) true else null,
            passkeyChecked = true,
            totpChecked = if (totpOn) true else null,
        )
    }

    /** Usernames the Mock has minted a recovery proof for. The re-pair
     *  gate accepts a token only for one of these, mirroring that the
     *  Worker's proof is MAC-bound to the account it was minted for. */
    val gatedProofsMinted = mutableSetOf<String>()

    override suspend fun registerPushToken(req: PushTokenRegisterRequest): PushTokenRegisterResponse {
        tick()
        if (req.request.providerToken.isBlank()) throw HttpException(400, "providerToken required")
        val id = "tok_%06d".format(nextPushTokenId++)
        _registeredPushTokens[id] = req.request
        return PushTokenRegisterResponse(ok = true, tokenId = id)
    }

    override suspend fun revokePushToken(req: PushTokenRevokeRequest) {
        tick()
        _registeredPushTokens.remove(req.request.tokenId)
    }

    /** Scripted devices listing per username for tests + dev mode. */
    var accountDirectories: Map<String, AccountDirectoryResponse> = emptyMap()

    /** Scripted audit log per username — tests configure to drive
     *  Activity feed renders without hitting the Worker. The default
     *  seed gives the demo username "bright-maple" a handful of plausible
     *  recent events so the P5 audit-log screen + the Activity feed
     *  both have something to render in dev/preview without any setup.
     *  Tests that need a clean state simply reassign the whole map. */
    var auditEventsByUser: Map<String, List<AuditEvent>> = run {
        val now = System.currentTimeMillis()
        val hour = 3_600_000L
        mapOf(
            "bright-maple" to listOf(
                AuditEvent(
                    seq = 4, eventKind = "device-added",
                    detail = "A device joined the account",
                    devicePrefix = "f9e8d7c6",
                    postedAt = now - 2 * hour,
                ),
                AuditEvent(
                    seq = 3, eventKind = "device-replaced",
                    detail = "Rotated identity key from a new device",
                    devicePrefix = "a1b2c3d4",
                    postedAt = now - 26 * hour,
                ),
                AuditEvent(
                    seq = 2, eventKind = "recovery-set-up",
                    detail = "Enrolled cloud recovery passkey",
                    devicePrefix = "a1b2c3d4",
                    postedAt = now - 5 * 24 * hour,
                ),
                AuditEvent(
                    seq = 1, eventKind = "device-disconnected",
                    detail = "A device left the account",
                    devicePrefix = "deadbeef",
                    postedAt = now - 30 * 24 * hour,
                ),
            ),
        )
    }

    /** Scripted recovery enrollment per username. Drives the C9 Home
     *  nudge in tests. Unconfigured users default to `false` — the
     *  "fresh install, no envelope yet" baseline. */
    var cloudRecoveryByUser: Map<String, Boolean> = emptyMap()

    override suspend fun hasCloudRecovery(username: String): Boolean {
        tick()
        return cloudRecoveryByUser[username.lowercase()] ?: false
    }

    /** Drives initiate outcomes in tests. */
    sealed interface RePairBehavior {
        data object Ok : RePairBehavior
        data class StaleEtag(val currentEtag: String) : RePairBehavior
        data object AlreadyPending : RePairBehavior
    }
    var rePairBehavior: RePairBehavior = RePairBehavior.Ok
    var lastRePairInitiate: Triple<String, RePairInitiateRequest, String?>? = null
        private set

    override suspend fun initiateRePair(
        username: String,
        body: RePairInitiateRequest,
        ifMatch: String?,
    ): RePairInitiateResponse {
        tick()
        lastRePairInitiate = Triple(username, body, ifMatch)
        // Mirror the Worker's credential gate (byte-matching error
        // strings). Recovery is credential-only: the envelope's own
        // signature is by the key being installed and `oldIrkPub` is
        // public, so one of three proofs is required —
        //   - `oldIrkSignature` (the account's registered key): always
        //     acceptable, the key-file / signed-in-device route;
        //   - `totpProof`: MANDATORY on multi, also accepted on single
        //     when a code credential is enrolled;
        //   - `recoveryProof`: single accounts with cloud recovery.
        // Nothing presented and nothing enrolled ⇒ 409 no-credential.
        val u = username.lowercase()
        // Worker (rePair.ts): the body's oldIrkPub must be the registered key.
        _claimedUsernames[u]?.takeIf { it.length == 64 }?.let { registered ->
            if (!registered.equals(body.request.oldIrkPub, ignoreCase = true)) {
                throw HttpException(403, """{"error":"oldIrkPub does not match the current registered IRK"}""")
            }
        }
        val isMulti = accountTypeByUser[u] == "multi"
        val registeredKeyProven = !body.oldIrkSignature.isNullOrEmpty()
        val codeEnrolled =
            totpEnrolledAtByUser[u] != null || !recoveryCodesByUser[u].isNullOrEmpty()
        // A recovery record WITH the passkey's key is the single-device
        // credential (a row from before the passkey check can authorize
        // nothing — the Worker refuses its fetch too). `cloudRecoveryByUser` is the
        // older scripted flag; honour both.
        val cloudEnrolled = !isMulti &&
            ((cloudRecoveryByUser[u] ?: false) || recoveryByUsername[u]?.passkey == true)
        val proof = body.totpProof
        // The Mock can't verify a code (it holds no secret), so a
        // structurally-valid one counts — the real verification lives in
        // the control-plane tests. What the Mock DOES mirror faithfully
        // is the gate itself: something must be presented.
        val codeOk = proof != null &&
            proof.code.isNotEmpty() &&
            (proof.method == "totp" || proof.method == "recovery")
        val cloudOk = cloudEnrolled &&
            !body.recoveryProof?.token.isNullOrEmpty() &&
            (u in gatedProofsMinted || (cloudRecoveryByUser[u] ?: false))
        if (!registeredKeyProven && !codeOk && !(!isMulti && cloudOk)) {
            when {
                isMulti -> throw HttpException(
                    401, "totpProof required for multi-device recovery",
                )
                codeEnrolled -> throw HttpException(
                    401,
                    "totpProof required for single-device recovery (a second factor is enrolled)",
                )
                cloudEnrolled -> throw HttpException(
                    401,
                    "recoveryProof required: complete the cloud-recovery passphrase step, then retry",
                )
                else -> throw HttpException(
                    409,
                    "this account has no recovery credential enrolled; recovery is credential-only",
                )
            }
        }
        return when (val b = rePairBehavior) {
            is RePairBehavior.StaleEtag ->
                throw IllegalStateException("412 currentEtag=${b.currentEtag}")
            RePairBehavior.AlreadyPending ->
                throw IllegalStateException("409 already-pending")
            RePairBehavior.Ok -> RePairInitiateResponse(
                ok = true,
                completesAt = System.currentTimeMillis() + 24L * 3600 * 1000,
                graceMs = 24L * 3600 * 1000,
            )
        }
    }

    /** Records the last finalization body so tests can assert the
     *  envelope was signed (the Worker 401s an unsigned call). */
    var lastRePairComplete: Pair<String, RePairCompleteRequest>? = null
        private set

    override suspend fun completeRePair(
        username: String,
        body: RePairCompleteRequest,
    ): RePairCompleteResponse {
        tick()
        lastRePairComplete = username to body
        if (body.signature.isEmpty() || body.request.newIrkPub.isEmpty()) {
            throw HttpException(
                401,
                "a RePairComplete envelope signed by the new IRK is required",
            )
        }
        return RePairCompleteResponse(
            ok = true,
            newIrkPub = body.request.newIrkPub,
            swappedAt = System.currentTimeMillis(),
        )
    }

    /** M4 — scripted pending re-pair snapshot per username. Tests set
     *  this to drive the Trusted-devices banner. Unconfigured users
     *  default to `{ pending = null }`. Flip `pendingRePairUnavailable`
     *  to model an older Worker (404). */
    var pendingRePairByUser: Map<String, PendingRePair> = emptyMap()
    var pendingRePairUnavailable: Boolean = false

    var lastRePairVeto: Pair<String, RePairVetoRequest>? = null
    var rePairVetoError: Throwable? = null

    override suspend fun vetoRePair(username: String, body: RePairVetoRequest) {
        tick()
        lastRePairVeto = username to body
        rePairVetoError?.let { throw it }
        pendingRePairByUser[username.lowercase()]?.let { p ->
            pendingRePairByUser = pendingRePairByUser + (username.lowercase() to p.copy(objectedAt = body.request.issuedAt, vetoedBy = body.request.vetoerPub))
        }
    }

    var lastRePairObject: Pair<String, RePairObjectRequest>? = null
        private set

    /** Mirrors `.com`'s handleObjectRePair: 404 with no row, 409 when the body names another new key, 403 on a
     *  signature that isn't the new key's; otherwise the row is marked objected (it can never complete). */
    override suspend fun objectRePair(username: String, body: RePairObjectRequest): RePairObjectOutcome {
        tick()
        lastRePairObject = username to body
        val u = username.lowercase()
        if (body.request.username.lowercase() != u) throw HttpException(403, "username / url mismatch")
        val pending = pendingRePairByUser[u] ?: return RePairObjectOutcome.GONE
        if (!pending.newIrkPub.equals(body.request.newIrkPub, ignoreCase = true)) {
            throw HttpException(409, "newIrkPub does not match the pending re-pair")
        }
        val bytes = com.flagshipserver.app.core.KeyfileSignIn.objectBytes(body.request.username, body.request.newIrkPub, body.request.issuedAt)
        val ok = runCatching {
            com.google.crypto.tink.subtle.Ed25519Verify(HexUtil.decode(body.request.newIrkPub)!!).verify(HexUtil.decode(body.signature)!!, bytes)
        }.isSuccess
        if (!ok) throw HttpException(403, "bad signature")
        if (pending.objectedAt != null) throw HttpException(409, "already objected")
        pendingRePairByUser = pendingRePairByUser + (u to pending.copy(objectedAt = body.request.issuedAt))
        return RePairObjectOutcome.CANCELLED
    }

    /** The admin root `.com` serves per account (`GET /api/username/:u`); tests set it. */
    var accountAdminRootPubByUser: Map<String, String> = emptyMap()

    override suspend fun accountKeyState(username: String): AccountKeyStateRecord {
        tick()
        val u = username.lowercase()
        val irk = _claimedUsernames[u] ?: throw HttpException(404, "not found")
        return AccountKeyStateRecord(irkPubHex = irk.lowercase(), adminRootPubHex = accountAdminRootPubByUser[u]?.lowercase(), keyEpoch = 0L)
    }

    override suspend fun fetchPendingRePair(username: String): PendingRePairSnapshot {
        tick()
        if (pendingRePairUnavailable) {
            return PendingRePairSnapshot(pending = null, unavailable = true)
        }
        return PendingRePairSnapshot(pending = pendingRePairByUser[username.lowercase()])
    }

    sealed interface WipeRestartBehavior {
        data object Ok : WipeRestartBehavior
        data object RateLimited : WipeRestartBehavior
        data class StaleEtag(val currentEtag: String) : WipeRestartBehavior
        data object ConcurrentRotation : WipeRestartBehavior
    }
    var wipeRestartBehavior: WipeRestartBehavior = WipeRestartBehavior.Ok
    var lastWipeRestart: Triple<String, WipeRestartRequest, String?>? = null
        private set

    /** V3 — scripted Replace outcomes for tests. */
    sealed interface AppRenameBehavior {
        data object Ok : AppRenameBehavior
        data object Collision : AppRenameBehavior
        data object StaleSignature : AppRenameBehavior
    }
    var appRenameBehavior: AppRenameBehavior = AppRenameBehavior.Ok
    var lastAppRename: Triple<String, String, AppRenameRequest>? = null
        private set
    /** Mock-side alias cache; getAppLinks reads it, renameApp writes
     *  to it so test fixtures stay self-consistent across calls. */
    var appAliasByUser: MutableMap<String, MutableMap<String, Pair<String, String>>> = mutableMapOf()
    /** #79A — bound external domains, keyed [user][appId]. A Replace
     *  never clears this — deliberately separate from aliases. */
    var customDomainByUser: MutableMap<String, MutableMap<String, String>> = mutableMapOf()
    /** Store screenshots: a fixed voi.ci link per service (serviceId to code or custom name) instead of [MOCK_SHORT_CODE]. */
    var storeShortCodes: Map<String, String> = emptyMap()
    /** Server-side rate-limit mirror: [user][appId] → last-change ms. */
    var customDomainLastChangedByUser: MutableMap<String, MutableMap<String, Long>> = mutableMapOf()
    /** Min ms between custom-domain changes (server-enforced; the
     *  client mirrors a UX cooldown). 300s, same as .com + iOS. */
    var customDomainMinIntervalMs: Long = 300_000
    /** Demo only: how long after a request the Mock pretends .com
     *  finished the out-of-band CNAME verify (a real server pushes
     *  the outcome; the Mock just flips confirmed after this). */
    var customDomainConfirmDelayMs: Long = 6_000

    override suspend fun renameApp(
        username: String,
        serviceId: String,
        body: AppRenameRequest,
    ): AppRenameResponse {
        tick()
        lastAppRename = Triple(username, serviceId, body)
        return when (appRenameBehavior) {
            AppRenameBehavior.Collision -> throw IllegalStateException("409 label collision")
            AppRenameBehavior.StaleSignature -> throw IllegalStateException("403 bad signature")
            AppRenameBehavior.Ok -> {
                val newLabel = body.request.newDisplayLabel
                val canonical = "https://${Endpoints.serverFqdn(newLabel, username.lowercase())}"
                appAliasByUser.getOrPut(username.lowercase()) { mutableMapOf() }[serviceId] = newLabel to canonical
                AppRenameResponse(
                    ok = true,
                    displayLabel = newLabel,
                    canonicalUrl = canonical,
                    shortUrl = "https://voi.ci/$MOCK_SHORT_CODE",
                    shortCode = MOCK_SHORT_CODE,
                    unchanged = false,
                )
            }
        }
    }

    override suspend fun getAppLinks(
        username: String,
        serviceId: String,
    ): AppLinksResponse {
        tick()
        val alias = appAliasByUser[username.lowercase()]?.get(serviceId)
        // Mirrors @flagship/protocol deriveUrlFragment: serviceId is
        // `<creator>--<slug>` (the `--` delimiter splits — both halves may
        // carry single dashes; docs/service-addressing-double-dash.md).
        // Fragment is CONDITIONAL: `<slug>` when the running user authored
        // it, else `<slug>--<creator>`.
        val defaultLabel = run {
            val i = serviceId.indexOf("--")
            if (i > 0 && i < serviceId.length - 2) {
                val creator = serviceId.substring(0, i).lowercase()
                val slug = serviceId.substring(i + 2).lowercase()
                if (creator == username.lowercase()) slug else "$slug--$creator"
            } else {
                serviceId.lowercase()
            }
        }
        val label = alias?.first ?: defaultLabel
        val host = Endpoints.userZoneHost(username.lowercase())
        val canonical = alias?.second ?: "https://$label.$host"
        val u = username.lowercase()
        val lastChanged = customDomainLastChangedByUser[u]?.get(serviceId)
        // Demo: .com "confirms" the CNAME customDomainConfirmDelayMs
        // after the request (a real server pushes the outcome). The
        // server keeps its own lastChanged timer for the rate limit;
        // it is NOT echoed (the client stores its own local stamp).
        val confirmed = lastChanged?.let {
            System.currentTimeMillis() - it >= customDomainConfirmDelayMs
        }
        return AppLinksResponse(
            serviceId = serviceId,
            displayLabel = label,
            canonicalUrl = canonical,
            instances = listOf(
                AppLinkInstance(serverDomain = host, url = canonical),
            ),
            shortUrl = "https://voi.ci/${storeShortCodes[serviceId] ?: MOCK_SHORT_CODE}",
            shortCode = storeShortCodes[serviceId] ?: MOCK_SHORT_CODE,
            link = AppLinkState(name = null, held = 0, limit = 5, changesLeft = 3),
            customDomain = customDomainByUser[u]?.get(serviceId),
            customDomainConfirmed = confirmed,
        )
    }

    override suspend fun setCustomDomain(
        username: String,
        serviceId: String,
        body: SetCustomDomainRequest,
    ): AppLinksResponse {
        tick()
        val u = username.lowercase()
        // Server-side rate limit (the lastChanged column). The client
        // mirrors this with a cooldown, but the server is the backstop.
        val last = customDomainLastChangedByUser[u]?.get(serviceId)
        if (last != null) {
            val elapsed = System.currentTimeMillis() - last
            if (elapsed < customDomainMinIntervalMs) {
                // ceil to whole seconds; U+2014 em dash + trailing
                // period — MUST byte-match .com + iOS Mock.
                val wait = (customDomainMinIntervalMs - elapsed + 999) / 1000
                throw HttpException(429, "Too soon — try again in ${wait}s.")
            }
        }
        // Synchronous confirmation: a real server fetches the CNAME
        // here and only commits if it points at the user's stub. The
        // Mock has no DNS, so it accepts the claim (the demo can't
        // exercise a real failure path).
        customDomainByUser.getOrPut(u) { mutableMapOf() }[serviceId] =
            body.request.fqdn.trim().lowercase()
        customDomainLastChangedByUser.getOrPut(u) { mutableMapOf() }[serviceId] =
            System.currentTimeMillis()
        return getAppLinks(username, serviceId)
    }

    override suspend fun wipeRestart(
        username: String,
        body: WipeRestartRequest,
        ifMatch: String?,
    ): WipeRestartResponse {
        tick()
        lastWipeRestart = Triple(username, body, ifMatch)
        return when (wipeRestartBehavior) {
            WipeRestartBehavior.Ok -> WipeRestartResponse(
                ok = true,
                auditSeq = 42,
                newIrkPub = body.request.newIrkPub,
                etag = "W/\"post-wipe\"",
            )
            WipeRestartBehavior.RateLimited ->
                throw IllegalStateException("429 wipe-restart rate-limited")
            is WipeRestartBehavior.StaleEtag ->
                throw IllegalStateException("412 stale-etag")
            WipeRestartBehavior.ConcurrentRotation ->
                throw IllegalStateException("409 concurrent rotation")
        }
    }

    override suspend fun listAuditEvents(username: String, sinceSeq: Int, limit: Int): AuditEventListResponse {
        tick()
        val all = auditEventsByUser[username.lowercase()] ?: emptyList()
        val filtered = all.filter { it.seq > sinceSeq }.sortedByDescending { it.seq }
        val cappedLimit = limit.coerceIn(1, 50)
        return AuditEventListResponse(events = filtered.take(cappedLimit))
    }

    override suspend fun accountDirectory(
        accountId: String,
        authorization: AccountDirectoryAuthorization,
    ): AccountDirectoryResponse {
        tick()
        return accountDirectories[accountId.lowercase()] ?: AccountDirectoryResponse(accountId.lowercase())
    }

    // ── v1.2 Phase 4 — account-type + TOTP scripted state ─────────

    /** Per-username `account_type`. "single" (default) or "multi". */
    var accountTypeByUser: MutableMap<String, String> = mutableMapOf()

    /** Per-username `totp_enrolled_at` ms. Null while single-device. */
    var totpEnrolledAtByUser: MutableMap<String, Long> = mutableMapOf()

    /** Per-username staged TOTP secret (base32). Set on enroll-begin
     *  + cleared on disable; mirrors `usernames.totp_secret_encrypted`
     *  on the Worker. */
    var totpSecretByUser: MutableMap<String, String> = mutableMapOf()

    /** Per-username plaintext recovery codes (Mock-only; the Worker
     *  stores argon2id hashes). */
    var recoveryCodesByUser: MutableMap<String, List<String>> = mutableMapOf()

    /** Code the Mock accepts on enroll-confirm / disable. Tests drive
     *  the mismatch branch by changing this. */
    var totpExpectedConfirmCode: String = "123456"

    /** Recovery codes to hand back on enroll-confirm. Default is
     *  deterministic so tests don't need to mock the RNG. */
    var totpRecoveryCodesToIssue: List<String> = listOf(
        "AAAA-BBBB", "CCCC-DDDD", "EEEE-FFFF", "GGGG-HHHH", "IIII-JJJJ",
        "KKKK-LLLL", "MMMM-NNNN", "OOOO-PPPP", "QQQQ-RRRR", "SSSS-TTTT",
    )

    override suspend fun getUsernameRecord(username: String): UsernameLookupResponse {
        tick()
        val u = username.lowercase()
        // An account that enrolled 2FA here (the gym's smoke account was never claimed) still answers.
        val irk = _claimedUsernames[u] ?: if (accountTypeByUser.containsKey(u)) "" else throw HttpException(404, "not found")
        return UsernameLookupResponse(
            username = u,
            irkPub = irk,
            claimedAt = 0L,
            accountType = accountTypeByUser[u] ?: "single",
            totpEnrolledAt = totpEnrolledAtByUser[u],
        )
    }

    override suspend fun getAccountIrkPub(username: String): String {
        tick()
        return _claimedUsernames[username.lowercase()] ?: throw HttpException(404, "not found")
    }

    override suspend fun totpEnrollBegin(
        username: String,
        body: TotpEnrollBeginRequest,
    ): TotpEnrollBeginResponse {
        tick()
        val u = username.lowercase()
        val secret = "JBSWY3DPEHPK3PXP" + u.take(4).uppercase().padEnd(4, 'X')
        totpSecretByUser[u] = secret
        val issuer = "Flagship"
        val otpauthUrl =
            "otpauth://totp/$issuer:$u?secret=$secret&issuer=$issuer&algorithm=SHA1&digits=6&period=30"
        // 1×1 PNG transparent placeholder — same shape as the iOS Mock.
        // The real Worker returns a 4×-scaled QR; tests don't pixel-compare.
        val qrPngBase64 =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        return TotpEnrollBeginResponse(
            secret = secret,
            otpauthUrl = otpauthUrl,
            qrPngBase64 = qrPngBase64,
            issuer = issuer,
        )
    }

    override suspend fun totpEnrollConfirm(
        username: String,
        body: TotpEnrollConfirmRequest,
    ): TotpEnrollConfirmResponse {
        tick()
        rateLimit("totp-verify")
        val u = username.lowercase()
        if (totpSecretByUser[u] == null) {
            throw HttpException(409, "no staged TOTP secret; call enroll-begin first")
        }
        if (body.code != totpExpectedConfirmCode) {
            throw HttpException(401, "invalid TOTP code")
        }
        val now = System.currentTimeMillis()
        accountTypeByUser[u] = "multi"
        totpEnrolledAtByUser[u] = now
        recoveryCodesByUser[u] = totpRecoveryCodesToIssue
        return TotpEnrollConfirmResponse(
            ok = true,
            accountType = "multi",
            totpEnrolledAt = now,
            recoveryCodes = totpRecoveryCodesToIssue,
        )
    }

    override suspend fun totpDisable(
        username: String,
        body: TotpDisableRequest,
    ): TotpDisableResponse {
        tick()
        val u = username.lowercase()
        if (body.code != totpExpectedConfirmCode) {
            throw HttpException(401, "invalid TOTP code")
        }
        accountTypeByUser[u] = "single"
        totpEnrolledAtByUser.remove(u)
        totpSecretByUser.remove(u)
        recoveryCodesByUser.remove(u)
        return TotpDisableResponse(ok = true, accountType = "single")
    }

    override suspend fun resolveAccount(username: String): AccountResolution {
        tick()
        val u = username.lowercase()
        // Demo first (mirror of the Worker's demo_users-before-users
        // ordering). A seeded demo username = entry; crypto is a no-op,
        // so we report it with `kind="demo"` + its demoServer and the
        // client skips every credential gate. The `demoServers` map is
        // the Mock's mirror of the Worker's `demo_users` table.
        demoServers[u]?.let { block ->
            return AccountResolution(
                username = u,
                exists = true,
                kind = "demo",
                recovery = AccountResolution.RecoveryState(present = false, hasFetchGate = false),
                totpEnrolled = false,
                demoServer = block,
                graceModel = "instant",
            )
        }
        // A claimed real username projects its account-type / TOTP /
        // recovery / device-count scripted state (used by later phases).
        // Everything else is a clean `unknown` STATE with zeroed factors
        // — never a 404. Non-existent names return the same shape as a
        // miss so timing/shape don't distinguish them.
        val irk = _claimedUsernames[u]
        if (irk == null) {
            return AccountResolution(
                username = u,
                exists = false,
                kind = "unknown",
                recovery = AccountResolution.RecoveryState(present = false, hasFetchGate = false),
                totpEnrolled = false,
                graceModel = "none",
            )
        }
        val kind = if ((accountTypeByUser[u] ?: "single") == "multi") "multi" else "single"
        // A real enrolled record (recoveryByUsername, written by
        // registerRecoveryEnvelope) is authoritative for presence + whether
        // it holds the passkey's key (`hasFetchGate`, fetchable); the scripted cloudRecoveryByUser map is an
        // explicit override for tests that don't run a full enroll.
        val record = recoveryByUsername[u]
        val hasRecovery = (cloudRecoveryByUser[u] ?: false) || record != null
        val hasFetchGate = record?.passkey == true
        val credentialId = record?.credentialId
        return AccountResolution(
            username = u,
            exists = true,
            kind = kind,
            recovery = AccountResolution.RecoveryState(
                present = hasRecovery,
                hasFetchGate = hasFetchGate,
                credentialId = credentialId,
            ),
            totpEnrolled = totpEnrolledAtByUser[u] != null,
            graceModel = if (kind == "multi") "24h-totp" else "3d",
            // Recovery Phase A vs B — surface the account's currently
            // registered IRK so the single-device takeover can tell a
            // wiped-but-valid device (same key ⇒ instant pair) from a
            // rotated one (re-pair behind grace).
            registeredIrkPubHex = irk,
        )
    }

    override suspend fun pairDemoSession(username: String, token: String): DemoPairSessionResponse {
        tick()
        require(Regex("^[0-9a-fA-F]{64}$").matches(token)) { "invalid paired-session token" }
        val demo = demoServers[username.lowercase()] ?: throw HttpException(404, "demo user not found")
        if (demo.lifecycle != DemoServerBlock.Lifecycle.Up) {
            throw HttpException(409, "demo server is not ready")
        }
        return DemoPairSessionResponse(ok = true, fqdn = demo.fqdn)
    }

    /** Phase 3b — last vouched-admit the Mock received, for test
     *  assertions (the admin's admit + the incoming device's register). */
    var lastDeviceAdmit: Pair<String, DeviceAdmitRequest>? = null
        private set

    /** Phase 3b — wall-clock the Mock stamps as `quarantineUntil` on a
     *  successful admit. 14 days, matching the Worker QUARANTINE_MS. */
    var admitQuarantineMs: Long = 14L * 86_400_000

    /** When true, [admitDevice] simulates the Worker rejecting a bad /
     *  stale admit proof (401). Tests flip this to drive the failure
     *  branch. */
    var admitShouldRejectProof: Boolean = false

    override suspend fun admitDevice(account: String, req: DeviceAdmitRequest): DeviceAdmitResponse {
        tick()
        lastDeviceAdmit = account to req
        if (admitShouldRejectProof) throw HttpException(401, "invalid admit proof")
        val push = req.request
        if (push != null && push.providerToken.isBlank()) throw HttpException(400, "providerToken required")
        val id = push?.let { "tok_%06d".format(nextPushTokenId++).also { id -> _registeredPushTokens[id] = it } }
        return DeviceAdmitResponse(
            ok = true,
            tokenId = id,
            quarantineUntil = System.currentTimeMillis() + admitQuarantineMs,
        )
    }

    override suspend fun mintWatchDelegate(username: String, body: WatchDelegateMintRequest): WatchDelegateMintResponse {
        tick()
        rateLimit("watch-delegate")
        val u = username.lowercase()
        // The Worker rejects any scope set other than ["boot-approval"]
        // (core.WatchDelegateKey.BOOT_APPROVAL_SCOPE; inlined so the api
        // package needn't depend on core).
        if (body.grant.scopes != listOf("boot-approval")) {
            throw HttpException(400, "invalid scopes")
        }
        if (body.grant.expiresAt <= nowMs()) throw HttpException(400, "delegate already expired")
        val prior = watchDelegatesByUser[u]?.firstOrNull()
        watchDelegatesByUser[u] = mutableListOf(
            WatchDelegateInfo(
                grantId = body.grant.grantId,
                delegatePubKey = body.grant.delegatePubKey.lowercase(),
                scopes = body.grant.scopes,
                issuedAt = body.grant.issuedAt,
                expiresAt = body.grant.expiresAt,
            )
        )
        return WatchDelegateMintResponse(
            ok = true,
            grantId = body.grant.grantId,
            expiresAt = body.grant.expiresAt,
            replacedGrantId = prior?.grantId,
        )
    }

    override suspend fun listWatchDelegates(username: String): WatchDelegatesListResponse {
        tick()
        val u = username.lowercase()
        val active = (watchDelegatesByUser[u] ?: emptyList()).filter { it.expiresAt > nowMs() }
        return WatchDelegatesListResponse(username = u, delegates = active)
    }

    override suspend fun revokeWatchDelegate(username: String, body: WatchDelegateRevokeRequest) {
        tick()
        val u = username.lowercase()
        watchDelegatesByUser[u]?.removeAll { it.grantId == body.request.grantId }
    }

    /** Slice D (§5) — record the rotated admin root against the mock account so
     *  a subsequent getUsernameRecord could reflect it. Verifies the carried
     *  proof against the old root byte-for-byte so a test can't pass a bogus
     *  signature. */
    val rotatedAdminRootByUser = mutableMapOf<String, String>()
    override suspend fun rotateAdminRoot(username: String, req: AdminRootRotationRequest) {
        tick()
        val r = com.flagshipserver.app.core.AdminRootRotation(
            username = req.rotation.username,
            oldAdminRootPub = req.rotation.oldAdminRootPub,
            newAdminRootPub = req.rotation.newAdminRootPub,
            issuedAt = req.rotation.issuedAt,
        )
        val sig = com.flagshipserver.app.core.HexUtil.decode(req.signatureHex)
            ?: throw IllegalArgumentException("bad signature hex")
        val oldPub = com.flagshipserver.app.core.HexUtil.decode(req.rotation.oldAdminRootPub)
            ?: throw IllegalArgumentException("bad old admin root pub hex")
        if (!com.flagshipserver.app.core.AdminRootRotationClaim.verify(r, sig, oldPub)) {
            throw IllegalArgumentException("admin-root-rotation proof does not verify")
        }
        rotatedAdminRootByUser[username.lowercase()] = req.rotation.newAdminRootPub.lowercase()
    }

}
