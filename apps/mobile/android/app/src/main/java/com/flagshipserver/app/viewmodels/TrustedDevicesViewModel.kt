// Mirror of FlagshipUI.ViewModels.SettingsViewModel's trusted-devices
// slice on iOS — extracted into its own ViewModel on Android because
// the Material 3 idiom is a separate screen (NavHost destination)
// rather than an in-Settings section.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.flagshipserver.app.api.AccountDirectoryAuthorization
import com.flagshipserver.app.api.AccountDirectoryResponse
import com.flagshipserver.app.api.DirectoryProfileEnvelope
import com.flagshipserver.app.api.DirectoryProfileWriteRequest
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.PendingRePairSnapshot
import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCiphertext
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.Profile
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class TrustedDevicesViewModel(
    private val server: FlagshipServerClient,
    private val username: () -> String?,
    private val profile: () -> Profile? = { null },
    private val cacheNames: (String, String?) -> Unit = { _, _ -> },
    /** Which pending re-pair is this phone's own key-file takeover; needs the open account key, never prompts. */
    private val ownTakeover: (String, PendingRePairSnapshot?) -> com.flagshipserver.app.core.KeyfileSignIn.OwnTakeover? = { user, snap ->
        snap?.pending?.let { p ->
            Keystore.umkSeedIfOpen()?.let { umk ->
                try {
                    com.flagshipserver.app.core.KeyfileSignIn.ownTakeover(user, umk, p, Keystore.pendingIrkRotationVersion())
                } finally {
                    umk.fill(0)
                }
            }
        }
    },
    private val now: () -> Long = { System.currentTimeMillis() },
) : ViewModel() {

    data class DirectoryDevice(
        val deviceId: String,
        val displayName: String,
        val platformClass: String?,
        val supportCode: String,
        val createdAt: Long,
        val lastSeenAt: Long,
        val isCurrent: Boolean,
        val isAdministrator: Boolean,
        val isRestricted: Boolean,
        val isManaged: Boolean,
        val isLocked: Boolean,
        /** A 0.5 credential of the verified head (Q01 P15/P28): its kind, custody and permissions as the head says. */
        val kind: String = "",
        val custody: String = "",
        val permissions: List<String> = emptyList(),
        val isCredential: Boolean = false,
        /** The credential's person's level ("admin" | "member"; null for a share): what Edit permissions may add. */
        val personLevel: String? = null,
    )

    sealed interface State {
        data object Idle : State
        data object Loading : State
        data class Loaded(val devices: List<DirectoryDevice>) : State
        data class Failed(val reason: String) : State
    }

    private val _state = MutableStateFlow<State>(State.Idle)
    val state: StateFlow<State> = _state.asStateFlow()
    private val _etag = MutableStateFlow<String?>(null)
    val etag: StateFlow<String?> = _etag.asStateFlow()
    private val _accountDisplayName = MutableStateFlow<String?>(null)
    val accountDisplayName: StateFlow<String?> = _accountDisplayName.asStateFlow()
    private var directorySnapshot: AccountDirectoryResponse? = null

    /** M4 — the pending re-pair snapshot (GET /api/users/:u/re-pair),
     *  mirroring the webapp + iOS. Drives the "Replace pending" banner so
     *  a device replacement started on ANY device surfaces here with a
     *  grace countdown + a "Finalize now" entry into the finalize screen.
     *  null while loading / nothing pending / endpoint unavailable. */
    private val _pendingRePair = MutableStateFlow<PendingRePairSnapshot?>(null)
    val pendingRePair: StateFlow<PendingRePairSnapshot?> = _pendingRePair.asStateFlow()

    private val _keyProgress = MutableStateFlow<RotateAccountKeyViewModel.Progress?>(null)
    /** After an account key change: devices and servers that have the new key (admin devices only). */
    val keyProgress: StateFlow<RotateAccountKeyViewModel.Progress?> = _keyProgress.asStateFlow()

    suspend fun loadKeyProgress(pods: List<com.flagshipserver.app.core.PodInfo>, clientFor: (com.flagshipserver.app.core.PodInfo) -> com.flagshipserver.app.api.ScreensClient?) {
        val user = username() ?: return
        val active = profile() ?: return
        val vm = RotateAccountKeyViewModel(server, user, active.deviceId, { null }, { pods }, clientFor)
        vm.refreshProgress()
        _keyProgress.value = vm.progress.value
    }

    fun load() {
        viewModelScope.launch {
            val user = username()
            if (user.isNullOrEmpty()) {
                _state.value = State.Loaded(emptyList())
                _pendingRePair.value = null
                return@launch
            }
            val activeProfile = profile()
            if (activeProfile == null || activeProfile.deviceId.length != 32) {
                _state.value = State.Failed(FSStrings.get(R.string.this_device_has_no_account_scoped))
                return@launch
            }
            _state.value = State.Loading
            if (com.flagshipserver.app.keystore.PhoneCredentialStore.shared.hasCredential()) {
                try {
                    loadCredentials(user)
                } catch (t: Throwable) {
                    _state.value = State.Failed(UserErrorText.of(t, FSStrings.get(R.string.couldnt_load_trusted_devices_try_again)))
                }
                return@launch
            }
            try {
                val umk = Keystore.currentUmkSeed()
                val signer = Keystore.accountDeviceSigner(umk, user, activeProfile.deviceId)
                val signerPubHex = HexUtil.encode(Keystore.accountDevicePublicKey(umk, user, activeProfile.deviceId))
                val requestId = AccountMetadata.generateDeviceId()
                val issuedAt = now()
                val path = "/api/accounts/${user.lowercase()}/directory"
                val canonical = AccountMetadata.canonicalDirectoryRequest(
                    accountId = user,
                    deviceId = activeProfile.deviceId,
                    signerPubHex = signerPubHex,
                    method = "GET",
                    path = path,
                    requestId = requestId,
                    issuedAt = issuedAt,
                )
                val directory = server.accountDirectory(
                    user,
                    AccountDirectoryAuthorization(
                        deviceId = activeProfile.deviceId,
                        signerPubHex = signerPubHex,
                        requestId = requestId,
                        issuedAt = issuedAt,
                        signatureHex = HexUtil.encode(signer.sign(canonical)),
                    ),
                )
                directorySnapshot = directory
                val accountKey = AccountMetadata.deriveAccountProfileKey(umk)
                val directoryKey = AccountMetadata.deriveDeviceDirectoryKey(umk)
                val accountName = directory.accountProfile?.let { record ->
                    runCatching {
                        AccountMetadata.decrypt(
                            AccountMetadataCiphertext(record.nonceHex, record.ciphertextHex),
                            accountKey,
                            AccountMetadataCoordinates(user, AccountMetadataRecordType.ACCOUNT_PROFILE, record.revision, record.keyVersion),
                        )
                    }.getOrNull()
                }
                _accountDisplayName.value = accountName
                val managedProfiles = directory.managedProfiles.associateBy { it.deviceId }
                val grants = directory.grants.groupBy { it.deviceId }
                val devices = directory.devices.filter { it.revokedAt == null }.map { device ->
                    val managed = managedProfiles[device.deviceId]
                    val decrypted = AccountDeviceNames.decryptedName(directory, device, user, directoryKey)
                    val scopes = grants[device.deviceId].orEmpty().flatMap { it.scopes(kotlinx.serialization.json.Json) }.toSet()
                    DirectoryDevice(
                        deviceId = device.deviceId,
                        displayName = decrypted ?: FSStrings.get(R.string.device, AccountDeviceNames.platformLabel(device.platformClass), device.supportCode),
                        platformClass = device.platformClass,
                        supportCode = device.supportCode,
                        createdAt = device.createdAt,
                        lastSeenAt = device.lastSeenAt,
                        isCurrent = device.deviceId == activeProfile.deviceId,
                        isAdministrator = "admin" in scopes,
                        isRestricted = "view-directory" !in scopes,
                        isManaged = managed != null,
                        isLocked = managed?.locked == true,
                    )
                }.sortedBy { it.createdAt }
                _state.value = State.Loaded(devices)
                cacheNames(accountName ?: user, devices.firstOrNull { it.isCurrent }?.displayName)
            } catch (t: Throwable) {
                _state.value = State.Failed(UserErrorText.of(t, FSStrings.get(R.string.couldnt_load_trusted_devices_try_again)))
            }
            loadPendingRePair()
        }
    }

    /** M4 — read the pending re-pair snapshot. Best-effort: a network /
     *  decode failure (or an older Worker, surfaced as `unavailable`) just
     *  leaves the banner hidden rather than erroring the section. Mirrors
     *  the webapp's try/catch-to-null + iOS `loadPendingRePair`. */
    suspend fun loadPendingRePair() {
        val user = username()
        if (user.isNullOrEmpty()) {
            _pendingRePair.value = null
            return
        }
        _pendingRePair.value = try {
            server.fetchPendingRePair(user)
        } catch (_: Throwable) {
            null
        }
        _keyfileTakeover.value = ownTakeover(user, _pendingRePair.value)
    }

    private val _keyfileTakeover = MutableStateFlow<com.flagshipserver.app.core.KeyfileSignIn.OwnTakeover?>(null)
    /** A key-file takeover this phone's key started that `.com` still holds pending (webapp
     *  `keyfileTakeoverPending`): its card reopens the countdown, in place of the review and Replace cards. */
    val keyfileTakeover: StateFlow<com.flagshipserver.app.core.KeyfileSignIn.OwnTakeover?> = _keyfileTakeover.asStateFlow()

    /** What a rejection of a pending recovery came to. */
    sealed interface RecoveryVetoOutcome {
        data object Rejected : RecoveryVetoOutcome
        /** Already cancelled or finished; nothing to do. */
        data object AlreadyOver : RecoveryVetoOutcome
        data class Failed(val reason: String) : RecoveryVetoOutcome
    }

    /** N04: an active admin rejects the pending recovery. Asks for the admin key (the device's
     *  biometric), signs the exact attempt and posts it. The screen confirms first. */
    suspend fun vetoPendingRecovery(
        adminKey: suspend (String) -> com.google.crypto.tink.subtle.Ed25519Sign = { r -> Keystore.adminSigningKey(r) },
        adminPubHex: () -> String? = { Keystore.adminSigningPubHex() },
    ): RecoveryVetoOutcome {
        val user = username()
        val pending = _pendingRePair.value?.pending
        if (user.isNullOrEmpty() || pending == null || pending.objectedAt != null) return RecoveryVetoOutcome.AlreadyOver
        return try {
            val key = adminKey(FSStrings.get(R.string.reject_the_account_recovery))
            val pub = adminPubHex() ?: return RecoveryVetoOutcome.Failed(FSStrings.get(R.string.this_device_has_no_admin_key))
            val veto = com.flagshipserver.app.core.RePairVeto(user, pending.newIrkPub, pending.initiatedAt, pending.completesAt, pub, now())
            server.vetoRePair(
                user,
                com.flagshipserver.app.api.RePairVetoRequest(
                    request = com.flagshipserver.app.api.RePairVetoRequest.Inner(user, pending.newIrkPub, pending.initiatedAt, pending.completesAt, pub, veto.issuedAt),
                    signature = HexUtil.encode(veto.sign(key)),
                ),
            )
            loadPendingRePair()
            com.flagshipserver.app.core.RecoveryVetoEcho.record(now())
            RecoveryVetoOutcome.Rejected
        } catch (t: com.flagshipserver.app.api.ScreensError.Http) {
            if (t.status == 409) {
                loadPendingRePair()
                RecoveryVetoOutcome.AlreadyOver
            } else {
                RecoveryVetoOutcome.Failed(UserErrorText.of(t, FSStrings.get(R.string.couldnt_reject_the_recovery_try_again)))
            }
        } catch (t: Throwable) {
            RecoveryVetoOutcome.Failed(UserErrorText.of(t, FSStrings.get(R.string.couldnt_reject_the_recovery_try_again)))
        }
    }

    // ── Recovering the admin key after its device is lost (docs/account-key-rotation.md) ─────────────────────────

    /** What the admin-key recovery card shows. */
    sealed interface AdminKeyRecoveryUi {
        /** This phone asked: the wait, then Finish. */
        data class Mine(val status: com.flagshipserver.app.core.AdminKeyRecovery.Status) : AdminKeyRecoveryUi
        /** This phone's request was rejected or ended. */
        data object Over : AdminKeyRecoveryUi
        /** Another device asked; this admin may reject it. */
        data class Review(val status: com.flagshipserver.app.core.AdminKeyRecovery.Status) : AdminKeyRecoveryUi
        /** This phone holds no admin key: the way in. */
        data object Entry : AdminKeyRecoveryUi
    }

    private val _adminKeyRecovery = MutableStateFlow<AdminKeyRecoveryUi?>(null)
    val adminKeyRecovery: StateFlow<AdminKeyRecoveryUi?> = _adminKeyRecovery.asStateFlow()

    suspend fun loadAdminKeyRecovery(isAdmin: Boolean = Keystore.adminSigningPubHex() != null) {
        val user = username()?.lowercase()
        if (user.isNullOrEmpty()) { _adminKeyRecovery.value = null; return }
        val svc = com.flagshipserver.app.keystore.AdminKeyRecoveryService
        val st = runCatching { svc.status(server, user) }.getOrNull()
        val mine = runCatching { svc.pending(user) }.getOrNull()
        _adminKeyRecovery.value = when {
            mine != null && st != null && st.requestPubHex == mine.requestPubHex -> if (st.live) AdminKeyRecoveryUi.Mine(st) else AdminKeyRecoveryUi.Over
            st != null && st.live && st.state != "released" && isAdmin -> AdminKeyRecoveryUi.Review(st)
            !Keystore.hasAdminRoot() && runCatching { server.accountKeyState(user).adminRootPubHex != null }.getOrDefault(false) -> AdminKeyRecoveryUi.Entry
            else -> null
        }
    }

    /** What asking for the admin key came to. */
    sealed interface AdminKeyAsk {
        data object Started : AdminKeyAsk
        /** The cloud recovery holds no copy of the admin key: the plain answer. */
        data object NoEscrow : AdminKeyAsk
        data class Failed(val reason: String) : AdminKeyAsk
    }

    /** Whether the account's cloud recovery names an admin-key escrow (before asking for the passphrase). */
    suspend fun hasAdminKeyEscrow(): Boolean {
        val user = username()?.lowercase() ?: return false
        val (status, body) = runCatching { server.adminRootRecoveryCall("GET", "/api/recovery/by-username/${java.net.URLEncoder.encode(user, "UTF-8")}", null) }
            .getOrDefault(0 to null)
        return status == 200 && body?.get("adminRootDigestHex") != null
    }

    /** The passphrase and the recovery passkey, then the request (the escrow comes back after the wait). */
    suspend fun askForAdminKey(passphrase: String, webauthn: com.flagshipserver.app.keystore.WebAuthnProvider): AdminKeyAsk {
        val user = username()?.lowercase() ?: return AdminKeyAsk.Failed(FSStrings.get(R.string.akrec_failed))
        return try {
            val ceremony = object : com.flagshipserver.app.keystore.CloudRecoveryEnrollment.PasskeyCeremony {
                override suspend fun create(username: String, prfEvalInput: ByteArray): Pair<String, ByteArray> = throw IllegalStateException("no passkey is made here")
                override suspend fun assert(credentialId: String, prfEvalInput: ByteArray): ByteArray = webauthn.prfAssertWithSalt(credentialId, prfEvalInput)
                override suspend fun assertForRecovery(credentialId: String, prfEvalInput: ByteArray, challenge: String): Pair<ByteArray, String?> =
                    webauthn.prfAssertWithChallenge(credentialId, prfEvalInput, challenge)
            }
            val r = com.flagshipserver.app.keystore.CloudRecoveryEnrollment.restore(server, ceremony, user, passphrase, now())
            r.umkSeed.fill(0)
            val wrapKey = r.adminRootWrapKey ?: return AdminKeyAsk.NoEscrow
            val proof = r.recoveryProofToken ?: return AdminKeyAsk.Failed(FSStrings.get(R.string.akrec_failed))
            com.flagshipserver.app.keystore.AdminKeyRecoveryService.begin(server, user, wrapKey, proof, r.adminRootDigestHex)
                ?: return AdminKeyAsk.Failed(FSStrings.get(R.string.akrec_failed))
            loadAdminKeyRecovery()
            AdminKeyAsk.Started
        } catch (t: Throwable) {
            AdminKeyAsk.Failed(UserErrorText.of(t, FSStrings.get(R.string.akrec_failed)))
        }
    }

    suspend fun cancelAdminKeyRecovery() {
        val user = username() ?: return
        runCatching { com.flagshipserver.app.keystore.AdminKeyRecoveryService.cancel(server, user) }
        loadAdminKeyRecovery()
    }

    /** After the wait: the root on this phone. The screen then opens the change with the lost device removed. */
    suspend fun finishAdminKeyRecovery(): String? {
        val user = username() ?: return FSStrings.get(R.string.akrec_failed)
        return try {
            com.flagshipserver.app.keystore.AdminKeyRecoveryService.finish(server, user)
            null
        } catch (t: Throwable) {
            loadAdminKeyRecovery()
            UserErrorText.of(t, FSStrings.get(R.string.akrec_failed))
        }
    }

    suspend fun rejectAdminKeyRecovery(s: com.flagshipserver.app.core.AdminKeyRecovery.Status): String? {
        val user = username() ?: return FSStrings.get(R.string.couldnt_reject_the_recovery_try_again)
        return try {
            com.flagshipserver.app.keystore.AdminKeyRecoveryService.veto(server, user, s)
            loadAdminKeyRecovery()
            null
        } catch (t: Throwable) {
            UserErrorText.of(t, FSStrings.get(R.string.couldnt_reject_the_recovery_try_again))
        }
    }

    /** What "Remove from account" (or another credential edit) ended in (pq-suites §33.1). */
    sealed interface RemoveOutcome {
        /** [rotation]: "required" | "recommended" when the removed device held the account key (O-1), else null. */
        data class Removed(val rotation: String? = null) : RemoveOutcome

        /** [reason] is the sentence a person reads (UserErrorText), never a transport string. */
        data class Failed(val reason: String) : RemoveOutcome
    }

    /**
     * "Remove from account" (pq-suites §33.1, Q01 P28): an admin-signed `change` without the credential. `.com` then drops
     * its push tokens and name and the servers rotate their start-up keys from the new state. Never this device.
     */
    suspend fun removeFromAccount(device: DirectoryDevice): RemoveOutcome {
        if (device.isCurrent) return RemoveOutcome.Failed(FSStrings.get(R.string.check_your_connection_and_try_again))
        return editCredential(com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest.Revoke(device.deviceId), FSStrings.get(R.string.remove_a_device_from_your_account))
    }

    /** "Edit permissions": what the credential keeps, as one `change`. */
    suspend fun setPermissions(device: DirectoryDevice, keep: List<String>): RemoveOutcome =
        editCredential(com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest.Permissions(device.deviceId, keep), FSStrings.get(R.string.change_what_a_device_can_do))

    /** The managed name: the entry's own label in the state (§28.1.1), written by an admin in a `change`. */
    suspend fun setManagedName(deviceId: String, displayName: String): Boolean =
        editCredential(com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest.Label(deviceId, displayName), FSStrings.get(R.string.manage_this_device_name)) is RemoveOutcome.Removed

    suspend fun removeManagedName(deviceId: String): Boolean =
        editCredential(com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest.Label(deviceId, null), FSStrings.get(R.string.remove_the_managed_device_name)) is RemoveOutcome.Removed

    /**
     * A secret this admin phone delivers after a widening (§34.5): its UMK or SRK from its own stored enrolment, else the
     * named sub-root or wallet key.
     */
    private suspend fun grantSecret(name: String, reason: String): ByteArray {
        if (name != "umk" && name != "srk") return com.flagshipserver.app.keystore.SessionSubRoots.root(name, reason)
        val store = com.flagshipserver.app.keystore.PhoneCredentialStore.shared
        val session = store.session(now()) ?: throw IllegalStateException("no credential")
        val seed = store.kemBackupSeed(reason)
        try {
            val opened = session.openEnrolSecrets(seed, now())
            try {
                return opened[name]?.copyOf() ?: throw com.flagshipserver.app.core.pq.CredentialSessionException("needs-admin-device")
            } finally {
                opened.values.forEach { it.fill(0) }
            }
        } finally {
            seed.fill(0)
        }
    }

    private suspend fun editCredential(request: com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest, reason: String): RemoveOutcome {
        val cd = credentialDirectory(reason) ?: return RemoveOutcome.Failed(FSStrings.get(R.string.only_an_admin_device_of_this_account_can_change_other_devices))
        return try {
            val dir = if (request is com.flagshipserver.app.core.pq.CredentialDirectory.EditRequest.Label && request.name != null) directoryKeyOrNull() else null
            val out = cd.edit(
                request, dir,
                persist = { com.flagshipserver.app.keystore.PhoneCredentialStore.shared.saveChain(it) },
                grantSecret = { name -> grantSecret(name, reason) },
            )
            runCatching { load() }
            RemoveOutcome.Removed(out.report?.rotation?.takeIf { it == "required" || it == "recommended" })
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            RemoveOutcome.Failed(editFailure(t))
        }
    }

    companion object {
        /** The sentence for a refused credential edit. */
        internal fun editFailure(t: Throwable): String {
            val code = (t as? com.flagshipserver.app.core.pq.Revocation.Failure)?.code
                ?: (t as? com.flagshipserver.app.core.pq.CredentialSessionException)?.code
                ?: (t as? com.flagshipserver.app.core.pq.AuthStateClient.Refused)?.code
            return when (code) {
                "no-admin-left" -> FSStrings.get(R.string.this_is_the_last_admin_device_add_another_first)
                "needs-admin-device", "permission-denied" -> FSStrings.get(R.string.only_an_admin_device_of_this_account_can_change_other_devices)
                "signer-unknown", "auth-state-conflict" -> FSStrings.get(R.string.the_device_list_changed_meanwhile)
                else -> UserErrorText.of(t, FSStrings.get(R.string.check_your_connection_and_try_again), where = "remove-device")
            }
        }
    }

    // ── Q01 P15: a profile with its own credential ─────────────────────────

    private var profileRevision = 0L

    private fun credentialDirectory(reason: String): com.flagshipserver.app.core.pq.CredentialDirectory? {
        val store = com.flagshipserver.app.keystore.PhoneCredentialStore.shared
        val session = store.session(now()) ?: return null
        return com.flagshipserver.app.core.pq.CredentialDirectory(session, com.flagshipserver.app.core.pq.AuthStateClient(), { store.signer(reason) }, now)
    }

    private suspend fun directoryKeyOrNull(): ByteArray? = runCatching {
        com.flagshipserver.app.keystore.SessionSubRoots.root(com.flagshipserver.app.core.pq.SubRoots.DIRECTORY)
    }.getOrNull()

    /** The account's credentials from the verified head, named by their sealed labels (the entry's, else `.com`'s). */
    private suspend fun loadCredentials(user: String) {
        val store = com.flagshipserver.app.keystore.PhoneCredentialStore.shared
        val session = store.session(now()) ?: throw IllegalStateException("no credential")
        val cd = credentialDirectory(FSStrings.get(R.string.authorize_flagship)) ?: throw IllegalStateException("no credential")
        val dir = directoryKeyOrNull()
        val name = runCatching { cd.readDisplayName(dir) }.getOrNull()
        profileRevision = name?.revision ?: 0
        _accountDisplayName.value = name?.name
        val kept = dir?.let { runCatching { cd.deviceNames(it) }.getOrNull() }.orEmpty()
        val creds = (session.state.body["credentials"] as? kotlinx.serialization.json.JsonArray).orEmpty()
            .mapNotNull { it as? kotlinx.serialization.json.JsonObject }
            .filter { e -> com.flagshipserver.app.core.pq.AuthState.credentialIn(session.state.body, (e["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "", now()) != null }
        val devices = creds.map { e ->
            val id = (e["id"] as kotlinx.serialization.json.JsonPrimitive).content
            val own = (e["label"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.let { l ->
                dir?.let { d -> runCatching { com.flagshipserver.app.core.pq.SubRoots.openCredentialLabel(d, session.accountId, id, l) }.getOrNull() }
            }
            val perms = com.flagshipserver.app.core.pq.CredentialSession.perms(e)
            val fingerprint = listOf(0, 4, 8, 12).joinToString(" ") { id.substring(it, it + 4) }
            DirectoryDevice(
                deviceId = id,
                displayName = own ?: kept[id] ?: FSStrings.get(R.string.device, AccountDeviceNames.platformLabel(null), fingerprint),
                platformClass = null,
                supportCode = fingerprint,
                createdAt = 0L,
                lastSeenAt = 0L,
                isCurrent = id == session.credId,
                isAdministrator = "admin" in perms,
                isRestricted = "use:directory" !in perms,
                isManaged = e["label"] != null,
                isLocked = false,
                kind = com.flagshipserver.app.core.pq.CredentialSession.str(e["kind"]) ?: "",
                custody = com.flagshipserver.app.core.pq.CredentialSession.str(e["custody"]) ?: "",
                permissions = perms,
                isCredential = true,
                personLevel = com.flagshipserver.app.core.pq.CredentialSession.str(e["person"])?.let { pid ->
                    (session.state.body["people"] as? kotlinx.serialization.json.JsonArray).orEmpty()
                        .mapNotNull { it as? kotlinx.serialization.json.JsonObject }
                        .firstOrNull { com.flagshipserver.app.core.pq.CredentialSession.str(it["id"]) == pid }
                        ?.let { com.flagshipserver.app.core.pq.CredentialSession.str(it["level"]) }
                },
            )
        }
        _state.value = State.Loaded(devices)
        cacheNames(name?.name ?: user, devices.firstOrNull { it.isCurrent }?.displayName)
    }

    suspend fun renameAccount(displayName: String): Boolean {
        if (com.flagshipserver.app.keystore.PhoneCredentialStore.shared.hasCredential()) {
            return runCatching {
                val dir = directoryKeyOrNull() ?: throw com.flagshipserver.app.keystore.NeedsAdminApproval("use:directory")
                val cd = credentialDirectory(FSStrings.get(R.string.rename_this_account)) ?: return false
                profileRevision = cd.writeDisplayName(dir, displayName, profileRevision).revision
                load()
                true
            }.getOrDefault(false)
        }
        val user = username() ?: return false
        val snapshot = directorySnapshot ?: return false
        val expected = snapshot.accountProfile?.revision ?: 0
        val revision = expected + 1
        val path = "/api/accounts/${user.lowercase()}/profile"
        return runCatching {
            val context = directoryContext("PUT", path)
            val admin = Keystore.adminSigningKey(FSStrings.get(R.string.rename_this_account))
            val signerPub = requireNotNull(Keystore.adminSigningPubHex())
            val ciphertext = AccountMetadata.encrypt(
                displayName,
                AccountMetadata.deriveAccountProfileKey(context.umk),
                AccountMetadataCoordinates(user, AccountMetadataRecordType.ACCOUNT_PROFILE, revision, 1),
            )
            val issuedAt = now()
            val signature = admin.sign(AccountMetadata.canonicalAccountProfile(
                user, revision, 1, ciphertext, issuedAt, signerPub,
            ))
            server.putAccountProfile(
                user, context.authorization,
                DirectoryProfileWriteRequest(
                    DirectoryProfileEnvelope(
                        user, revision = revision, keyVersion = 1,
                        nonceHex = ciphertext.nonceHex, ciphertextHex = ciphertext.ciphertextHex,
                        issuedAt = issuedAt, signerPubHex = signerPub,
                        signatureHex = HexUtil.encode(signature),
                    ),
                    expected,
                ),
            )
            load()
            true
        }.getOrDefault(false)
    }

    suspend fun renameCurrentDevice(displayName: String): Boolean {
        if (com.flagshipserver.app.keystore.PhoneCredentialStore.shared.hasCredential()) {
            return runCatching {
                val dir = directoryKeyOrNull() ?: throw com.flagshipserver.app.keystore.NeedsAdminApproval("use:directory")
                val cd = credentialDirectory(FSStrings.get(R.string.authorize_flagship)) ?: return false
                cd.writeOwnLabel(dir, displayName)
                load()
                true
            }.getOrDefault(false)
        }
        val user = username() ?: return false
        val active = profile() ?: return false
        val snapshot = directorySnapshot ?: return false
        val expected = snapshot.selfProfiles.firstOrNull { it.deviceId == active.deviceId }?.revision ?: 0
        val revision = expected + 1
        val path = "/api/accounts/${user.lowercase()}/devices/${active.deviceId}/profile"
        return runCatching {
            val context = directoryContext("PUT", path)
            val signer = Keystore.accountDeviceSigner(context.umk, user, active.deviceId)
            val signerPub = HexUtil.encode(Keystore.accountDevicePublicKey(context.umk, user, active.deviceId))
            val ciphertext = AccountMetadata.encrypt(
                displayName,
                AccountMetadata.deriveDeviceDirectoryKey(context.umk),
                AccountMetadataCoordinates(user, AccountMetadataRecordType.DEVICE_SELF_PROFILE, revision, 1, active.deviceId),
            )
            val issuedAt = now()
            val signature = signer.sign(AccountMetadata.canonicalDeviceSelfProfile(
                user, active.deviceId, revision, 1, ciphertext, issuedAt, signerPub,
            ))
            server.putDeviceSelfProfile(
                user, active.deviceId, context.authorization,
                DirectoryProfileWriteRequest(
                    DirectoryProfileEnvelope(
                        user, active.deviceId, revision, 1,
                        ciphertext.nonceHex, ciphertext.ciphertextHex,
                        issuedAt, signerPub, HexUtil.encode(signature),
                    ),
                    expected,
                ),
            )
            load()
            true
        }.getOrDefault(false)
    }

    private data class DirectoryContext(val umk: ByteArray, val authorization: AccountDirectoryAuthorization)

    private suspend fun directoryContext(method: String, path: String): DirectoryContext {
        val user = requireNotNull(username())
        val active = requireNotNull(profile())
        val umk = Keystore.currentUmkSeed()
        val signer = Keystore.accountDeviceSigner(umk, user, active.deviceId)
        val signerPub = HexUtil.encode(Keystore.accountDevicePublicKey(umk, user, active.deviceId))
        val requestId = AccountMetadata.generateDeviceId()
        val issuedAt = now()
        val signature = signer.sign(AccountMetadata.canonicalDirectoryRequest(
            user, active.deviceId, signerPub, method, path, requestId, issuedAt,
        ))
        return DirectoryContext(umk, AccountDirectoryAuthorization(
            active.deviceId, signerPub, requestId, issuedAt, HexUtil.encode(signature),
        ))
    }
}
