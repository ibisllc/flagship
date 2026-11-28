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
import com.flagshipserver.app.api.DirectoryManagedProfileEnvelope
import com.flagshipserver.app.api.DirectoryManagedProfileWriteRequest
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
    }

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

    /** What "Remove from account" ended in (docs/revocation-ui.md). A later "Could someone else unlock this
     *  device?" step slots in before [removeFromAccount] without changing its callers. */
    sealed interface RemoveOutcome {
        data object Removed : RemoveOutcome

        /** [reason] is the sentence a person reads (UserErrorText), never a transport string. */
        data class Failed(val reason: String) : RemoveOutcome
    }

    /**
     * Remove another device from the account: `.com` revokes its identity, grants and push tokens and wakes it to
     * erase its keys. Never this device (Settings' "Remove this device" is that).
     */
    suspend fun removeFromAccount(device: DirectoryDevice): RemoveOutcome {
        val fallback = FSStrings.get(R.string.check_your_connection_and_try_again)
        val user = username() ?: return RemoveOutcome.Failed(fallback)
        if (device.isCurrent) return RemoveOutcome.Failed(fallback)
        val path = "/api/accounts/${user.lowercase()}/devices/${device.deviceId}"
        return removing(fallback) {
            val context = directoryContext("DELETE", path)
            server.revokeAccountDevice(user, device.deviceId, context.authorization)
            runCatching { load() }
        }
    }

    companion object {
        /** Run a removal; a failure becomes the sentence a person reads, falling back to [fallback]. */
        internal suspend fun removing(fallback: String, call: suspend () -> Unit): RemoveOutcome = try {
            call()
            RemoveOutcome.Removed
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            RemoveOutcome.Failed(UserErrorText.of(t, fallback, where = "remove-device"))
        }
    }

    suspend fun renameAccount(displayName: String): Boolean {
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

    suspend fun setManagedName(deviceId: String, displayName: String, locked: Boolean): Boolean {
        val user = username() ?: return false
        val snapshot = directorySnapshot ?: return false
        val expected = snapshot.managedProfiles.firstOrNull { it.deviceId == deviceId }?.revision ?: 0
        val revision = expected + 1
        val path = "/api/accounts/${user.lowercase()}/devices/$deviceId/managed-profile"
        return runCatching {
            val context = directoryContext("PUT", path)
            val admin = Keystore.adminSigningKey(FSStrings.get(R.string.manage_this_device_name))
            val signerPub = requireNotNull(Keystore.adminSigningPubHex())
            val ciphertext = AccountMetadata.encrypt(
                displayName,
                AccountMetadata.deriveDeviceDirectoryKey(context.umk),
                AccountMetadataCoordinates(user, AccountMetadataRecordType.DEVICE_MANAGED_PROFILE, revision, 1, deviceId),
            )
            val issuedAt = now()
            val signature = admin.sign(AccountMetadata.canonicalDeviceManagedProfile(
                user, deviceId, revision, 1, ciphertext, locked, issuedAt, signerPub,
            ))
            server.putDeviceManagedProfile(
                user, deviceId, context.authorization,
                DirectoryManagedProfileWriteRequest(
                    DirectoryManagedProfileEnvelope(
                        user, deviceId, revision, 1,
                        ciphertext.nonceHex, ciphertext.ciphertextHex,
                        locked, issuedAt, signerPub, HexUtil.encode(signature),
                    ),
                    expected,
                ),
            )
            load()
            true
        }.getOrDefault(false)
    }

    suspend fun removeManagedName(deviceId: String): Boolean {
        val user = username() ?: return false
        val expected = directorySnapshot?.managedProfiles?.firstOrNull { it.deviceId == deviceId }?.revision ?: return false
        val path = "/api/accounts/${user.lowercase()}/devices/$deviceId/managed-profile"
        return runCatching {
            Keystore.adminRootKey(FSStrings.get(R.string.remove_the_managed_device_name))
            val context = directoryContext("DELETE", path)
            server.deleteDeviceManagedProfile(user, deviceId, context.authorization, expected)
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
