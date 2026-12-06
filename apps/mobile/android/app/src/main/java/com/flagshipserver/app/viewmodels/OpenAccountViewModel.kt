// Phase 2 (login redesign) — OPEN ACCOUNT.
//
// Account creation is decoupled from server provisioning. Picking a
// username opens the *account*: ensure the UMK exists, derive the IRK,
// run the STANDALONE username claim (POST /api/username/claim) — NOT the
// one buried in CreateServer's registerControlPlane — name this device,
// then complete onboarding with ZERO pods so Home lands on the
// "add your first server" empty state. A server (pod) is a separate,
// later, repeatable resource added from Home.
//
// Mirror of the iOS open-account step (FlagshipUI/Onboarding +
// CreateServerViewModel claim extraction). The 32-byte seed
// Keystore.loadOrCreateUmkSeed mints backs the IRK HKDF, matching the iOS
// CryptoKit code-path; it is sealed under the session key the unlock prompt
// opens from an auth-bound AndroidKeyStore key (SeedVault).
//
// See docs/login-and-account-redesign.md (principles 1 + 6, Phase 2).

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.UsernameClaimRequest
import com.flagshipserver.app.api.AccountBootstrapRequest
import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.UsernameClaim
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface OpenAccountPhase {
    /** Editing the device name; the primary button is armed. */
    data object Ready : OpenAccountPhase
    /** UMK ensure → claim → completeOnboarding in flight. */
    data object Working : OpenAccountPhase
    /** Claim succeeded + onboarding completed; the host should finish. */
    data object Opened : OpenAccountPhase
    /** Claim or key generation failed; render the message inline. */
    data class Failed(val message: String) : OpenAccountPhase
}

class OpenAccountViewModel(
    private val server: FlagshipServerClient,
    private val app: AppState,
    /** The handle resolved + verified-available on ChooseUsername. */
    val username: String,
    /** Wall-clock injectable for deterministic canonical-bytes tests. */
    private val now: () -> Long = { System.currentTimeMillis() },
    /** Open the key session before the account seed and admin root are
     *  minted: the unlock prompt carries the session key's cipher, so both are
     *  sealed under it from the start (SeedVault) instead of waiting in the old
     *  storage for the next unlock. Behind a seam because the JVM test path has
     *  no AndroidKeyStore; the seed + claim are exercised verbatim either way. */
    private val openKeySession: suspend () -> Unit = {
        Keystore.ensureUnlocked(FSStrings.get(R.string.open_your_flagship_account))
    },
    /** The authorization state's genesis for this account (its credential made and kept first). A seam: the JVM test
     *  path has no AndroidKeyStore to wrap the credential in. */
    private val foundGenesis: suspend (username: String, umk: ByteArray) -> String = { u, umk ->
        com.flagshipserver.app.core.AccountFounder.genesis(u, umk, FSStrings.get(R.string.open_your_flagship_account))
    },
    /** Writes the credential's account and device names after sign-up; the default does nothing for a mock server. */
    private val publishNames: suspend (accountName: String, deviceName: String) -> Unit = { a, d ->
        if (server is com.flagshipserver.app.api.LiveFlagshipServerClient) {
            com.flagshipserver.app.core.AccountFounder.publishNames(
                com.flagshipserver.app.core.pq.AuthStateClient(), a, d, FSStrings.get(R.string.open_your_flagship_account))
        }
    },
) : ViewModel() {

    /** The device id and grant id this sign-up presents, minted once and reused
     *  on every retry. `.com` treats a bootstrap repeated under the same keys,
     *  device and grant as "already created", but a FRESH device id makes it
     *  register a second primary device for the account — one phone, two
     *  device records — so a retry after a transport blip must not re-mint them. */
    private var pendingIdentity: Pair<String, String>? = null

    private val _phase = MutableStateFlow<OpenAccountPhase>(OpenAccountPhase.Ready)
    val phase: StateFlow<OpenAccountPhase> = _phase.asStateFlow()

    /** Default, user-overridable, human-readable device name: the name in
     *  Android Settings, else the model (DeviceDisplayName, passed in by the
     *  host since a pure VM can't read them); else "<username>'s phone". */
    fun defaultDeviceName(deviceModel: String?): String =
        deviceModel?.takeIf { it.isNotBlank() } ?: FSStrings.get(R.string.s_phone, username)

    fun defaultAccountName(): String = username.split("-").joinToString(" ") {
        it.replaceFirstChar(Char::uppercase)
    }

    /**
     * Mint the account keys and create the account at `.com` under [username]: everything
     * [openAccount] does before onboarding. "Choose your own account name" creates the account this
     * way and onboards only after its rename, so neither the PQ binding nor the voi.ci intro starts
     * under the suggested name. Safe to retry (the same device id and grant id are reused).
     */
    suspend fun createAccount(deviceName: String, accountName: String = defaultAccountName()): CreatedAccount {
        val label = deviceName.trim().ifEmpty { defaultDeviceName(null) }
        run {
            // 0. Multi-profile keying (W3) — point the Keystore at THIS
            //    cloud's per-profile device-key slot BEFORE any key gen,
            //    so opening a SECOND account mints a fresh UMK in its own
            //    slot instead of clobbering the first profile's. The
            //    profileId is the lowercased username (Keystore
            //    normalizes). For the first/only profile this resolves to
            //    the legacy default slot only when no prior profile
            //    exists; here we always key by the explicit cloud so
            //    additional accounts never collide.
            Keystore.setActiveProfile(username)

            // 1. Ensure the UMK exists (the 32-byte seed that backs the IRK
            //    HKDF), sealed under the session key the prompt just opened.
            openKeySession()
            val umk = Keystore.loadOrCreateUmkSeed()

            // 1b. Slice D — mint this account's ADMIN MASTER ROOT on the FIRST
            //    device, immediately after the UMK. A fresh random Ed25519
            //    keypair (NOT UMK-derived), sealed device-local; this device
            //    holds it ⇒ it is admin by default. Its pubkey is published to
            //    `.com` in the claim below + pinned into every recipe AuthCode.
            val adminRootPubHex = Keystore.generateAdminRoot()
            Keystore.setAdminRootPin(adminRootPubHex)

            // 2. Derive the IRK + standalone claim. Compute the public
            //    half from the just-derived versioned seed (the canonical
            //    source under the active IRK version).
            val issuedAt = now()
            val irk = Keystore.deriveIRK(FSStrings.get(R.string.open_your_flagship_account))
            val version = Keystore.currentIrkVersion()
            val irkSeed = Keystore.requireIrkSeedForVersion(version)
            val irkPubHex = HexUtil.encode(
                Ed25519Sign.KeyPair.newKeyPairFromSeed(irkSeed).publicKey,
            )
            val aidPubHex = HexUtil.encode(com.flagshipserver.app.core.ServerKeys.deriveAccountIdPub(umk))
            val claimSig = HexUtil.encode(
                irk.sign(
                    UsernameClaim.canonicalBytes(
                        username = username,
                        irkPubHex = irkPubHex,
                        aidPubHex = aidPubHex,
                        adminRootPubHex = adminRootPubHex,
                        issuedAt = issuedAt,
                    ),
                ),
            )
            val normalizedAccountName = AccountMetadata.validateDisplayName(accountName)
            val normalizedDeviceName = AccountMetadata.validateDisplayName(label)
            val identity = pendingIdentity
                ?: (AccountMetadata.generateDeviceId() to java.util.UUID.randomUUID().toString().lowercase())
            pendingIdentity = identity
            val deviceId = identity.first
            // A random device key (docs/account-key-rotation.md): one derived from the UMK would let anyone
            // holding the account key sign as this admin device. Kept on the device before `.com` sees it, and
            // the same one on a retry.
            val deviceSeed = Keystore.loadOrCreateAccountDeviceSeed(deviceId)
            Keystore.markAccountDeviceKeyRandom()
            Keystore.setAccountKeyEpoch(0)
            val deviceKey = Ed25519Sign(deviceSeed)
            val devicePubHex = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(deviceSeed).publicKey)
            val adminRoot = Keystore.adminRootKey(FSStrings.get(R.string.authorize_your_private_account_name))
            val accountCiphertext = AccountMetadata.encrypt(
                normalizedAccountName,
                AccountMetadata.deriveAccountProfileKey(umk),
                AccountMetadataCoordinates(username, AccountMetadataRecordType.ACCOUNT_PROFILE, 1, 1),
            )
            val accountSignature = HexUtil.encode(adminRoot.sign(AccountMetadata.canonicalAccountProfile(
                username, 1, 1, accountCiphertext, issuedAt, adminRootPubHex,
            )))
            val deviceCiphertext = AccountMetadata.encrypt(
                normalizedDeviceName,
                AccountMetadata.deriveDeviceDirectoryKey(umk),
                AccountMetadataCoordinates(username, AccountMetadataRecordType.DEVICE_SELF_PROFILE, 1, 1, deviceId),
            )
            val deviceSignature = HexUtil.encode(deviceKey.sign(AccountMetadata.canonicalDeviceSelfProfile(
                username, deviceId, 1, 1, deviceCiphertext, issuedAt, devicePubHex,
            )))
            val scopes = SIGNUP_SCOPES
            val grantId = identity.second
            val expiresAt = issuedAt + 90L * 24 * 3_600_000
            val grantBytes = listOf(
                "flagship/device-capability-grant/v2", grantId, username, deviceId, devicePubHex,
                scopes.joinToString(","), issuedAt.toString(), expiresAt.toString(),
            ).joinToString("|").toByteArray()
            // The authorization state's first entry: this phone's own admin credential (Q01 P48).
            val genesis = foundGenesis(username, umk)
            server.bootstrapAccount(AccountBootstrapRequest(
                claim = AccountBootstrapRequest.Claim(
                    UsernameClaimRequest.Inner(username, irkPubHex, issuedAt), claimSig,
                ),
                aidPub = aidPubHex,
                adminRootPub = adminRootPubHex,
                device = AccountBootstrapRequest.Device(deviceId, devicePubHex, "android"),
                grant = AccountBootstrapRequest.Grant(
                    grantId, username, deviceId, devicePubHex, scopes, issuedAt, expiresAt,
                    HexUtil.encode(adminRoot.sign(grantBytes)),
                    pqSignature = com.flagshipserver.app.keystore.QuantumSafetyService.grantCompanion(
                        username, "admin-root", grantBytes, adminRoot, adminRootPubHex, requireBound = false,
                    ),
                ),
                accountProfile = AccountBootstrapRequest.Profile(
                    username, revision = 1, keyVersion = 1,
                    nonceHex = accountCiphertext.nonceHex, ciphertextHex = accountCiphertext.ciphertextHex,
                    issuedAt = issuedAt, signerPubHex = adminRootPubHex, signatureHex = accountSignature,
                ),
                deviceProfile = AccountBootstrapRequest.Profile(
                    username, deviceId, 1, 1, deviceCiphertext.nonceHex, deviceCiphertext.ciphertextHex,
                    issuedAt, devicePubHex, deviceSignature,
                ),
                authState = genesis,
            ))
            publishNames(normalizedAccountName, normalizedDeviceName)

            return CreatedAccount(username, deviceId, grantId, normalizedAccountName, normalizedDeviceName)
        }
    }

    /**
     * Ensure the UMK, run the STANDALONE username claim, record the
     * device name, then complete onboarding with an EMPTY pod set.
     *
     * Idempotent on retry: claimUsername is idempotent for the same
     * (username, irkPub); calling it twice from the same device key is a
     * no-op server-side, so a tapped-twice / retried open is safe.
     */
    suspend fun openAccount(deviceName: String, accountName: String = defaultAccountName()) {
        if (_phase.value == OpenAccountPhase.Working || _phase.value == OpenAccountPhase.Opened) return
        _phase.value = OpenAccountPhase.Working
        try {
            val created = createAccount(deviceName, accountName)
            finishOnboarding(app, created)
            // Bind the new IRK, admin root and device key to ML-DSA-65 keys, in the background.
            com.flagshipserver.app.keystore.PqIdentityUpgrade.trigger()
            _phase.value = OpenAccountPhase.Opened
        } catch (t: Throwable) {
            _phase.value = OpenAccountPhase.Failed(UserErrorText.of(t, FSStrings.get(R.string.couldnt_open_your_account_try_again)))
        }
    }

    companion object {
        /** The founding device's grant scopes, in the order they are signed. */
        val SIGNUP_SCOPES = listOf(
            "browse", "install-service", "vibe-code", "add-device", "manage-services",
            "revoke-others", "admin", "view-directory",
        )

        /**
         * Open the account with ZERO servers (Home's empty state) and name this device. No backup
         * step after creating (owner, 2026-11-21): the voi.ci intro is the one onboarding step;
         * backup is offered on Home.
         */
        fun finishOnboarding(app: AppState, created: CreatedAccount) {
            app.armVoiciIntro(created.username)
            app.completeOnboarding(username = created.username, pods = emptyList())
            // completeOnboarding upserts the profile with the (absent) device-capability label;
            // re-upsert with the human-readable names so Settings / multi-profile read them back.
            val active = app.activeProfile
            if (active != null) app.addProfile(
                active.copy(
                    deviceId = created.deviceId,
                    accountDisplayName = created.accountDisplayName,
                    deviceDisplayName = created.deviceDisplayName,
                ),
                setActive = true,
            )
        }
    }
}

/** An account [OpenAccountViewModel.createAccount] made: this device's id and its first grant's id. */
data class CreatedAccount(
    val username: String,
    val deviceId: String,
    val grantId: String,
    val accountDisplayName: String,
    val deviceDisplayName: String,
)
