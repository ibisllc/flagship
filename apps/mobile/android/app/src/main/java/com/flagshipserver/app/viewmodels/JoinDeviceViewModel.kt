// Phase 3b — INCOMING side of cross-device QR pairing.
//
// A collaborator's OWN phone joins a multi-device account by scanning the
// admin's pairing QR (or opening the App-Links deeplink). It is the
// doorway that receives the account keys out-of-band:
//
//   1. parse the JoinLink (sid + admin ephemeral X25519 pub) from the
//      scanned QR / deeplink.
//   2. mint a FRESH ephemeral X25519 keypair (for the SAS) AND a FRESH
//      device Ed25519 keypair (its device identity — what the admit
//      binds). Connect to the relay + send the hello
//      [x25519 pub || device pub].
//   3. derive the SAS from the two ephemeral pubkeys; show it; the USER
//      verifies it matches the admin's screen, then calls [verifyAndJoin].
//   4. await the sealed bundle; AEAD-open it; VERIFY the admit signature
//      under the account's CURRENT IRK pub (resolved via
//      getAccountIrkPub) and that it binds OUR device pubkey.
//   5. install the recovered UMK into a NEW per-profile slot (NEVER
//      clobbering an existing profile), register push, POST the admit to
//      .com (lands QUARANTINED), and addProfile(setActive = true).
//      Surface the 14-day quarantine.
//
// The new device is NON-ADMIN (server enforces revoke-others + admin
// reach via the quarantine window). Both pairing windows are FLAG_SECURE
// + carry a risk warning. Mock relay seam in tests; live Credential
// Manager is NOT involved.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.api.DeviceAdmitRequest
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.PushTokenRegisterRequest
import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.DeviceAdmit
import com.flagshipserver.app.core.DeviceAdmitClaim
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.IncomingPairingRelay
import com.flagshipserver.app.core.JoinLink
import com.flagshipserver.app.core.PairingBundle
import com.flagshipserver.app.core.DeviceCapabilityGrant
import com.flagshipserver.app.core.Profile
import com.flagshipserver.app.core.QrSession
import com.flagshipserver.app.core.RateLimitedException
import com.flagshipserver.app.keystore.Keystore
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Incoming join state machine. */
sealed interface JoinDevicePhase {
    /** Connecting to the relay + sending hello; waiting for the SAS. */
    data object Connecting : JoinDevicePhase

    /** SAS derived. The USER verifies it matches the admin's screen,
     *  then calls [JoinDeviceViewModel.verifyAndJoin]. */
    data class VerifySas(val matchCode: String) : JoinDevicePhase

    /** Receiving + opening the bundle, installing the UMK, admitting. */
    data object Joining : JoinDevicePhase

    /** Joined — the account is open as a fresh, QUARANTINED, non-admin
     *  device. Carries the quarantine deadline so the host surfaces the
     *  countdown. */
    data class Joined(val quarantineUntil: Long?) : JoinDevicePhase

    /** A real failure (bad QR, MitM tag-fail, forged admit, …). */
    data class Failed(val message: String) : JoinDevicePhase
}

/**
 * Drives the incoming join. Construct with the parsed [joinLink], the
 * relay transport, the server client, and the AppState.
 */
class JoinDeviceViewModel(
    private val joinLink: JoinLink,
    private val relay: IncomingPairingRelay,
    private val server: FlagshipServerClient,
    private val app: AppState,
    /** This phone's push token as `platform to providerToken` (FCM or UnifiedPush), or null when it has none:
     *  the join then registers no push and the phone registers once its transport hands it a token. */
    private val pushToken: suspend () -> Pair<String, String>? = { null },
    private val now: () -> Long = { System.currentTimeMillis() },
) : ViewModel() {

    private val _phase = MutableStateFlow<JoinDevicePhase>(JoinDevicePhase.Connecting)
    val phase: StateFlow<JoinDevicePhase> = _phase.asStateFlow()

    /** Our ephemeral X25519 session (for the SAS + kEnc). */
    private val session = QrSession.fresh()

    /** Device pairing v2: an X-Wing key for this pairing only; the account root comes back sealed to it. */
    private val pairingKem = com.flagshipserver.app.core.pq.DevicePairingPq.freshPairingKem()

    /** Our FRESH device identity keypair (Ed25519). The admit binds its
     *  pubkey; we generate it independent of any profile so the join is a
     *  genuinely new device. */
    private val deviceKeyPair = Ed25519Sign.KeyPair.newKeyPair()
    private val devicePubHex: String get() = HexUtil.encode(deviceKeyPair.publicKey)
    private val deviceId = AccountMetadata.generateDeviceId()
    private var confirmedDisplayName: String? = null

    fun confirmDisplayName(name: String) {
        confirmedDisplayName = AccountMetadata.validateDisplayName(name)
    }

    /**
     * Connect to the relay, send the hello (x25519 pub || device pub),
     * derive the SAS, and surface it for the user to verify.
     */
    suspend fun start() {
        _phase.value = JoinDevicePhase.Connecting
        try {
            val helloKey = com.flagshipserver.app.core.pq.DevicePairingPq.joinHelloKey(session.phonePubKey, pairingKem.publicKey)
            val hello = helloKey + deviceKeyPair.publicKey + requireNotNull(HexUtil.decode(deviceId))
            relay.attachSession(session, joinLink.adminPubKey)
            relay.connectAndHello(joinLink.sid, hello)
            val matchCode = session.pairV2(joinLink.adminPubKey, pairingKem.publicKey)
            _phase.value = JoinDevicePhase.VerifySas(matchCode)
        } catch (t: Throwable) {
            _phase.value = JoinDevicePhase.Failed(humanize(t))
        }
    }

    /**
     * The user confirmed the SAS matches. Receive + open the sealed
     * bundle, verify the admit, install the UMK into a NEW profile, and
     * admit this device to .com.
     */
    suspend fun verifyAndJoin() {
        _phase.value = JoinDevicePhase.Joining
        try {
            val deviceDisplayName = requireNotNull(confirmedDisplayName) {
                FSStrings.get(R.string.confirm_this_devices_account_specific_name)
            }
            val (ct, nonce) = relay.awaitDelivery()
            // AEAD-open under the relay kEnc. A bad tag throws — that's a
            // MitM / wrong-peer; we surface it as a failure (NOT a join).
            val inner = session.open(ct, nonce)
            val plain = com.flagshipserver.app.core.pq.DevicePairingPq.openBundle(
                kemSeed = pairingKem.secretKey,
                adminX25519 = joinLink.adminPubKey,
                incomingX25519 = session.phonePubKey,
                deviceIdHex = deviceId,
                sealed = inner,
            )
            pairingKem.secretKey.fill(0)
            val bundle = PairingBundle.fromJsonBytes(plain)

            // 1. The admit MUST bind OUR fresh device pubkey — a captured
            //    admit can't be re-aimed at us.
            if (!bundle.admit.newDevicePubHex.equals(devicePubHex, ignoreCase = true) ||
                bundle.admit.deviceId != deviceId) {
                _phase.value = JoinDevicePhase.Failed(
                    FSStrings.get(R.string.this_invite_was_issued_for_a),
                )
                return
            }

            // 2. VERIFY the admit signature under the account's CURRENT
            //    IRK pub (the vouch). Resolve it from .com — the admin
            //    holds that key. A forged / wrong-key admit fails closed.
            val irkPub = HexUtil.decode(server.getAccountIrkPub(bundle.admit.username))
                ?: throw IllegalStateException("account IRK pub is not valid hex")
            val admitSig = HexUtil.decode(bundle.admitSig)
                ?: throw IllegalStateException("admit signature is not valid hex")
            val admitForVerify = DeviceAdmit(
                username = bundle.admit.username,
                deviceId = bundle.admit.deviceId,
                newDevicePubHex = bundle.admit.newDevicePubHex.lowercase(),
                issuedAt = bundle.admit.issuedAt,
            )
            // An admin vouches (the admin root or an admin's own device key, both named by the SAS-checked bundle),
            // or the account key from an app that predates that.
            val admitSigners = listOfNotNull(
                irkPub,
                bundle.adminRootPubHex?.lowercase()?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }?.let(HexUtil::decode),
                bundle.admitSignerPubHex?.lowercase()?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }?.let(HexUtil::decode),
            )
            if (admitSigners.none { DeviceAdmitClaim.verify(admitForVerify, admitSig, it) }) {
                _phase.value = JoinDevicePhase.Failed(
                    FSStrings.get(R.string.couldnt_verify_the_invite_this_device),
                )
                return
            }

            val grant = bundle.grant
            val grantSig = HexUtil.decode(bundle.grantSignature)
                ?: throw IllegalStateException("device grant signature is not valid hex")
            if (!grant.username.equals(bundle.admit.username, ignoreCase = true) ||
                grant.deviceId != deviceId ||
                !grant.devicePubHex.equals(devicePubHex, ignoreCase = true) ||
                "view-directory" !in grant.scopes) {
                _phase.value = JoinDevicePhase.Failed(FSStrings.get(R.string.the_device_permission_grant_was_malformed))
                return
            }
            // The admin root, from the SAS-checked bundle: an old admin's sealed root, else the root's public key
            // a current admin sends. An admin-root grant verifies under it, and this device pins it as the root it
            // checks account-key changes under (docs/account-key-rotation.md).
            val bundleRoot = bundle.wrappedAdminRoot?.let(HexUtil::decode)?.let {
                Ed25519Sign.KeyPair.newKeyPairFromSeed(it).publicKey
            } ?: bundle.adminRootPubHex?.lowercase()?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }?.let(HexUtil::decode)
            val grantAuthority = when (grant.signerRoot) {
                "membership" -> irkPub
                "admin-root" -> bundleRoot
                else -> null
            }
            // Never `.com`'s word alone: a bundle from before the root's public key rode along leaves the device
            // unpinned, and it is added again when the account key changes.
            val pinnedRoot = bundleRoot
            if (grantAuthority == null || !DeviceCapabilityGrant.verify(
                    grantSig, grantAuthority, grant.grantId, grant.username,
                    grant.deviceId, grant.devicePubHex, grant.scopes,
                    grant.issuedAt, grant.expiresAt,
                )) {
                _phase.value = JoinDevicePhase.Failed(
                    FSStrings.get(R.string.the_device_permission_grant_couldnt_be),
                )
                return
            }

            val umkSeed = HexUtil.decode(bundle.umkSeedHex)
                ?: throw IllegalStateException("UMK seed is not valid hex")
            require(umkSeed.size == 32) { "UMK seed must be 32 bytes" }

            // 3. Multi-profile keystore (#9): point the Keystore at THIS
            //    account's per-profile slot BEFORE installing the UMK, so
            //    a phone that already holds OTHER profiles keeps them
            //    intact. installUmk into the new slot ⇒ never clobbers.
            val cloudName = bundle.admit.username
            Keystore.setActiveProfile(cloudName)
            Keystore.installUmk(umkSeed)
            // The account's IRK is the one `.com` serves (it verified the admit
            // above), whichever client made it: an account made on the webapp
            // or iOS doesn't hold this app's v1. Adopt it, so this device's IRK
            // signatures verify. Not found: keep this app's v1, as before.
            com.flagshipserver.app.keystore.IrkLineage.findRegistered(umkSeed, HexUtil.encode(irkPub))
                ?.let { Keystore.adoptRegisteredIrk(it) }
            Keystore.storeAccountDeviceSeed(deviceId, deviceKeyPair.privateKey)
            Keystore.markAccountDeviceKeyRandom()
            pinnedRoot?.let { Keystore.setAdminRootPin(HexUtil.encode(it)) }

            // 3b. Slice D (D-4) — if the admin PROMOTED this device (sealed the
            //     admin master root into the bundle), unwrap + store it
            //     device-local so this device becomes a bare-root admin. Mirrors
            //     the UMK-in-bundle path above; the seal is the AEAD around the
            //     whole bundle, so a valid decrypt here IS the proof the admin
            //     authorized it. Absent (the default) ⇒ a plain non-admin join.
            bundle.wrappedAdminRoot?.let { rootHex ->
                val rootSeed = HexUtil.decode(rootHex)
                    ?: throw IllegalStateException("admin root seed is not valid hex")
                require(rootSeed.size == 32) { "admin root seed must be 32 bytes" }
                Keystore.importAdminRoot(rootSeed)
            }

            // 4. Register push for the new profile, then POST the admit to
            //    .com. The Worker verifies the admit under the account IRK
            //    and admits us QUARANTINED. The register signature is
            //    carried (the admit is the IRK's consent).
            val push = Keystore.loadOrCreatePushX25519()
            val pushPubHex = HexUtil.encode(push.publicKey)
            val issuedAt = now()
            val token = pushToken()?.takeIf { it.second.isNotBlank() }
            val registration = token?.let { (platform, providerToken) ->
                val canonical = com.flagshipserver.app.core.PushTokenRegister.canonicalBytes(
                    username = cloudName,
                    deviceId = deviceId,
                    platform = platform,
                    providerToken = providerToken,
                    pushX25519PubHex = pushPubHex,
                    issuedAt = issuedAt,
                )
                PushTokenRegisterRequest.Inner(
                    username = cloudName,
                    deviceId = deviceId,
                    platform = platform,
                    providerToken = providerToken,
                    pushX25519Pub = pushPubHex,
                    issuedAt = issuedAt,
                ) to HexUtil.encode(Ed25519Sign(deviceKeyPair.privateKey).sign(canonical))
            }
            val profileIssuedAt = now()
            val profileCiphertext = AccountMetadata.encrypt(
                displayName = deviceDisplayName,
                keyBytes = AccountMetadata.deriveDeviceDirectoryKey(umkSeed),
                coordinates = AccountMetadataCoordinates(
                    accountId = cloudName,
                    deviceId = deviceId,
                    recordType = AccountMetadataRecordType.DEVICE_SELF_PROFILE,
                    revision = 1,
                    keyVersion = 1,
                ),
            )
            val profileSignature = Ed25519Sign(deviceKeyPair.privateKey).sign(
                AccountMetadata.canonicalDeviceSelfProfile(
                    cloudName, deviceId, 1, 1, profileCiphertext,
                    profileIssuedAt, devicePubHex,
                ),
            )

            val resp = server.admitDevice(
                account = cloudName,
                req = DeviceAdmitRequest(
                    admit = DeviceAdmitRequest.AdmitEnvelope(
                        username = bundle.admit.username,
                        deviceId = bundle.admit.deviceId,
                        newDevicePubHex = bundle.admit.newDevicePubHex.lowercase(),
                        issuedAt = bundle.admit.issuedAt,
                    ),
                    admitSig = bundle.admitSig.lowercase(),
                    grant = DeviceAdmitRequest.Grant(
                        grantId = grant.grantId,
                        username = grant.username,
                        deviceId = grant.deviceId,
                        devicePubHex = grant.devicePubHex,
                        scopes = grant.scopes,
                        issuedAt = grant.issuedAt,
                        expiresAt = grant.expiresAt,
                        signerRoot = grant.signerRoot,
                    ),
                    grantSignature = bundle.grantSignature.lowercase(),
                    grantPqSignature = bundle.grantPqSignature,
                    profile = com.flagshipserver.app.api.AccountBootstrapRequest.Profile(
                        accountId = cloudName,
                        deviceId = deviceId,
                        revision = 1,
                        keyVersion = 1,
                        nonceHex = profileCiphertext.nonceHex,
                        ciphertextHex = profileCiphertext.ciphertextHex,
                        issuedAt = profileIssuedAt,
                        signerPubHex = devicePubHex,
                        signatureHex = HexUtil.encode(profileSignature),
                    ),
                    request = registration?.first,
                    signature = registration?.second,
                    platformClass = if (registration == null) "android" else null,
                ),
            )
            Keystore.setPushTokenId(resp.tokenId)

            // 5. Add the profile alongside any existing ones + make it
            //    active. The new device is NON-ADMIN (no admin label);
            //    the server enforces the quarantine.
            app.addProfile(
                Profile(
                    cloudName = cloudName,
                    accountId = cloudName,
                    deviceId = deviceId,
                    createdAt = now(),
                ),
                setActive = true,
            )

            // Bind this device's new key (and the admin root, if it came along) to ML-DSA-65.
            com.flagshipserver.app.keystore.PqIdentityUpgrade.trigger()
            _phase.value = JoinDevicePhase.Joined(resp.quarantineUntil)
        } catch (t: Throwable) {
            _phase.value = JoinDevicePhase.Failed(humanize(t))
        } finally {
            relay.close()
        }
    }

    fun cancel() {
        relay.close()
    }

    private fun humanize(t: Throwable): String {
        RateLimitedException.messageOf(t)?.let { return it }
        val m = t.message?.lowercase().orEmpty()
        return when {
            m.contains("tag mismatch") || m.contains("aead") || m.contains("bad") && m.contains("tag") ->
                FSStrings.get(R.string.couldnt_decrypt_the_invite_the_codes)
            m.contains("401") || m.contains("invalid admit") ->
                FSStrings.get(R.string.the_account_rejected_this_invite_ask)
            else -> UserErrorText.of(t, FSStrings.get(R.string.couldnt_join_start_over))
        }
    }
}
