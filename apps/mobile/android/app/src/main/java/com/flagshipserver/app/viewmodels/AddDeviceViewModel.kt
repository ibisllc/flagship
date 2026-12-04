// Phase 3b — ADMIN side of cross-device QR pairing.
//
// Settings → Devices → Add device. The admin (an existing device that
// holds the account IRK) vouches for a collaborator's OWN phone:
//
//   1. mint a relay session id + a fresh ephemeral X25519 keypair;
//      render the join universal link as a QR
//      (https://flagshipserver.com/join?sid=…&pk=…).
//   2. open the relay; BLOCK until the incoming device connects + sends
//      its fresh device pubkey + its ephemeral X25519 pubkey.
//   3. derive the SAS from the two ephemeral pubkeys; show it; the admin
//      verbally confirms it matches the incoming device's screen.
//   4. on confirm: build a DeviceAdmit binding the incoming device's
//      FRESH device pubkey, sign it with the ACCOUNT IRK, seal
//      { umkSeedHex, admit, admitSig } under the relay kEnc, and deliver.
//
// The QR + scan windows are FLAG_SECURE (no screenshots) and the relay
// session is short-lived + single-use; both surfaces carry a risk
// warning. The vouched device joins QUARANTINED (server-enforced 14-day
// non-admin window) — see the incoming JoinDeviceViewModel + the v1.2
// quarantine.
//
// Mock relay seam only in tests; live CredentialManager is NOT involved.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.flagshipserver.app.core.AdminPairingRelay
import com.flagshipserver.app.core.Variant
import com.flagshipserver.app.core.DeviceAdmit
import com.flagshipserver.app.core.DeviceAdmitClaim
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.JoinLink
import com.flagshipserver.app.core.PairingBundle
import com.flagshipserver.app.core.PairingGrant
import com.flagshipserver.app.core.QrSession
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** L10 — anti-double-tap window (ms) before the "codes match" Confirm un-gates.
 *  Mirrors the iOS AddDeviceViewModel 600ms `gateExpired` window. */
const val SAS_CONFIRM_GATE_MS: Long = 600

/** Admin add-device state machine. */
sealed interface AddDevicePhase {
    /** QR rendered; waiting for the incoming device to scan + connect. */
    data class ShowingQr(val joinUrl: String) : AddDevicePhase

    /** The incoming device connected; SAS derived. Admin verbally
     *  confirms it matches the other screen, then calls [confirmAndSeal].
     *  [gateExpired] flips true after the [SAS_CONFIRM_GATE_MS] anti-double-tap
     *  window so a reflexive double-tap can't confirm a code the human hasn't
     *  compared (parity with iOS AddDeviceViewModel.Phase.confirmMatch). */
    data class ConfirmSas(val matchCode: String, val gateExpired: Boolean = false) : AddDevicePhase

    /** Sealing + delivering the key bundle. */
    data object Delivering : AddDevicePhase

    /** Done — the bundle is delivered; the incoming device will register
     *  + admit itself. The admin device is unchanged. */
    data object Delivered : AddDevicePhase

    /** A real failure (relay down, missing IRK, …). */
    data class Failed(val message: String) : AddDevicePhase
}

/**
 * Drives the admin add-device flow. Construct with the relay transport,
 * the signed-in account [username], and a way to read the account IRK.
 * [start] renders the QR + opens the relay; once the peer connects it
 * advances to [AddDevicePhase.ConfirmSas]; [confirmAndSeal] seals +
 * delivers.
 */
class AddDeviceViewModel(
    private val relay: AdminPairingRelay,
    private val username: String,
    /** Reads (or derives) the account UMK seed — the secret the new
     *  device needs to join the same identity. Injectable so tests don't
     *  touch the live Keystore. Defaults to the active profile's seed. */
    private val umkSeed: suspend () -> ByteArray = { Keystore.currentUmkSeed() },
    /** Derives + returns the account IRK keypair public + a signer.
     *  Defaults to the active profile's current IRK. */
    private val signAdmit: suspend (DeviceAdmit) -> ByteArray = { admit ->
        // An admin vouches: the admin root, or an admin by grant's own device key; the account key only where the
        // account pins no admin root (docs/account-key-rotation.md).
        DeviceAdmitClaim.sign(admit, Keystore.adminSigningKey(FSStrings.get(R.string.vouch_for_a_new_device)))
    },
    /** The public key [signAdmit] signs with, named in the bundle (`admitSignerPubHex`). */
    private val admitSignerPubHex: () -> String? = { runCatching { Keystore.adminSigningPubHex() }.getOrNull() },
    /** Mints the relay session id. Random by default; injectable for
     *  deterministic tests. */
    private val sessionIdGen: () -> String = { com.flagshipserver.app.core.SerialGen.random() },
    private val now: () -> Long = { System.currentTimeMillis() },
    /** Anti-double-tap window (ms) before Confirm un-gates. Injectable so
     *  tests can drive the gate without a real 600ms wait. */
    private val confirmGateMs: Long = SAS_CONFIRM_GATE_MS,
    /** Slice D (D-4) — true iff THIS device holds the admin master root, so it
     *  can seal it to the joining device. Only then is the "Also make this
     *  device an admin" toggle offered. Defaults to the live Keystore. */
    private val canPromote: () -> Boolean = { Variant.forceAdminRoot || Keystore.hasAdminRoot() },
    /** Slice D (D-4) — reads the 32-byte admin master-root seed to seal into the
     *  bundle when promote is ON. Null when this device holds no root. */
    private val adminRootSeed: () -> ByteArray? = { Keystore.adminRootSeed() },
    /** The account key's public key hex, sent in the bundle so the joining
     *  device can check the admit without asking `.com`. */
    private val irkPubHex: suspend () -> String? = { runCatching { Keystore.irkPubHex() }.getOrNull() },
    /** The signing root's hybrid companion over the grant (pq-suites.md §20), or null. */
    private val grantCompanion: (role: String, grantBytes: ByteArray, signer: com.google.crypto.tink.subtle.Ed25519Sign, signerPubHex: String) -> com.flagshipserver.app.api.PqSignatureWire? = { role, bytes, signer, pub ->
        com.flagshipserver.app.keystore.QuantumSafetyService.grantCompanion(username, role, bytes, signer, pub)
    },
) : ViewModel() {

    private val _phase = MutableStateFlow<AddDevicePhase>(
        AddDevicePhase.Failed("not started"),
    )
    val phase: StateFlow<AddDevicePhase> = _phase.asStateFlow()

    /** Slice D (D-4) — whether this device CAN offer the promote-to-admin
     *  toggle (it holds the admin master root). Read once at construction so
     *  the UI can gate the toggle's visibility. */
    val canOfferPromote: Boolean = canPromote()

    /** Slice D (D-4) — the promote-to-admin toggle state. DEFAULT OFF. Only
     *  honored in THIS synchronous, admin-initiated, SAS-confirmed ceremony
     *  (never on an async approve-a-request join). When ON at seal time the
     *  admin master root is sealed into the bundle → the joining device becomes
     *  a bare-root admin. */
    private val _promoteToAdmin = MutableStateFlow(false)
    val promoteToAdmin: StateFlow<Boolean> = _promoteToAdmin.asStateFlow()

    /** Toggle the promote-to-admin choice. A no-op when this device can't
     *  offer it (holds no admin root). */
    fun setPromoteToAdmin(on: Boolean) {
        if (!canOfferPromote) return
        _promoteToAdmin.value = on
    }

    /** The relay session id (for the deliver leg). */
    private lateinit var sid: String

    /** Admin's ephemeral X25519 session (the QR carries its pubkey; the
     *  SAS + kEnc derive from it ⊕ the incoming device's ephemeral pub). */
    private val session = QrSession.fresh()

    /** The incoming device's FRESH device pubkey (Ed25519, hex) the admit
     *  binds. Captured from the peer hello. */
    private var incomingDevicePubHex: String? = null
    private var incomingDeviceId: String? = null

    /** Device pairing v2: the incoming device's X25519 handshake key and X-Wing pairing key. */
    private var incomingHandshake: ByteArray? = null
    private var incomingKem: ByteArray? = null

    /** The join URL rendered as the QR. */
    val joinUrl: String by lazy {
        sid = sessionIdGen()
        JoinLink.build(sid, session.phonePubKey)
    }

    /**
     * Render the QR, open the relay, and BLOCK until the incoming device
     * connects. The incoming hello carries BOTH its ephemeral X25519
     * pubkey (for the SAS) AND its fresh device pubkey (what the admit
     * binds), concatenated: [32-byte x25519 pub || 32-byte device pub].
     */
    suspend fun start() {
        _phase.value = AddDevicePhase.ShowingQr(joinUrl)
        try {
            relay.attachSession(session)
            val helloBytes = relay.awaitPeerHello(sid)
            val helloLen = com.flagshipserver.app.core.pq.DevicePairingPq.HELLO_KEY_LEN
            require(helloBytes.size == helloLen + 48) {
                "peer hello must be hello key (x25519 || x-wing) || device pub || device id"
            }
            val hello = com.flagshipserver.app.core.pq.DevicePairingPq.splitHelloKey(helloBytes.copyOfRange(0, helloLen))
            val peerDevicePub = helloBytes.copyOfRange(helloLen, helloLen + 32)
            val peerDeviceId = helloBytes.copyOfRange(helloLen + 32, helloLen + 48)
            incomingDevicePubHex = HexUtil.encode(peerDevicePub)
            incomingDeviceId = HexUtil.encode(peerDeviceId)
            incomingHandshake = hello.x25519
            incomingKem = hello.kem
            val matchCode = session.pairV2(hello.x25519, hello.kem)
            _phase.value = AddDevicePhase.ConfirmSas(matchCode, gateExpired = false)
            // Un-gate Confirm after the anti-double-tap window (parity with
            // iOS). Don't clobber a phase that has already moved on.
            viewModelScope.launch {
                delay(confirmGateMs)
                val p = _phase.value
                if (p is AddDevicePhase.ConfirmSas && !p.gateExpired) {
                    _phase.value = p.copy(gateExpired = true)
                }
            }
        } catch (t: Throwable) {
            _phase.value = AddDevicePhase.Failed(humanize(t))
        }
    }

    /**
     * The admin confirmed the SAS matches the incoming device's screen.
     * Build + sign the DeviceAdmit (account IRK), seal the
     * { umkSeedHex, admit, admitSig } bundle under the relay kEnc, and
     * deliver it.
     */
    suspend fun confirmAndSeal() {
        // Anti-double-tap gate (parity with iOS confirmMatch): ignore a confirm
        // that arrives before the SAS-compare window elapses, or one fired from
        // any state other than ConfirmSas.
        val current = _phase.value
        if (current !is AddDevicePhase.ConfirmSas || !current.gateExpired) return
        val devicePubHex = incomingDevicePubHex ?: run {
            _phase.value = AddDevicePhase.Failed(FSStrings.get(R.string.incoming_device_key_missing_start_over))
            return
        }
        val deviceId = incomingDeviceId ?: run {
            _phase.value = AddDevicePhase.Failed(FSStrings.get(R.string.incoming_device_identity_missing_start_over))
            return
        }
        _phase.value = AddDevicePhase.Delivering
        try {
            val admit = DeviceAdmit(
                username = username,
                deviceId = deviceId,
                newDevicePubHex = devicePubHex.lowercase(),
                issuedAt = now(),
            )
            val sig = signAdmit(admit)
            val seed = umkSeed()
            require(seed.size == 32) { "account UMK seed must be 32 bytes" }
            // Owner decision 2026-11-27 (docs/account-key-rotation.md): a promoted device becomes an admin by an
            // admin-root-signed grant with the `admin` scope to its own random key. The bare admin root no longer
            // travels in the bundle, so it stays on the device that holds it (and the recovery escrow).
            val promoted = _promoteToAdmin.value && canOfferPromote
            if (promoted) require(adminRootSeed()?.size == 32) { "admin root seed must be 32 bytes to promote" }
            val wrappedAdminRoot: String? = null
            val scopes = if (promoted) {
                com.flagshipserver.app.core.DeviceCapabilityGrant.DEVICE_SCOPE_ORDER
            } else {
                com.flagshipserver.app.core.PairingGrants.MEMBER_SCOPES
            }
            val grantId = java.util.UUID.randomUUID().toString()
            val expiresAt = admit.issuedAt + com.flagshipserver.app.core.PairingGrants.GRANT_TTL_MS
            val grantBytes = com.flagshipserver.app.core.DeviceCapabilityGrant.canonicalBytes(
                grantId, username, deviceId, devicePubHex, scopes, admit.issuedAt, expiresAt,
            )
            // Every grant is signed by the admin root (members get member scopes): the account key that every
            // device can derive signs only the admit. A device without the root keeps the account-key path.
            val rootSeed = if (canPromote()) adminRootSeed()?.takeIf { it.size == 32 } else null
            val byRoot = rootSeed != null
            val grantSigner = if (rootSeed != null) {
                com.google.crypto.tink.subtle.Ed25519Sign(rootSeed)
            } else {
                Keystore.deriveIRK(FSStrings.get(R.string.authorize_the_new_device))
            }
            // An admin by grant names the root it pinned, which the joining device pins in turn.
            val rootPubHex = rootSeed?.let { HexUtil.encode(com.google.crypto.tink.subtle.Ed25519Sign.KeyPair.newKeyPairFromSeed(it).publicKey) }
                ?: if (Keystore.hasAdminGrant()) Keystore.adminRootPin() else null
            val bundle = PairingBundle(
                umkSeedHex = HexUtil.encode(seed),
                admit = admit,
                admitSig = HexUtil.encode(sig),
                grant = PairingGrant(
                    grantId = grantId,
                    username = username,
                    deviceId = deviceId,
                    devicePubHex = devicePubHex,
                    scopes = scopes,
                    issuedAt = admit.issuedAt,
                    expiresAt = expiresAt,
                    signerRoot = if (byRoot) "admin-root" else "membership",
                ),
                grantSignature = HexUtil.encode(grantSigner.sign(grantBytes)),
                irkPubHex = irkPubHex(),
                wrappedAdminRoot = wrappedAdminRoot,
                adminRootPubHex = rootPubHex,
                admitSignerPubHex = admitSignerPubHex()?.lowercase(),
                grantPqSignature = (if (byRoot) rootPubHex else irkPubHex())?.let { pub ->
                    grantCompanion(if (byRoot) "admin-root" else "account-irk", grantBytes, grantSigner, pub)
                },
            )
            // The account root is hybrid-sealed (X-Wing) to the new device's pairing key, inside the leg key.
            val inner = com.flagshipserver.app.core.pq.DevicePairingPq.sealBundle(
                kemPublicKey = requireNotNull(incomingKem) { "incoming pairing key missing" },
                adminX25519 = session.phonePubKey,
                incomingX25519 = requireNotNull(incomingHandshake) { "incoming handshake key missing" },
                deviceIdHex = deviceId,
                bundle = bundle.toJsonBytes(),
                issuedAt = admit.issuedAt,
            )
            val sealed = session.seal(inner)
            relay.deliver(sealed.ciphertextB64u, sealed.nonceB64u)
            _phase.value = AddDevicePhase.Delivered
        } catch (t: Throwable) {
            _phase.value = AddDevicePhase.Failed(humanize(t))
        } finally {
            relay.close()
        }
    }

    fun cancel() {
        relay.close()
    }

    private fun humanize(t: Throwable): String =
        UserErrorText.of(t, FSStrings.get(R.string.pairing_failed_generate_a_fresh_code))
}
