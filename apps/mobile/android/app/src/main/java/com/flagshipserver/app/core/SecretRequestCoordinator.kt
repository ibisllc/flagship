// Drives the phone's half of the boot-secret RELAY handshake
// (docs/security-phone-as-unlock-endpoint.md). Kotlin mirror of
// FlagshipCore/SecretRequestCoordinator.swift.
//
//   1. fetchRequests — builds an IRK-signed DeviceEndpointClaim
//      mailbox-auth credential, POSTs /api/secret-requests, then judges
//      every returned request against the key THIS device pinned for the
//      server (docs/first-contact.md, FirstContact). `.com` is NOT a trust
//      anchor: a request naming another key than the pin is refused and
//      shown ("This server's key changed"); one whose signature fails is
//      DROPPED. A server with no pin yet is a first sight: the request must
//      verify under the key it names, a server this device created must
//      carry its enrollment proof, and the owner sees the six-digit code
//      computed here from that key before Approve pins it.
//   2. confirmAndRespond — for the verified request the user taps "yes,
//      this is my box" (the device-info backstop). By purpose:
//        - unlock-key:  GET the phone-sealed LUKS key, unseal it with the
//                       phone's IRK seed, re-seal it FOR the box's boot key (STK on an older box)
//                       (nonce/purpose-bound), POST it.
//        - entitlement: IRK-sign a root-only RootEntitlement, serialize it
//                       as the daemon's EntitlementBundle carrier, hex,
//                       POST it.
//
// The crypto lives in PhoneEndpoint.kt; this coordinator only orchestrates
// + decides. Freshness windows mirror the Worker's ±5-min mailbox-auth
// window. The IRK is the ONLY Ed25519 key material on Android (no per-
// server BAK) — it both signs and unseals.

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.api.BoxSealedLeaseWire
import com.flagshipserver.app.api.LeaseRevokeWire
import com.flagshipserver.app.api.MailboxAuthEnvelope
import com.flagshipserver.app.api.PairingDepositBody
import com.flagshipserver.app.api.PendingSecretRequest
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.api.SecretResponseBody
import com.flagshipserver.app.api.DeviceInfoHint
import com.google.crypto.tink.subtle.Ed25519Sign

/** Resolves the IRK signer + its raw 32-byte seed for the active version.
 *  Injectable so tests don't touch the AndroidKeyStore / biometric prompt.
 *  `signer` is biometric-gated (deriveIRK runs the BiometricAuthority);
 *  `seed` is the same key's raw seed (requireIrkSeedForVersion) used to
 *  drive the seal/unseal — the IRK both signs and unseals on Android. */
interface IrkAccess {
    /** Biometric-gated derive of the active-version IRK signer + its raw
     *  seed. The seed is what SecretSeal.openWithEd25519Seed uses to
     *  unseal the phone-sealed LUKS key. */
    suspend fun resolve(reason: String): IrkMaterial
}

/** The watch-delegate key (docs/watch-delegate-key-design.md): a separate,
 *  boot-approval-only key the IRK attested when the owner turned on "Quick
 *  approve from watch". The boot worker honours its signature on the boot
 *  response alone. */
class WatchDelegateSigner(val signer: Ed25519Sign, val pubHex: String)

data class IrkMaterial(
    val signer: Ed25519Sign,
    /** 32-byte Ed25519 seed of [signer] — drives the IRK-seed unseal path. */
    val seed: ByteArray,
    /** Public half of [signer], hex (32 bytes) — the account IRK pubkey. */
    val pubHex: String,
)

class SecretRequestCoordinator(
    private val mailbox: SecretMailboxClient,
    private val username: String,
    private val irk: IrkAccess,
    /**
     * Slice D — resolves the ADMIN MASTER ROOT signer for the SENSITIVE orders
     * this boot-approval ceremony mints (the RootEntitlement + the box-sealed
     * auto-unlock lease), or null when this device holds no admin root (legacy /
     * non-admin). Injected from the keystore-aware UI layer so `core` stays free
     * of a Keystore dependency (like [irk]). Null (the test/legacy default) keeps
     * every order IRK-signed. The mailbox-auth + boot-auth transport envelopes
     * ALWAYS stay IRK-signed regardless — only the ORDER signing key changes, and
     * the box gate resolves the signer by trial (`authorizeSensitiveOrder`), so a
     * reburned admin-pinned box accepts the admin-root RootEntitlement it demands.
     */
    private val adminSigner: (suspend (reason: String) -> Ed25519Sign?)? = null,
    private val now: () -> Long = { System.currentTimeMillis() },
    private val nonceGen: () -> ByteArray = { randomNonce() },
    /** First contact: the pins, the enrollment secrets this device keeps, Studio's report. */
    private val firstContact: FirstContact = FirstContact(),
    /** The box keys this phone pinned; a reply is never sealed to another. */
    private val pins: BoxKeyPins = BoxKeyPins.shared,
) {
    sealed class CoordinatorException(message: String) : Exception(message) {
        object NoSealedLuksKey :
            CoordinatorException(FSStrings.get(R.string.no_sealed_disk_key_is_on))
        /** A start-up unlock is answered with this phone's own credential (unlock v3), never from here. */
        object UnlockUsesCredential :
            CoordinatorException(FSStrings.get(R.string.start_up_unlock_uses_credential))
        class DirectoryMissingServer(domain: String) :
            CoordinatorException("This server ($domain) isn't registered to your account.")
        class PurposeUnsupported(purpose: String) :
            CoordinatorException(FSStrings.get(R.string.unsupported_secret_request_type, purpose))
        class NoPendingRequest(domain: String) :
            CoordinatorException("This server ($domain) isn't waiting for an unlock right now.")
        /** First contact refused: no pin, no blessing. */
        class Refused(val reason: FirstContactRefusal) : CoordinatorException(reason.message())
        /** A first sight: the owner has to see [look]'s code (or Studio's confirmation) and approve that key. */
        class FirstLookRequired(val look: FirstLook) :
            CoordinatorException(FSStrings.get(R.string.server_code_check_first))
    }

    /** A request judged against the pin, ready to show the owner. [refusal]
     *  set: shown with its sentence and never answered. [firstLook] set: no
     *  pin yet, the code box sits above Approve. */
    data class VerifiedRequest(
        val pending: PendingSecretRequest,
        /** The server's STK the request is under: the pin, or on a first sight the key the box named. */
        val stkPubHex: String,
        val firstLook: FirstLook? = null,
        /** Approving pins [firstLook]'s key (false: an unlock whose proof comes with the entitlement request). */
        val pinOnApprove: Boolean = false,
        val refusal: FirstContactRefusal? = null,
        /** The key the reply is sealed to: the STK, or the boot key that STK bound (the key that signed). */
        val recipientPubHex: String = stkPubHex,
        /** A start-up unlock on v3 (Q01 P20): answered by [BootUnlockV3Flow], not by this coordinator. */
        val unlockV3: BootUnlockV3Flow.Pending? = null,
    ) {
        val id: String get() = pending.id
        val serverDomain: String get() = pending.serverDomain
        val purpose: SecretPurpose? get() = SecretPurpose.fromWire(pending.purpose)
        val deviceInfo: DeviceInfoHint? get() = pending.deviceInfo
    }

    companion object {
        private val rng = java.security.SecureRandom()
        fun randomNonce(): ByteArray = ByteArray(32).also(rng::nextBytes)
    }

    // ---- 1. Fetch + re-verify -----------------------------------------

    /** Build the mailbox auth, fetch the account's pending requests, and
     *  judge each against this device's pin (FirstContact). Returned: the
     *  ones to answer (pinned, or a first sight with its [FirstLook]) and the
     *  refused ones with their sentence. A request whose signature fails is
     *  SILENTLY dropped. */
    suspend fun fetchRequests(): List<VerifiedRequest> {
        val material = irk.resolve(FSStrings.get(R.string.check_for_servers_waiting_for_approval))
        val auth = buildMailboxAuth(material)
        val pendingResp = mailbox.fetchPendingRequests(auth)
        val listed = HashMap<String, String?>()

        val out = mutableListOf<VerifiedRequest>()
        for (pending in pendingResp.requests) {
            val purpose = SecretPurpose.fromWire(pending.purpose) ?: continue
            // The request names the server's STK, or (a disk unlock from a box whose disk is still
            // shut) is signed by the boot key that STK vouches for: the pinned STK, or before a pin
            // the listed one, whose code the owner then checks before Approve pins it.
            val echo = pending.stkPub.lowercase()
            val signerHex = echo
            val signerPub = HexUtil.decode(echo)?.takeIf { it.size == 32 } ?: continue
            var namedStk = echo
            var keyRefused = false
            val pin = pins.pinned(username, pending.serverDomain)
            if (purpose == SecretPurpose.UNLOCK_KEY && echo != pin) {
                val anchor = pin ?: listed.getOrPut(pending.serverDomain.lowercase()) {
                    BootKey.listedStk(mailbox, username, pending.serverDomain)
                }
                if (anchor != null && anchor != echo) {
                    val boot = try {
                        if (pin != null) {
                            BootKey.bootKeyFor(username, pending.serverDomain, mailbox::fetchBootKeyBinding, pins, mailbox::fetchPqKeyBinding)
                        } else {
                            BootKey.sharedBootKeyFor(pending.serverDomain, anchor, mailbox::fetchBootKeyBinding)
                        }
                    } catch (_: BoxKeyChangedException) {
                        // A changed ML-DSA key is a key change: shown refused, nothing sent.
                        keyRefused = true
                        null
                    }
                    if (boot != null && boot == echo) namedStk = anchor
                }
            }
            val sig = HexUtil.decode(pending.requestSignature) ?: continue
            val verdict = firstContact.judge(
                serverDomain = pending.serverDomain,
                namedStkHex = namedStk,
                purpose = purpose,
                // Under the key that signed: the named STK, or the boot key it vouches for.
                verifySignature = { key, keyHex ->
                    val bootSigned = signerHex != keyHex.lowercase()
                    // The named STK is what a first sight pins: never one that could sign anything.
                    Ed25519Keys.isAcceptable(key) && SecretRequest.verify(
                        signature = sig,
                        stkPub = if (bootSigned) signerPub else key,
                        serverDomain = pending.serverDomain,
                        stkPubHex = if (bootSigned) signerHex else keyHex,
                        purpose = purpose,
                        nonceHex = pending.requestNonceHex,
                        issuedAt = pending.issuedAt,
                    )
                },
                enrollmentProof = pending.deviceInfo?.enrollmentProof,
            )
            val signed = signerHex
            val refused = { stk: String, reason: FirstContactRefusal ->
                ErrorLog.caught("first-contact", IllegalStateException("refused a request from ${pending.serverDomain}: $reason"), reason.name.lowercase())
                out += VerifiedRequest(pending, stk, refusal = reason, recipientPubHex = signed)
            }
            when (verdict) {
                is FirstContact.Verdict.Pinned ->
                    if (keyRefused) {
                        refused(verdict.stkPubHex, FirstContactRefusal.KEY_CHANGED)
                    } else {
                        out += VerifiedRequest(pending, verdict.stkPubHex, recipientPubHex = signed)
                    }
                is FirstContact.Verdict.FirstSight ->
                    out += VerifiedRequest(pending, verdict.look.stkPubHex, verdict.look, verdict.pinOnApprove, recipientPubHex = signed)
                is FirstContact.Verdict.Refused -> refused(verdict.stkPubHex, verdict.reason)
                FirstContact.Verdict.Invalid -> Unit
            }
        }
        return out
    }

    /** Only the requests signed by the key this device pinned (no first sight, no refusal):
     *  what a path that can't show the code box (the watch) may answer. */
    suspend fun fetchVerifiedRequests(): List<VerifiedRequest> =
        fetchRequests().filter { it.refusal == null && it.firstLook == null }

    // ---- 2. Confirm (one tap = the human backstop) --------------------

    /** The user has confirmed "yes, this is my box": answer a serve authorization. Returns when `.com`
     *  has accepted the write-once reply (the box then picks it up on its poll). A start-up unlock is
     *  refused here: it is answered on unlock v3 ([BootUnlockV3Flow]). */
    suspend fun confirmAndRespond(verified: VerifiedRequest) {
        val purpose = verified.purpose
            ?: throw CoordinatorException.PurposeUnsupported(verified.pending.purpose)
        verified.refusal?.let { throw CoordinatorException.Refused(it) }
        if (purpose != SecretPurpose.ENTITLEMENT) throw CoordinatorException.UnlockUsesCredential
        // A security notice has this app locked until it is updated: no approval is signed.
        UpdateLock.requireUnlocked()
        val stkPub = HexUtil.decode(verified.stkPubHex)
            ?.takeIf { it.size == 32 }
            ?: throw CoordinatorException.DirectoryMissingServer(verified.serverDomain)
        // Before any prompt: a key other than the one this phone pinned gets nothing. A first sight
        // is pinned below, once the owner has approved its code.
        if (verified.firstLook == null) pins.require(username, verified.serverDomain, verified.stkPubHex)

        val material = irk.resolve(FSStrings.get(R.string.approve_your_servers_boot_secret))
        // First blessing: the owner saw the code for this very key. Pin it before anything is signed.
        val pinnedNow = verified.firstLook != null && verified.pinOnApprove
        if (pinnedNow) {
            firstContact.pin(verified.firstLook!!)
            pins.require(username, verified.serverDomain, verified.stkPubHex)
        }
        // The RootEntitlement is SENSITIVE: the admin master root signs it when held, else the IRK.
        val orderKey: Ed25519Sign? = adminSigner?.invoke(FSStrings.get(R.string.authorize_your_server_to_serve))

        val body = SecretResponseBody(
            serverDomain = verified.serverDomain,
            requestNonceHex = verified.pending.requestNonceHex,
            purpose = purpose.wire,
            sealed = buildEntitlementReply(verified, stkPub, material, orderKey),
            issuedAt = now(),
        )
        mailbox.postResponse(
            body,
            BootAuth.ownerHeader(
                serverDomain = verified.serverDomain,
                method = "POST",
                path = "/api/boot/response",
                signer = material.signer,
                pubHex = material.pubHex,
                issuedAt = now(),
                nonce = nonceGen(),
            ),
        )

        // The app-name certificate grant, in the same biometric session as the first blessing,
        // over the PINNED key. Sent when the box can be reached; kept to send again otherwise.
        if (pinnedNow) sendWildcardGrant(verified.serverDomain, orderKey ?: material.signer)
    }

    /** One-tap approval for the directory-driven server card: fetch + verify
     *  the live unlock-key request for [serverDomain] and respond, all under a
     *  SINGLE biometric (the IRK is resolved twice inside fetch + respond, but
     *  the same Keystore-gated derive backs both). No separate "check" step —
     *  the directory's `awaitingUnlock` flag already told the UI a request is
     *  pending. Throws [CoordinatorException.NoPendingRequest] if the box gave
     *  up between the directory refresh and the tap. Mirror of iOS
     *  SecretRequestCoordinator.approvePendingUnlock. */
    suspend fun approvePendingUnlock(
        serverDomain: String,
        /** The key whose code the owner was shown (a first sight); null when nothing was shown yet. */
        acceptFirstSightKey: String? = null,
    ) {
        val live = livePending(serverDomain, SecretPurpose.UNLOCK_KEY, acceptFirstSightKey)
        confirmAndRespond(live)
    }

    /** The live request of [purpose] for [serverDomain]. A refusal throws its sentence; a first
     *  sight whose key the owner hasn't been shown throws [CoordinatorException.FirstLookRequired]. */
    private suspend fun livePending(serverDomain: String, purpose: SecretPurpose, acceptFirstSightKey: String?): VerifiedRequest {
        val live = fetchRequests()
            .filter { it.serverDomain.equals(serverDomain, ignoreCase = true) && it.purpose == purpose }
            .sortedByDescending { it.pending.postedAt }
            .firstOrNull { now() <= it.pending.expiresAt }
            ?: throw CoordinatorException.NoPendingRequest(serverDomain)
        live.refusal?.let { throw CoordinatorException.Refused(it) }
        val look = live.firstLook
        if (look != null && !look.stkPubHex.equals(acceptFirstSightKey, ignoreCase = true)) {
            throw CoordinatorException.FirstLookRequired(look)
        }
        return live
    }

    private suspend fun sendWildcardGrant(serverDomain: String, signer: Ed25519Sign) {
        val pin = firstContact.pinnedHex(serverDomain) ?: return
        val grant = WildcardGrants.sign(username, serverDomain, pin, now(), signer) ?: return
        WildcardGrants.outbox.put(serverDomain, grant)
        val taken = try {
            WildcardGrants.deliver(serverDomain, grant.issuedAt, grant.signatureHex)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Throwable) {
            false
        }
        if (taken) WildcardGrants.outbox.remove(serverDomain)
    }

    /** One-tap approval for the directory-driven ENTITLEMENT card — the Box
     *  Request Inbox's serve-authorization lane (docs/box-request-inbox.md).
     *  Detected by the pod's cheap `awaitingEntitlement` flag (no biometric);
     *  fetch + re-verify the live `entitlement` request and respond (mint the
     *  owner-IRK RootEntitlement carrier) under ONE biometric. No lease.
     *  Mirror of iOS SecretRequestCoordinator.approvePendingEntitlement. */
    suspend fun approvePendingEntitlement(serverDomain: String, acceptFirstSightKey: String? = null) {
        val live = livePending(serverDomain, SecretPurpose.ENTITLEMENT, acceptFirstSightKey)
        confirmAndRespond(live)
    }

    /** Kill switch — revoke a server's auto-unlock lease. The server can no
     *  longer self-unlock and falls back to phone-gated approval (downgrade,
     *  not brick). [leaseId] is the one returned by confirmAndRespond. */
    suspend fun revokeAutoUnlockLease(serverDomain: String, leaseId: String) {
        val material = irk.resolve(FSStrings.get(R.string.require_approval_to_boot_this_server))
        val issuedAt = now()
        // The boot worker's DELETE carries no body signature — it's
        // authorized by the owner-IRK Flagship-Boot-v1 header bound to the
        // exact path (so it can't replay against another route).
        val auth = BootAuth.ownerHeader(
            serverDomain = serverDomain,
            method = "DELETE",
            path = "/api/boot/lease/$serverDomain/$leaseId",
            signer = material.signer,
            pubHex = material.pubHex,
            issuedAt = issuedAt,
            nonce = nonceGen(),
        )
        mailbox.revokeBoxSealedLease(LeaseRevokeWire(serverDomain, leaseId, issuedAt), auth)
    }

    // ---- entitlement ---------------------------------------------------

    /** IRK-sign a root-only RootEntitlement binding (username, podPubKey =
     *  box STK, podCanonical = serverDomain) and serialize it as the
     *  daemon's EntitlementBundle on-disk carrier, hex-encoded. MUST
     *  byte-match parseEntitlementBundle (entitlementBundleStore.ts). */
    private fun buildEntitlementReply(
        verified: VerifiedRequest,
        stkPub: ByteArray,
        material: IrkMaterial,
        // Slice D — issuing a RootEntitlement ("authorize this box under my
        // account") is SENSITIVE and the owner decision is ADMIN-ROOT: a reburned
        // admin-pinned box REJECTS an IRK-signed RootEntitlement at HELLO
        // (entitlementRelay.ts gates on the admin root). Sign with the admin
        // master root when this device holds one, else the IRK (legacy). Only the
        // signing key changes — the carrier bytes are byte-identical.
        orderKey: Ed25519Sign? = null,
    ): String {
        val stkPubHex = HexUtil.encode(stkPub)
        val issuedAt = now()
        val sig = RootEntitlement.sign(
            irk = orderKey ?: material.signer,
            username = username,
            podPubKeyHex = stkPubHex,
            podCanonical = verified.serverDomain,
            issuedAt = issuedAt,
        )
        val carrier = EntitlementBundleCarrier.serialize(
            username = username,
            podPubKeyHex = stkPubHex,
            podCanonical = verified.serverDomain,
            issuedAt = issuedAt,
            rootEntitlementSigHex = HexUtil.encode(sig),
        )
        return HexUtil.encode(carrier)
    }

    // ---- mailbox auth --------------------------------------------------

    private fun buildMailboxAuth(material: IrkMaterial): MailboxAuthEnvelope {
        val issuedAt = now()
        // No hosted endpoint; "device" is a constant label (the Worker only
        // checks phoneIrkPub == account IRK).
        val endpointLabel = "device"
        val nonceHex = HexUtil.encode(nonceGen())
        // Short-lived — the claim only needs to live for one fetch/post.
        val expiresAt = issuedAt + 120_000
        val sig = DeviceEndpointClaim.sign(
            irk = material.signer,
            username = username,
            endpointLabel = endpointLabel,
            phoneIrkPubHex = material.pubHex,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            nonceHex = nonceHex,
        )
        return MailboxAuthEnvelope(
            auth = MailboxAuthEnvelope.Auth(
                username = username,
                endpointLabel = endpointLabel,
                phoneIrkPub = material.pubHex,
                issuedAt = issuedAt,
                expiresAt = expiresAt,
                nonce = nonceHex,
            ),
            authSignature = HexUtil.encode(sig),
        )
    }
}
