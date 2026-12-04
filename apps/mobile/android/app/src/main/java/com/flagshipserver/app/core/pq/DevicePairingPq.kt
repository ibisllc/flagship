package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.QrRelay
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Device pairing v2 over `/qr-pipe` (pq-suites.md §22), the Kotlin twin of
 * packages/protocol/src/devicePairingPq.ts. The incoming device's hello key is its X25519
 * handshake key followed by an X-Wing key made for this one pairing; the leg key and the 6-digit
 * code commit to that X-Wing key, and the bundle (the account root) is hybrid-sealed to it inside
 * the leg key. A 32-byte (v1) hello is refused.
 * Vectors: test-vectors/device-pairing-relay.json.
 */
object DevicePairingPq {
    const val BUNDLE_PURPOSE = "flagship/device-pairing-bundle/v2"
    const val HELLO_KEY_LEN = 32 + PqHybrid.HYBRID_SEAL_PUBLIC_KEY_LEN

    class DevicePairingException(val code: String) : Exception(code)

    data class Hello(val x25519: ByteArray, val kem: ByteArray)
    data class Material(val kEnc: ByteArray, val matchCode: String)

    private val rng = SecureRandom()

    /** A fresh X-Wing key pair for one pairing (the seed never leaves this device). */
    fun freshPairingKem(): PqHybrid.KeyPair = PqHybrid.hybridSealKeygen(ByteArray(PqHybrid.HYBRID_SEAL_SECRET_KEY_LEN).also(rng::nextBytes))

    fun splitHelloKey(helloKey: ByteArray): Hello {
        if (helloKey.size != HELLO_KEY_LEN) throw DevicePairingException("bad-hello-key")
        val kem = helloKey.copyOfRange(32, helloKey.size)
        try {
            PqHybrid.parseHybridSealPublicKey(kem)
        } catch (_: PqHybridException) {
            throw DevicePairingException("bad-hello-key")
        }
        return Hello(helloKey.copyOfRange(0, 32), kem)
    }

    fun joinHelloKey(x25519: ByteArray, kem: ByteArray): ByteArray {
        if (x25519.size != 32) throw DevicePairingException("bad-hello-key")
        try {
            PqHybrid.parseHybridSealPublicKey(kem)
        } catch (_: PqHybridException) {
            throw DevicePairingException("bad-hello-key")
        }
        return x25519 + kem
    }

    /** The leg key and the code from the raw X25519 shared secret. */
    fun material(sharedSecret: ByteArray, kemPublicKey: ByteArray): Material {
        if (sharedSecret.size != 32 || sharedSecret.all { it == 0.toByte() }) throw DevicePairingException("bad-shared-secret")
        try {
            PqHybrid.parseHybridSealPublicKey(kemPublicKey)
        } catch (_: PqHybridException) {
            throw DevicePairingException("bad-hello-key")
        }
        val kid = PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, kemPublicKey)
        val salt = "flagship/qr/v2".toByteArray()
        val kEnc = QrRelay.hkdfSha256(sharedSecret, salt, "flagship/qr/enc/v2".toByteArray() + kid, 32)
        val sas = QrRelay.hkdfSha256(sharedSecret, salt, "flagship/qr/sas/v2".toByteArray() + kid, 4)
        return Material(kEnc, QrRelay.matchCodeFromBytes(sas))
    }

    private fun context(admin: ByteArray, incoming: ByteArray, deviceIdHex: String): List<ByteArray> {
        if (admin.size != 32 || incoming.size != 32) throw DevicePairingException("bad-hello-key")
        if (!Regex("^[0-9a-f]{32}$").matches(deviceIdHex)) throw DevicePairingException("bad-device-id")
        return listOf(admin, incoming, deviceIdHex.toByteArray(Charsets.UTF_8))
    }

    /** Admin side: the inner hybrid seal (the relay wraps it under the leg key). */
    fun sealBundle(
        kemPublicKey: ByteArray,
        adminX25519: ByteArray,
        incomingX25519: ByteArray,
        deviceIdHex: String,
        bundle: ByteArray,
        issuedAt: Long,
        eseed: ByteArray? = null,
    ): ByteArray {
        val opts = PqHybrid.HybridSealOptions(
            purpose = BUNDLE_PURPOSE,
            senderKeyId = MessageDigest.getInstance("SHA-256").digest(adminX25519),
            issuedAt = issuedAt,
        )
        val ctx = context(adminX25519, incomingX25519, deviceIdHex)
        return if (eseed != null) {
            PqHybrid.hybridSealWithRandomness(kemPublicKey, opts, ctx, bundle, eseed)
        } else {
            PqHybrid.hybridSeal(kemPublicKey, opts, ctx, bundle)
        }
    }

    /** Incoming side: opens the inner seal with this pairing's X-Wing seed. */
    fun openBundle(kemSeed: ByteArray, adminX25519: ByteArray, incomingX25519: ByteArray, deviceIdHex: String, sealed: ByteArray): ByteArray =
        PqHybrid.hybridOpen(kemSeed, BUNDLE_PURPOSE, context(adminX25519, incomingX25519, deviceIdHex), sealed).plaintext
}
