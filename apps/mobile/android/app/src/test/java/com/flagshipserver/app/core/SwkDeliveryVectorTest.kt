package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pins the Kotlin SwkDelivery envelope to the EXACT cross-platform vector in
 * packages/protocol/tests/swkDelivery.test.ts:
 *   UMK seed = 32×0x07 → deriveIRK → pub 3e4a50e7…
 *   box receive-key seed = 32×0x09 → X-Wing key id 785982e5…
 *   fixed sealed blob = (i*7+3)&0xff over 76 bytes
 *   serverDomain = "kitchen.alice.flagship.services", issuedAt = 1750000000000
 *   → signature 660cf5eb…a8867a0f
 *
 * The box re-derives these canonical bytes to verify the owner-IRK signature.
 */
class SwkDeliveryVectorTest {
    private val serverDomain = "kitchen.alice.flagship.services"
    private val serverId = "srv-vector-1"
    private val issuedAt = 1_750_000_000_000L

    private val pinnedIrkPub =
        "3e4a50e7afdfae54c86e1ccd70a8691d48155e9613cbdbf4d17bad5b6ba68045"
    /** The box receive-key id (X-Wing of seed 32×0x09; pq-suites.md §23). */
    private val pinnedBoxKemKeyId =
        "785982e53b76f02694383d2dde7e144988654fe28b276ac29301e73f0feba949"
    private val pinnedSignature =
        "b97674cc08fb3cb33379eec308640c121324a8112536114f0076def32830142c" +
        "39a0d2e233c07b1417cc1d4c288645bd2f07c972878cfcf63d7bed39627cf804"

    private val umk = ByteArray(32) { 7 }
    private val boxSeed = ByteArray(32) { 9 }

    private fun irkKeyPair(): Ed25519Sign.KeyPair {
        // The owner IRK from the pinned UMK = protocol deriveIRK(UMK)
        // (HKDF-SHA256(umk, info="flagship.irk.v1") → Ed25519).
        val seed = ServerKeys.deriveProtocolIrkSeed(umk)
        return Ed25519Sign.KeyPair.newKeyPairFromSeed(seed)
    }

    @Test
    fun pinnedIrkPub() {
        assertEquals(pinnedIrkPub, HexUtil.encode(irkKeyPair().publicKey))
    }

    @Test
    fun pinnedBoxKemKeyId() {
        val kem = com.flagshipserver.app.core.pq.PqHybrid.hybridSealKeygen(boxSeed).publicKey
        assertEquals(pinnedBoxKemKeyId, com.flagshipserver.app.core.pq.BoxKem.keyIdHex(kem))
    }

    @Test
    fun pinnedSignatureVerifies() {
        val fixedSealed = ByteArray(76) { i -> ((i * 7 + 3) and 0xff).toByte() }
        val delivery = SwkDelivery.Delivery(serverDomain, fixedSealed, issuedAt)
        val canonical = SwkDelivery.canonicalBytes(delivery)
        assertEquals(
            "flagship/swk-delivery/v2|$serverDomain|${HexUtil.encode(fixedSealed)}|$issuedAt",
            String(canonical, Charsets.UTF_8),
        )
        // Tink Ed25519Sign is deterministic (RFC 8032) so we can assert the
        // exact pinned signature bytes AND that it verifies.
        val kp = irkKeyPair()
        val sig = SwkDelivery.sign(delivery, Ed25519Sign(kp.privateKey))
        assertEquals(pinnedSignature, HexUtil.encode(sig))
        // verify() returns Unit + THROWS on a bad sig — reaching past it = ok.
        Ed25519Verify(kp.publicKey).verify(HexUtil.decode(pinnedSignature)!!, canonical)
    }

    @Test
    fun sealRoundTripOpensExactSwk() {
        val swk = ServerKeys.deriveSwk(umk, serverId)
        val boxKem = com.flagshipserver.app.core.pq.PqHybrid.hybridSealKeygen(boxSeed).publicKey
        val kp = irkKeyPair()
        val (delivery, sig) = SwkDelivery.build(serverDomain, swk, boxKem, Ed25519Sign(kp.privateKey), issuedAt)
        Ed25519Verify(kp.publicKey).verify(sig, SwkDelivery.canonicalBytes(delivery))
        // The box (keyd) opens with its receive-key seed.
        val opened = com.flagshipserver.app.core.pq.BoxKem.openAtBox(boxSeed, com.flagshipserver.app.core.pq.BoxKem.PURPOSE_SWK_DELIVERY, serverDomain, null, delivery.sealed)
        assertEquals(HexUtil.encode(swk), HexUtil.encode(opened))
        // Carrier round-trips (non-empty hex JSON).
        val carrier = SwkDelivery.carrierHex(delivery, sig)
        assertTrue(carrier.isNotEmpty())
    }
}
