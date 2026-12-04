package com.flagshipserver.app.core

import com.flagshipserver.app.api.MockSecretMailboxClient
import com.flagshipserver.app.core.pq.BoxKem
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.PqTrust
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * A box's STK binding and X-Wing receive key as `.com` serves them (pq-suites.md §23), for tests that seal to a
 * box; the receive key is made from [kemSeed] (default: the STK seed's bytes).
 */
class BoxKemTestFixture(serverDomain: String, stkSeed: ByteArray, val kemSeed: ByteArray = stkSeed.copyOf()) {
    private val domain = serverDomain.lowercase()
    val kemPub: ByteArray = PqHybrid.hybridSealKeygen(kemSeed).publicKey
    val binding: JsonObject
    val kem: JsonObject

    init {
        val mldsaSeed = ByteArray(32) { 0x5d }
        val hybrid = PqHybrid.hybridSigKeygen(stkSeed, mldsaSeed)
        val stkPubHex = PqHex.encode(hybrid.publicKey.copyOfRange(0, 32))
        binding = PqTrust.signPqKeyBinding(
            PqTrust.Statement("box-stk", domain, stkPubHex, PqHex.encode(hybrid.publicKey.copyOfRange(32, hybrid.publicKey.size)), 1),
        ) { m -> PqHybrid.hybridSign(hybrid.secretKey, "flagship/pq-key-binding/v1", m) }.toJson()
        val kemHex = PqHex.encode(kemPub)
        val sig = PqHybrid.hybridSign(hybrid.secretKey, BoxKem.TAG_BINDING, BoxKem.canonicalBinding(domain, stkPubHex, kemHex, 1))
        kem = buildJsonObject {
            put("v", 1)
            put("serverDomain", domain)
            put("stkPubHex", stkPubHex)
            put("kemPubHex", kemHex)
            put("issuedAt", 1)
            put("signature", PqHex.encode(sig))
        }
    }

    fun serve(mailbox: MockSecretMailboxClient) {
        mailbox.boxPqKeyBindings = mailbox.boxPqKeyBindings + (domain to binding)
        mailbox.boxKems = mailbox.boxKems + (domain to kem)
    }
}
