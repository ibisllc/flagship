package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

/**
 * The Kotlin half of packages/protocol/test-vectors/box-kem/vectors.json (the box's receive key,
 * pq-suites.md §23): the binding under the STK binding, every seal byte for byte, every refusal.
 */
class BoxKemVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/box-kem/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))
    private val domain get() = v.s("serverDomain")

    private fun stkBinding(): PqTrust.VerifiedBinding =
        PqTrust.verifyPqKeyBinding(v.o("stk")["binding"], PqTrust.Expectation(
            role = "box-stk", subjectId = domain, ed25519PubHex = v.o("stk").s("pubHex"),
            now = v.o("binding").o("wire")["issuedAt"]!!.jsonPrimitive.long,
        ))

    private inline fun code(block: () -> Unit): String = try {
        block()
        "accepted"
    } catch (e: BoxKem.BoxKemException) {
        e.code
    } catch (e: PqHybridException) {
        e.code
    }

    @Test
    fun bindingVerifiesAndRefusals() {
        val kem = v.o("kem")
        assertEquals(kem.s("keyIdHex"), BoxKem.keyIdHex(kem.b("pubHex")))
        val sb = stkBinding()
        val wire = v.o("binding").o("wire")
        assertEquals(kem.s("pubHex"), PqHex.encode(BoxKem.verifyBinding(wire, domain, sb)))
        assertEquals(
            v.o("binding").s("canonical"),
            String(BoxKem.canonicalBinding(wire.s("serverDomain"), wire.s("stkPubHex"), wire.s("kemPubHex"), wire["issuedAt"]!!.jsonPrimitive.long), Charsets.UTF_8),
        )
        for (r in v["bindingRefusals"]!!.jsonArray.map { it.jsonObject }) {
            if (r["useOtherStkBinding"] != null) continue
            val d = r["serverDomain"]?.jsonPrimitive?.content ?: domain
            assertEquals(r.s("name"), r.s("code"), code { BoxKem.verifyBinding(r["wire"], d, sb) })
        }
    }

    @Test
    fun sealsByteForByteAndRefusals() {
        val kem = v.o("kem")
        for (c in v["seals"]!!.jsonArray.map { it.jsonObject }) {
            val epoch = c["toEpoch"]?.jsonPrimitive?.long
            val sealed = BoxKem.sealToBox(kem.b("pubHex"), c.s("purpose"), domain, epoch, c.b("plaintextHex"), c["issuedAt"]!!.jsonPrimitive.long, c.b("eseedHex"))
            assertEquals(c.s("name"), c.s("sealedHex"), PqHex.encode(sealed))
            assertEquals(c.s("plaintextHex"), PqHex.encode(BoxKem.openAtBox(kem.b("seedHex"), c.s("purpose"), domain, epoch, sealed)))
        }
        for (r in v["sealRefusals"]!!.jsonArray.map { it.jsonObject }) {
            val seed = r["kemSeedHex"]?.let { PqVectors.h(it.jsonPrimitive.content) } ?: kem.b("seedHex")
            val d = r["serverDomain"]?.jsonPrimitive?.content ?: domain
            val got = code { BoxKem.openAtBox(seed, r.s("purpose"), d, r["toEpoch"]?.jsonPrimitive?.long, r.b("sealedHex")) }
            if (got == "accepted") fail("accepted: ${r.s("name")}")
            assertEquals(r.s("name"), r.s("code"), got)
        }
    }
}
