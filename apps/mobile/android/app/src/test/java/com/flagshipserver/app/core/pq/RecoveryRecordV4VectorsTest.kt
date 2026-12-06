package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/recovery-record-v4/vectors.json (pq-suites.md §32.1).
class RecoveryRecordV4VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/recovery-record-v4/vectors.json")

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: RecoveryRecordV4Exception) {
        e.code
    }

    @Test
    fun recoveryRecordV4Vectors() {
        val cases = v["cases"]!!.jsonArray
        assertTrue(cases.size > 15)
        for (c in cases.map { it.jsonObject }) {
            val name = c.s("name")
            val expect = c.s("expect")
            val i = c["input"]!!.jsonObject
            val out = c["output"]?.jsonObject
            when (c.s("kind")) {
                "derive" -> {
                    var got: Pair<String, String>? = null
                    assertEquals(name, expect, code {
                        val m = RecoveryRecordV4.master(i.s("passphrase"), i.s("accountId"), i.s("personId"))
                        got = PqHex.encode(m) to PqHex.encode(RecoveryRecordV4.prfSalt(m))
                    })
                    if (expect == "ok") assertEquals(name, out!!.s("master") to out.s("prfSalt"), got)
                }
                "recipient" -> assertEquals(name, out!!.s("recipientKeyId"), RecoveryRecordV4.recipientKeyId(h(i.s("passkeyCredentialId"))))
                "seal" -> {
                    var blob = ""
                    assertEquals(name, expect, code {
                        blob = RecoveryRecordV4.seal(RecoveryRecordV4.parse(i["plaintext"]!!), h(i.s("prfOut")), i.s("recipientKeyId"), h(i.s("nonce")))
                    })
                    if (expect == "ok") {
                        assertEquals(name, out!!.s("blob"), blob)
                        val pt = i["plaintext"]!!.jsonObject
                        assertEquals(name, out.s("wrapKey"), PqHex.encode(RecoveryRecordV4.wrapKey(h(i.s("prfOut")), pt.s("accountId"), pt.s("personId"), i.s("recipientKeyId"))))
                        assertEquals(name, out.s("escrowDigest"), RecoveryRecordV4.escrowDigest(blob))
                    }
                }
                "open" -> {
                    var p: RecoveryRecordV4.Plaintext? = null
                    assertEquals(name, expect, code {
                        p = RecoveryRecordV4.open(i.s("blob"), h(i.s("prfOut")), i.s("accountId"), i.s("personId"), i.s("recipientKeyId"))
                    })
                    if (expect == "ok") assertEquals(name, out!!["plaintext"], RecoveryRecordV4.json(p!!))
                }
                "umk-seal" -> assertEquals(name, out!!.s("seal"), RecoveryRecordV4.sealUmk(
                    h(out.s("escrowKemPub")), i.s("accountId"), i.s("personId"), i.s("umkEpoch").toLong(), h(i.s("umk")), h(i.s("srk")), i.s("issuedAt").toLong(), h(i.s("eseed")),
                ))
                "umk-open" -> {
                    var got: Pair<ByteArray, ByteArray>? = null
                    assertEquals(name, expect, code {
                        got = RecoveryRecordV4.openUmk(h(i.s("escrowKemSeed")), i.s("accountId"), i.s("personId"), i.s("umkEpoch").toLong(), i.s("seal"))
                    })
                    if (expect == "ok") assertEquals(name, out!!.s("umk") to out.s("srk"), PqHex.encode(got!!.first) to PqHex.encode(got!!.second))
                }
                // Derive-and-compare: TS and the recovery surface now; the phones' "Check my recovery" is P26.
                "compare" -> Unit
                // The previous-epoch seals (§33.5): TS and the recovery surface now; the phones' recovery is P26.
                "umk-open-any" -> Unit
                else -> error("unknown kind in $name")
            }
        }
    }
}
