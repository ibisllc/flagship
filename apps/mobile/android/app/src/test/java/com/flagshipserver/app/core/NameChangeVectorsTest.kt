package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/** The rename orders the app signs match packages/protocol/test-vectors/name-change (bytes and signatures). */
class NameChangeVectorsTest {
    private fun vectorsFile(): File {
        val rel = "packages/protocol/test-vectors/name-change/vectors.json"
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(14) {
            val f = File(dir, rel)
            if (f.isFile) return f
            dir = dir?.parentFile
        }
        error("vectors not found: $rel")
    }

    @Test fun canonicalBytesAndSignatures() {
        val v = Json.parseToJsonElement(vectorsFile().readText()).jsonObject
        val verify = Ed25519Verify(HexUtil.decode(v["authorityPubHex"]!!.jsonPrimitive.content))
        for (c in v["nameChanges"]!!.jsonArray) {
            val o = c.jsonObject
            val r = o["request"]!!.jsonObject
            val bytes = NameChangeEnvelope.canonicalBytes(
                r["aidPubHex"]!!.jsonPrimitive.content, r["oldUsername"]!!.jsonPrimitive.content,
                r["newUsername"]!!.jsonPrimitive.content, r["issuedAt"]!!.jsonPrimitive.long,
            )
            assertEquals(o["canonical"]!!.jsonPrimitive.content, String(bytes))
            verify.verify(HexUtil.decode(o["signatureHex"]!!.jsonPrimitive.content), bytes)
        }
    }

    @Test fun renamedServerNamesMatchTheBox() {
        val v = Json.parseToJsonElement(vectorsFile().readText()).jsonObject
        val apex = v["apex"]!!.jsonPrimitive.content
        for (c in v["renamedDomains"]!!.jsonArray) {
            val o = c.jsonObject
            val want = o["expected"]!!.let { if (it is kotlinx.serialization.json.JsonNull) null else it.jsonPrimitive.content }
            assertEquals(
                o.toString(),
                want,
                AccountRenamed.renamedServerDomain(o["serverDomain"]!!.jsonPrimitive.content, o["oldUsername"]!!.jsonPrimitive.content, o["newUsername"]!!.jsonPrimitive.content, apex),
            )
        }
    }
}
