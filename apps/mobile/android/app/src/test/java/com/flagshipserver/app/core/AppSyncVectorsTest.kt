// Runs every case in packages/protocol/test-vectors/app-sync/vectors.json
// (docs/app-sync-and-failover.md §3), read from disk so a drift fails here.

package com.flagshipserver.app.core

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class AppSyncVectorsTest {

    private fun vectorsFile(): File {
        val rel = "packages/protocol/test-vectors/app-sync/vectors.json"
        val candidates = ArrayList<File>()
        System.getProperty("user.dir")?.let { candidates.add(File(it)) }
        runCatching { javaClass.protectionDomain?.codeSource?.location?.toURI()?.let { candidates.add(File(it)) } }
        for (start in candidates) {
            var dir: File? = start.absoluteFile
            var hops = 0
            while (dir != null && hops < 14) {
                val f = File(dir, rel)
                if (f.isFile) return f
                dir = dir.parentFile
                hops += 1
            }
        }
        fail("could not locate $rel")
        error("unreachable")
    }

    private val root: JsonObject by lazy { Json.parseToJsonElement(vectorsFile().readText()).jsonObject }
    private fun JsonObject.s(k: String): String = this[k]!!.jsonPrimitive.content

    private fun order(o: JsonObject) = AppSync.Order(
        serviceId = o.s("serviceId"),
        enabled = o["enabled"]!!.jsonPrimitive.boolean,
        servers = o["servers"]!!.jsonArray.map { it.jsonPrimitive.content },
        issuedAt = o["issuedAt"]!!.jsonPrimitive.long,
    )

    @Test fun signsEveryVector() {
        val seed = HexUtil.decode(root.s("seedHex"))!!
        val pub = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
        assertEquals(root.s("publicKeyHex"), HexUtil.encode(pub))
        val cases = root["vectors"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val signed = AppSync.sign(Ed25519Sign(seed), order(c["order"]!!.jsonObject))
            assertEquals(c.s("canonicalUtf8"), String(AppSync.canonicalBytes(signed.order), Charsets.UTF_8))
            assertEquals(c.s("signatureHex"), signed.signatureHex)
            Ed25519Verify(pub).verify(HexUtil.decode(signed.signatureHex)!!, c.s("canonicalUtf8").toByteArray(Charsets.UTF_8))
        }
    }

    @Test fun refusesEveryRefusedOrder() {
        val cases = root["refused"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            try {
                AppSync.canonicalBytes(order(c["order"]!!.jsonObject))
                fail("accepted: ${c.s("why")}")
            } catch (_: IllegalArgumentException) {
            }
        }
    }
}
