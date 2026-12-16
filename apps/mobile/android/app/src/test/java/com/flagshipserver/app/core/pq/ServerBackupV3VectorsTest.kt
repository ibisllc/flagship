// Pins ServerBackupV3 to packages/protocol/test-vectors/server-backup-v3. Rewrap, exposure and the box's side of a
// restore are not this phone's code and are skipped here.

package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.ServerBackupFormat
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test

class ServerBackupV3VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/server-backup-v3/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.hex(k: String) = PqVectors.h(s(k))

    private fun code(block: () -> Unit): String = try {
        block()
        "ok"
    } catch (e: ServerBackupV3.Failure) {
        e.code
    }

    @Test fun everyPhoneSideCase() {
        var ran = 0
        for (c in v["cases"]!!.jsonArray.map { it.jsonObject }) {
            val name = c.s("name")
            val i = c.o("input")
            when (c.s("kind")) {
                "keys" -> {
                    assertEquals(name, c.o("output").s("dataKey"), PqVectors.x(ServerBackupV3.dataKey(i.hex("contentKey"), i.s("archiveId"))))
                    assertEquals(name, c.o("output").s("bodyKey"), PqVectors.x(ServerBackupV3.bodyKey(i.hex("contentKey"), i.s("archiveId"))))
                }
                "wrap-seal" -> {
                    var wrap: ServerBackupV3.Slot? = null
                    assertEquals(name, c.s("expect"), code {
                        wrap = ServerBackupV3.sealWrap(
                            ServerBackupV3.Ids(i.s("accountId"), i.s("serverId"), i.s("archiveId")), i.s("role"), i.s("recipientId"),
                            i.hex("recipientPub"), i.hex("contentKey"), i["issuedAt"]!!.jsonPrimitive.long, i.hex("eseed"),
                        )
                    })
                    if (c.s("expect") == "ok") {
                        val w = c.o("output").o("wrap")
                        assertEquals(name, w.s("sealedHex"), wrap!!.sealedHex)
                        assertEquals(name, w.s("recipientKeyId"), wrap!!.recipientKeyId)
                    }
                }
                "file-seal" -> {
                    val text = c.o("output").s("text")
                    // The box fixes the body's key order, so reseal the bytes the file itself holds.
                    val parsed = ServerBackupV3.parse(text)
                    val body = ServerBackupV3.openBody(parsed, i.hex("contentKey"))
                    assertEquals(name, i["body"], Json.parseToJsonElement(String(body)))
                    val f = ServerBackupV3.seal(
                        ServerBackupV3.Ids(i.s("accountId"), i.s("serverId"), i.s("archiveId")), i.hex("contentKey"),
                        parsed.slots, body, i.hex("nonce"),
                    )
                    assertEquals(name, text, ServerBackupV3.serialize(f))
                }
                "open" -> {
                    var out: Pair<String, JsonElement>? = null
                    assertEquals(name, c.s("expect"), code {
                        val f = ServerBackupV3.parse(i.s("file"))
                        i["expect"]?.let { e -> ServerBackupV3.checkExpect(f, e.jsonObject.s("accountId"), e.jsonObject["serverId"]?.jsonPrimitive?.content) }
                        val ck = when (i.s("via")) {
                            "umk" -> ServerBackupV3.contentKeyWithUmk(f, i.hex("umk"))
                            "credential" -> ServerBackupV3.contentKeyWithCredential(f, i.s("credId"), i.hex("kemBackupSeed"))
                            else -> ServerBackupV3.contentKeyWithPasscode(f) { ServerBackupFormat.passcodeKek(i.s("passcode"), it) }
                        }
                        out = PqVectors.x(ck) to Json.parseToJsonElement(String(ServerBackupV3.openBody(f, ck)))
                    })
                    if (c.s("expect") == "ok") {
                        assertEquals(name, c.o("output").s("contentKey"), out!!.first)
                        assertEquals(name, c.o("output")["body"], out!!.second)
                    }
                }
                "restore-seal" -> {
                    val envelope = ServerBackupV3.sealRestoreEnvelope(
                        i.s("accountId"), i.s("destinationServerId"), i.s("archiveId"), i.s("archiveDigest"), i.hex("boxKemPub"),
                        i.s("senderId"), i.hex("contentKey"), i["issuedAt"]!!.jsonPrimitive.long, i.hex("eseed"),
                    )
                    assertEquals(name, c.o("output").s("envelope"), envelope)
                    assertEquals(name, c.o("output").s("keyEnvelopeDigest"), ServerBackupV3.restoreEnvelopeDigest(envelope))
                }
                else -> continue
            }
            ran++
        }
        assertEquals(33, ran)
    }
}
