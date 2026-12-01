// test-vectors/relay-app-links.json: the /join and /remote links carry their relay
// session in the fragment; links minted before 0.5 carry the query. Uri.parse needs
// Robolectric.

package com.flagshipserver.app.core

import android.net.Uri
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class RelayAppLinkVectorsTest {
    private val v: JsonObject by lazy { Json.parseToJsonElement(vectorsFile().readText()).jsonObject }
    private val sid get() = v["sid"]!!.jsonPrimitive.content
    private val pk get() = v["pk"]!!.jsonPrimitive.content
    private fun list(group: String, key: String) = v[group]!!.jsonObject[key]!!.jsonArray.map { it.jsonPrimitive.content }

    @Test fun joinBuildsTheFragmentFormAndParsesBoth() {
        val pub = Base64URL.decode(pk)!!
        assertEquals(v["join"]!!.jsonObject["build"]!!.jsonPrimitive.content, JoinLink.build(sid, pub))
        for (link in list("join", "valid")) {
            val parsed = requireNotNull(JoinLink.parse(link)) { "JoinLink.parse refused $link" }
            assertEquals(link, sid, parsed.sid)
            assertArrayEquals(link, pub, parsed.adminPubKey)
            assertEquals(link, DeepLink.JoinDevice(sid, pk), DeepLink.parse(Uri.parse(link)))
        }
        for (link in list("join", "invalid")) {
            assertNull(link, JoinLink.parse(link))
            assertNull(link, DeepLink.parse(Uri.parse(link)))
        }
    }

    @Test fun remoteParsesBothForms() {
        val pub = Base64URL.decode(pk)!!
        for (link in list("remote", "valid")) {
            val session = requireNotNull(RemoteApprovalLink.parse(link)) { "RemoteApprovalLink.parse refused $link" }
            assertEquals(link, sid, session.sid)
            assertArrayEquals(link, pub, session.browserPublicKey)
            assertTrue(link, DeepLink.parse(Uri.parse(link)) is DeepLink.CompanionDockApproval)
        }
        for (link in list("remote", "invalid")) assertNull(link, RemoteApprovalLink.parse(link))
    }

    private fun vectorsFile(): File {
        val rel = "test-vectors/relay-app-links.json"
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        repeat(12) {
            val f = dir?.let { File(it, rel) }
            if (f != null && f.isFile) return f
            dir = dir?.parentFile
        }
        fail("could not locate $rel")
        error("unreachable")
    }
}
