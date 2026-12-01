// The owner's marketplace install order (`flagship/marketplace-install/v1`,
// docs/marketplace.md "Installing") and the listing report. Runs on the JVM:
// the Mock, models and canonical bytes are pure Kotlin.
//
// The canonical bytes and signatures are checked against the shared vectors in
// packages/protocol/test-vectors/marketplace-install/vectors.json (generated
// from packages/protocol/src/marketplace.ts), read from disk so a drift fails
// here; the webapp's `canonicalMarketplaceInstall` and iOS read the same file.

package com.flagshipserver.app.api

import com.flagshipserver.app.core.HexUtil
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class MarketplaceInstallTests {

    private fun makeClient() = MockScreensClient(simulatedLatencyMs = 0)

    private fun vectorsFile(): File {
        val rel = "packages/protocol/test-vectors/marketplace-install/vectors.json"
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

    private val json = Json { ignoreUnknownKeys = true }

    private fun vectors(): JsonObject = Json.parseToJsonElement(vectorsFile().readText()).jsonObject

    private fun order(o: JsonObject): MarketplaceInstallOrder =
        json.decodeFromJsonElement(MarketplaceInstallOrder.serializer(), o)

    // ── Shared vectors ──────────────────────────────────────────────

    @Test fun vectors_canonicalBytesAndSignaturesMatch() {
        val v = vectors()
        val publicKey = HexUtil.decode(v["publicKeyHex"]!!.jsonPrimitive.content)!!
        val seed = HexUtil.decode(v["seedHex"]!!.jsonPrimitive.content)!!
        val cases = v["vectors"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val o = order(c["order"]!!.jsonObject)
            val bytes = marketplaceInstallCanonicalBytes(o)
            assertEquals(c["canonicalUtf8"]!!.jsonPrimitive.content, String(bytes, Charsets.UTF_8))
            val sig = HexUtil.decode(c["signatureHex"]!!.jsonPrimitive.content)!!
            Ed25519Verify(publicKey).verify(sig, bytes)
            // Ed25519 is deterministic: the seed signs to the same bytes.
            assertEquals(c["signatureHex"]!!.jsonPrimitive.content, HexUtil.encode(Ed25519Sign(seed).sign(bytes)))
        }
    }

    @Test fun vectors_refusedOrdersAreRejected() {
        val refused = vectors()["refused"]!!.jsonArray.map { it.jsonObject }
        assertTrue(refused.isNotEmpty())
        for (c in refused) {
            val why = c["why"]?.jsonPrimitive?.content
            assertThrows("refused: $why", IllegalArgumentException::class.java) {
                marketplaceInstallCanonicalBytes(order(c["order"]!!.jsonObject))
            }
        }
    }

    @Test fun canonicalBytes_refusesControlCharactersAndUnsafeTimes() {
        val ok = MarketplaceInstallOrder("home.a.flagship.services", "bob", "habits", "ab".repeat(32), 1L)
        assertThrows(IllegalArgumentException::class.java) {
            marketplaceInstallCanonicalBytes(ok.copy(creator = "bo\nb"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            marketplaceInstallCanonicalBytes(ok.copy(issuedAt = 9_007_199_254_740_992L))
        }
    }

    // ── Mock records the install envelope ───────────────────────────

    @Test fun mock_recordsInstallEnvelopeOnSuccess() = runTest {
        val c = makeClient()
        val order = MarketplaceInstallOrder(
            serverId = "home.harry.flagship.services",
            creator = "trent",
            slug = "scratchpad",
            bundleSha256Hex = "ab".repeat(32),
            issuedAt = 1_700_000_000_000L,
        )
        val kp = Ed25519Sign.KeyPair.newKeyPair()
        val sig = Ed25519Sign(kp.privateKey).sign(marketplaceInstallCanonicalBytes(order))
        val resp = c.installFromMarketplace(MarketplaceInstallEnvelope(order, HexUtil.encode(sig)))
        assertEquals(1, c.installCalls.size)
        assertEquals(order, c.installCalls[0].request)
        assertEquals(128, c.installCalls[0].signature.length)
        assertTrue(resp.ok)
        assertEquals("trent--scratchpad", resp.serviceId)
    }

    @Test fun mock_refusalCarriesTheServersSentence() = runTest {
        val c = makeClient().apply {
            installShouldFail = true
            installFailureMessage = "This listing changed since you looked at it."
        }
        val order = MarketplaceInstallOrder("x", "a", "b", "ab".repeat(32), 1L)
        try {
            c.installFromMarketplace(MarketplaceInstallEnvelope(order, "00"))
            fail("expected throw")
        } catch (e: ScreensError.Http) {
            assertEquals(400, e.status)
            assertEquals("This listing changed since you looked at it.", e.boxError())
        }
    }

    // ── Browse maps listings ────────────────────────────────────────

    @Test fun browse_mapsListings() = runTest {
        val listings = makeClient().marketplaceBrowse().listings
        assertEquals(listOf("trent", "wendy", "peggy"), listings.map { it.creator })
        val scratchpad = listings.first { it.slug == "scratchpad" }
        assertEquals("Scratchpad", scratchpad.title)
        assertTrue(scratchpad.alreadyInstalled)
        assertEquals("ab".repeat(32), scratchpad.bundleSha256)
        assertTrue(listings.first { it.slug == "feed-reader" }.requiresLlmKey)
    }

    @Test fun listing_decodesBundleAndGate() {
        val l = json.decodeFromString(
            MarketplaceListing.serializer(),
            """{"creator":"bob","slug":"habits","title":"Habits","summary":"s","screenshots":[],""" +
                """"installCount":1,"requiresLlmKey":false,"alreadyInstalled":false,""" +
                """"bundleSha256":"${"ab".repeat(32)}","installGate":"caution"}""",
        )
        assertEquals("ab".repeat(32), l.bundleSha256)
        assertEquals(MarketplaceInstallGate.CAUTION, MarketplaceInstallGate.of(l))
    }

    @Test fun installGate_fallsBackToTheGrade() {
        val base = MarketplaceListing(
            creator = "a", slug = "b", title = "t", summary = "s", screenshots = emptyList(),
            installCount = 0, requiresLlmKey = false, alreadyInstalled = false,
        )
        assertEquals(MarketplaceInstallGate.BLOCK, MarketplaceInstallGate.of(base.copy(scanGrade = "F")))
        assertEquals(MarketplaceInstallGate.ALLOW, MarketplaceInstallGate.of(base.copy(scanGrade = "C")))
        assertEquals(MarketplaceInstallGate.CAUTION, MarketplaceInstallGate.of(base))
        // `.com`'s gate wins over the grade.
        assertEquals(MarketplaceInstallGate.BLOCK, MarketplaceInstallGate.of(base.copy(scanGrade = "A", installGate = "block")))
    }

    // ── Envelope wire shape ─────────────────────────────────────────

    @Test fun envelope_roundTripsThroughJson() {
        val j = Json { encodeDefaults = true; explicitNulls = false }
        val envelope = MarketplaceInstallEnvelope(
            request = MarketplaceInstallOrder("home.harry.flagship.services", "wendy", "wishlist", "cd".repeat(32), 1_700_000_000_000L),
            signature = "ab".repeat(64),
        )
        val encoded = j.encodeToString(MarketplaceInstallEnvelope.serializer(), envelope)
        assertEquals(envelope, j.decodeFromString(MarketplaceInstallEnvelope.serializer(), encoded))
        assertTrue(encoded.contains("\"request\""))
        assertTrue(encoded.contains("\"signature\""))
        assertTrue(encoded.contains("\"bundleSha256Hex\""))
        assertTrue(encoded.contains("\"issuedAt\":1700000000000"))
    }
}
