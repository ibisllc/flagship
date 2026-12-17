package com.flagshipserver.app.desk

import com.flagshipserver.app.core.OrgClient
import com.flagshipserver.app.core.OrgHttp
import com.flagshipserver.app.core.OrgJson
import com.flagshipserver.app.core.OrgReadTokens
import com.flagshipserver.app.core.genesis
import com.flagshipserver.app.core.pq.OrgAuthority
import com.flagshipserver.app.core.pq.OrgAuthorityEntry
import com.flagshipserver.app.core.pq.OrgAuthorityException
import com.flagshipserver.app.core.pq.OrgPage
import com.flagshipserver.app.core.pq.OrgSeat
import com.flagshipserver.app.core.pq.OrgSeatBook
import com.flagshipserver.app.core.pq.OrgSeatGrant
import com.flagshipserver.app.core.pq.OrgSeatRole
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.PqTrust
import com.flagshipserver.app.core.pq.PqVectors
import com.flagshipserver.app.core.voici.VoiciCallHours
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

class OrgPageTest {
    private val vectors = PqVectors.load("packages/protocol/test-vectors/desk-device/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.n(k: String) = s(k).toLong()

    @Test fun pageRecordsMatchTheSharedVectors() {
        val page = vectors["page"]!!.jsonObject
        val p = page["fields"]!!.jsonObject
        assertEquals(page.s("canonical"), String(OrgPage.canonicalPage(p.s("orgId"), p.s("account"), p.n("version"), p["settings"]!!.jsonObject, p.n("oarVersion"), p.n("issuedAt"))))
        val content = vectors["pageContent"]!!.jsonObject
        val c = content["fields"]!!.jsonObject
        assertEquals(content.s("canonical"), String(OrgPage.canonicalContent(c.s("orgId"), c.n("version"), c.s("contentSha256"), c.n("oarVersion"), c.n("issuedAt"))))
        val body = vectors["pageBody"]!!.jsonObject
        assertEquals(body.s("canonical"), String(OrgPage.jsonBytes(body["body"]!!.jsonObject)))
        assertEquals(body["body"], PageWire.body(PageWire.read(null, body["body"]!!.jsonObject, 1, "acme")))
    }

    private val now = 1_800_000_000_000L
    private val org = "0a".repeat(16)
    private val founder = "0b".repeat(16)

    /** `.com` as far as the editor sees it: the org's records and the two page records. */
    private inner class Com {
        val ed = ByteArray(32) { 1 }
        val ml = ByteArray(32) { 2 }
        val keys = PqHybrid.hybridSigKeygen(ed, ml)
        val binding = PqTrust.signPqKeyBinding(
            PqTrust.Statement("org-seat-admin", OrgAuthority.seatSubject(org, founder), PqHex.encode(keys.publicKey.copyOfRange(0, 32)), PqHex.encode(keys.publicKey.copyOfRange(32, keys.publicKey.size)), now),
        ) { m -> PqHybrid.hybridSign(keys.secretKey, PqTrust.TAG_PQ_KEY_BINDING, m) }
        val keyId = OrgAuthority.keyIdHex(binding.ed25519PubHex, binding.mldsaPubHex)
        val record = OrgAuthority.genesis(org, founder, binding, now)
        val entry = OrgAuthorityEntry(
            record, "genesis",
            listOf(OrgAuthority.signApproval(org, 0, OrgAuthority.canonicalAuthority(record), founder, keyId, now, now + 86_400_000) { p, m -> PqHybrid.hybridSign(keys.secretKey, p, m) }),
            null, null,
        )
        var page: JsonObject? = null
        var content: JsonObject? = null
        val posts = mutableListOf<String>()

        val http = OrgHttp { method, path, body ->
            val sub = path.removePrefix("/api/orgs/$org/")
            200 to when {
                method == "POST" -> {
                    posts += sub
                    if (sub == "page") page = body else content = body
                    JsonObject(emptyMap())
                }
                sub == "authority" -> buildJsonObject { put("org", buildJsonObject { put("name", "acme") }); put("entries", buildJsonArray { add(OrgJson.entry(entry)) }) }
                sub == "page" -> buildJsonObject { put("page", page ?: JsonNull); put("content", content ?: JsonNull) }
                else -> JsonObject(emptyMap())
            }
        }

        fun store(seat: String = founder) = LiveDeskPageStore(
            OrgClient(http, OrgReadTokens()),
            PageSigner(org, seat, keyId, "acme", OrgAuthority.authorityHash(record)) { p, m -> PqHybrid.hybridSign(keys.secretKey, p, m) },
            inboxSeed = { ByteArray(32) { 7 } },
            now = { now },
        )
    }

    private fun draft(from: DeskContent) = from.copy(
        businessName = "Acme Assurance",
        about = "Assurance à Douala.",
        theme = PageTheme.SEA,
        hours = VoiciCallHours("1111100", "0800", "1700", "Africa/Douala"),
        slides = listOf(
            Slide("s1", SlideLayout.COVER, "Bonjour", "Nous répondons."),
            Slide("s2", SlideLayout.LIST, "Trois étapes", bullets = listOf("Appelez", "", "Envoyez")),
            Slide("s3", SlideLayout.FORM, "Vos informations", fields = listOf(FormField("f1", "Nom", FieldKind.TEXT), FormField("f2", "Téléphone", FieldKind.PHONE))),
        ),
    )

    @Test fun publishThenReadBack() = runBlocking {
        val com = Com()
        val first = com.store()
        val empty = first.content()
        assertEquals(PageAccess(settings = true, unpublished = true), first.access())
        first.publish(draft(empty))
        assertEquals(listOf("page", "page-content"), com.posts)

        val read = com.store().content()
        assertEquals("Acme Assurance", read.businessName)
        assertEquals(listOf("Appelez", "Envoyez"), read.slides[1].bullets)
        assertEquals("Africa/Douala", read.hours!!.zone)

        // The request bodies `.com`'s own handlers are run against (packages/control-plane/tests/orgPageAndroid.test.ts).
        System.getenv("ORG_PAGE_INTEROP_OUT")?.let { out ->
            File(out).writeText(buildJsonObject { put("now", now); put("genesis", OrgJson.entry(com.entry)); put("page", com.page!!); put("pageContent", com.content!!) }.toString() + "\n")
        }

        // Only what changed is signed again.
        com.posts.clear()
        val again = com.store()
        again.publish(again.content().copy(about = "Nouveau."))
        assertEquals(listOf("page-content"), com.posts)
    }

    @Test fun settingsThisBuildDoesNotKnowAreKept() = runBlocking {
        val published = buildJsonObject {
            put("displayName", "Old"); put("inboxPubHex", "ab"); put("hours", JsonNull); put("maxQueue", 5); put("maxWaitMin", 6)
            put("smsDailyMax", 7); put("powBits", 20); put("smsCountry", "237")
        }
        val next = PageWire.settings(PageWire.read(published, null, 1, "acme").copy(businessName = "New"), published) { error("keeps the key") }
        assertEquals(JsonPrimitive("237"), next["smsCountry"])
        assertEquals(JsonPrimitive("ab"), next["inboxPubHex"])
        assertEquals(JsonPrimitive(20), next["powBits"])
        assertEquals(JsonPrimitive("New"), next["displayName"])
    }

    @Test fun aChangedPageIsNotOpened() = runBlocking {
        val com = Com()
        com.store().let { s -> s.publish(draft(s.content())) }
        val page = com.page!!["page"]!!.jsonObject
        val settings = JsonObject(page["settings"]!!.jsonObject + ("inboxPubHex" to JsonPrimitive("cd".repeat(1216))))
        com.page = JsonObject(com.page!! + ("page" to JsonObject(page + ("settings" to settings))))
        val e = assertThrows(DeskPageException::class.java) { runBlocking { com.store().content() } }
        assertEquals(PageFailure.UNVERIFIED, e.failure)
    }

    @Test fun someoneElsesPublishIsNotOverwritten() = runBlocking {
        val com = Com()
        com.store().let { s -> s.publish(draft(s.content())) }
        val stale = com.store()
        val loaded = stale.content()
        com.store().let { s -> s.publish(s.content().copy(about = "Theirs.")) }
        com.posts.clear()
        val e = assertThrows(DeskPageException::class.java) { runBlocking { stale.publish(loaded.copy(about = "Mine.")) } }
        assertEquals(PageFailure.CHANGED, e.failure)
        assertEquals(emptyList<String>(), com.posts)
    }

    @Test fun aSeatWithoutTheRoleCannotOpenTheEditor() {
        val e = assertThrows(DeskPageException::class.java) { runBlocking { Com().store("0c".repeat(16)).content() } }
        assertEquals(PageFailure.NOT_ALLOWED, e.failure)
    }

    /** A page editor's lone approval counts for content only, and only while the seat holds the role. */
    @Test fun pageEditorSignsContentOnly() {
        val com = Com()
        val state = OrgAuthority.verifyChain(listOf(com.entry), OrgAuthority.authorityHash(com.record), now, emptyList(), emptyList(), emptyList(), emptyMap())
        val editor = "0c".repeat(16)
        val key = state.binding(0, founder)!!
        fun book(expiresAt: Long) = OrgSeatBook().also {
            it.seats[editor] = OrgSeat(editor, listOf(OrgSeatRole.ServiceAdmin(listOf(OrgPage.PAGE_REF))), key, key, OrgSeatGrant(org, editor, "", "", "", "", 0, now, expiresAt))
        }
        val order = OrgPage.canonicalContent(org, 1, "0".repeat(64), 0, now)
        val approvals = listOf(OrgAuthority.signApproval(org, 0, order, editor, com.keyId, now, now + 1000) { p, m -> PqHybrid.hybridSign(com.keys.secretKey, p, m) })
        OrgAuthority.verifyRecorded(state, book(now + 1000), order, approvals, 0, now, pageEdit = true)
        assertThrows(OrgAuthorityException::class.java) { OrgAuthority.verifyRecorded(state, book(now + 1000), order, approvals, 0, now) }
        assertThrows(OrgAuthorityException::class.java) { OrgAuthority.verifyRecorded(state, book(now), order, approvals, 0, now, pageEdit = true) }
    }
}
