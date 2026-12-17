package com.flagshipserver.app.desk

import com.flagshipserver.app.core.OrgClient
import com.flagshipserver.app.core.OrgClientException
import com.flagshipserver.app.core.num
import com.flagshipserver.app.core.str
import com.flagshipserver.app.core.pq.OrgAdminKind
import com.flagshipserver.app.core.pq.OrgApproval
import com.flagshipserver.app.core.pq.OrgAuthority
import com.flagshipserver.app.core.pq.OrgAuthorityWire
import com.flagshipserver.app.core.pq.OrgPage
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.voici.VoiciCallHoursSettings
import com.flagshipserver.app.core.OrgJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Base64

/** The seat this phone publishes with. [sign] is the seat admin key; null while the session is locked. */
class PageSigner(
    val orgId: String,
    val seatId: String,
    val keyId: String,
    val account: String,
    val genesisHash: String,
    val sign: (purpose: String, payload: ByteArray) -> ByteArray?,
)

/**
 * The company page against `.com`. Everything read is checked against the org's authority chain (from the pinned
 * genesis hash) before it is shown, because publishing signs it back.
 */
class LiveDeskPageStore(
    private val client: OrgClient,
    private val signer: PageSigner,
    private val inboxSeed: () -> ByteArray,
    private val unlock: suspend () -> Unit = {},
    private val now: () -> Long = { System.currentTimeMillis() },
) : DeskPageStore {
    private var access = PageAccess()
    private var loaded: Loaded? = null

    private class Loaded(
        val pageVersion: Long,
        val settings: JsonObject?,
        val contentVersion: Long,
        val body: JsonObject?,
        val needsReview: Boolean,
    )

    override fun access(): PageAccess = access

    override suspend fun content(): DeskContent = guarded {
        val snap = client.snapshot(signer.orgId, signer.genesisHash, now())
        val admin = snap.state.current.admins.any { it.seatId == signer.seatId && it.kind == OrgAdminKind.ADMIN }
        if (!admin && !OrgAuthority.canEditPage(snap.book, signer.seatId, now())) throw DeskPageException(PageFailure.NOT_ALLOWED)
        val got = client.page(signer.orgId)
        val index = got["page"] as? JsonObject
        val content = got["content"] as? JsonObject
        var pageVersion = 0L
        var settings: JsonObject? = null
        if (index != null) {
            val page = index["page"] as? JsonObject ?: unverified()
            val s = page["settings"] as? JsonObject ?: unverified()
            pageVersion = num(page, "version") ?: unverified()
            val oar = num(page, "oarVersion") ?: unverified()
            val issuedAt = num(page, "issuedAt") ?: unverified()
            if (str(page, "orgId") != signer.orgId || str(page, "account") != signer.account) unverified()
            val order = OrgPage.canonicalPage(signer.orgId, signer.account, pageVersion, s, oar, issuedAt)
            checked { OrgAuthority.verifyRecorded(snap.state, snap.book, order, OrgAuthorityWire.approvals(index["approvals"]), oar, now()) }
            settings = s
        }
        var contentVersion = 0L
        var body: JsonObject? = null
        var review = false
        if (content != null) {
            val record = content["record"] as? JsonObject ?: unverified()
            val b = content["body"] as? JsonObject ?: unverified()
            contentVersion = num(record, "version") ?: unverified()
            val oar = num(record, "oarVersion") ?: unverified()
            val issuedAt = num(record, "issuedAt") ?: unverified()
            val sha = str(record, "contentSha256") ?: unverified()
            if (str(record, "orgId") != signer.orgId || sha != OrgPage.sha256Hex(OrgPage.jsonBytes(b))) unverified()
            val order = OrgPage.canonicalContent(signer.orgId, contentVersion, sha, oar, issuedAt)
            review = runCatching {
                OrgAuthority.verifyRecorded(snap.state, snap.book, order, OrgAuthorityWire.approvals(content["approvals"]), oar, now(), pageEdit = true)
            }.isFailure
            body = b
        }
        loaded = Loaded(pageVersion, settings, contentVersion, body, review)
        access = PageAccess(settings = admin, needsReview = review, unpublished = index == null || content == null)
        PageWire.read(settings, body, contentVersion, signer.account)
    }

    override suspend fun publish(content: DeskContent) = guarded {
        val was = loaded ?: throw DeskPageException(PageFailure.OFFLINE)
        unlock()
        val snap = client.snapshot(signer.orgId, signer.genesisHash, now())
        val current = client.page(signer.orgId)
        val pageNow = num((current["page"] as? JsonObject)?.get("page") as? JsonObject, "version") ?: 0L
        val contentNow = num((current["content"] as? JsonObject)?.get("record") as? JsonObject, "version") ?: 0L
        if (pageNow != was.pageVersion || contentNow != was.contentVersion) throw DeskPageException(PageFailure.CHANGED)

        val body = PageWire.body(content)
        val bytes = OrgPage.jsonBytes(body)
        if (bytes.size > OrgPage.CONTENT_MAX_BYTES) throw DeskPageException(PageFailure.TOO_BIG)
        val oar = snap.state.current.version
        val t = now()

        var pageVersion = was.pageVersion
        var settings = was.settings
        val next = if (access.settings) PageWire.settings(content, was.settings) { newInboxPubHex() } else null
        if (next != null && next != was.settings) {
            pageVersion += 1
            val order = OrgPage.canonicalPage(signer.orgId, signer.account, pageVersion, next, oar, t)
            client.putPage(signer.orgId, buildJsonObject {
                put("page", buildJsonObject {
                    put("orgId", signer.orgId); put("account", signer.account); put("version", pageVersion)
                    put("settings", next); put("oarVersion", oar); put("issuedAt", t)
                })
                put("approvals", approvals(order, oar, t))
            })
            settings = next
            loaded = Loaded(pageVersion, settings, was.contentVersion, was.body, was.needsReview)
        }
        if (settings == null) throw DeskPageException(PageFailure.NEEDS_ADMIN)

        var contentVersion = was.contentVersion
        if (body != was.body || was.needsReview) {
            contentVersion += 1
            val sha = OrgPage.sha256Hex(bytes)
            val order = OrgPage.canonicalContent(signer.orgId, contentVersion, sha, oar, t)
            client.putPageContent(signer.orgId, buildJsonObject {
                put("record", buildJsonObject {
                    put("orgId", signer.orgId); put("version", contentVersion); put("contentSha256", sha)
                    put("oarVersion", oar); put("issuedAt", t)
                })
                put("approvals", approvals(order, oar, t))
                put("body", body)
            })
        }
        loaded = Loaded(pageVersion, settings, contentVersion, body, false)
        access = access.copy(needsReview = false, unpublished = false)
    }

    private fun approvals(order: ByteArray, oar: Long, t: Long): JsonArray {
        val a: OrgApproval = OrgAuthority.signApproval(signer.orgId, oar, order, signer.seatId, signer.keyId, t, t + DAY) { p, m ->
            signer.sign(p, m) ?: throw DeskPageException(PageFailure.LOCKED)
        }
        return buildJsonArray { add(OrgJson.approval(a)) }
    }

    private fun newInboxPubHex(): String {
        val seed = inboxSeed()
        return try { PqHex.encode(PqHybrid.hybridSealKeygen(seed).publicKey) } finally { seed.fill(0) }
    }

    private fun unverified(): Nothing = throw DeskPageException(PageFailure.UNVERIFIED)

    private inline fun checked(block: () -> Unit) { runCatching(block).onFailure { unverified() } }

    private suspend fun <T> guarded(block: suspend () -> T): T = try {
        block()
    } catch (e: DeskPageException) {
        throw e
    } catch (e: OrgClientException) {
        throw DeskPageException(
            when {
                e.status == 409 || e.code == "org-stale-oar" -> PageFailure.CHANGED
                e.status == 403 -> PageFailure.NOT_ALLOWED
                else -> PageFailure.OFFLINE
            },
        )
    } catch (e: com.flagshipserver.app.core.pq.OrgAuthorityException) {
        throw DeskPageException(PageFailure.UNVERIFIED)
    } catch (e: java.io.IOException) {
        throw DeskPageException(PageFailure.OFFLINE)
    }

    private companion object { const val DAY = 24 * 60 * 60 * 1000L }
}

/** Between the editor's [DeskContent] and the signed JSON of orgPage.ts. */
object PageWire {
    private const val NEW_PAGE_POW_BITS = 18

    fun read(settings: JsonObject?, body: JsonObject?, version: Long, account: String): DeskContent {
        fun int(k: String, d: Int) = num(settings, k)?.toInt() ?: d
        val deck = (body?.get("deck") as? JsonArray)?.mapNotNull { (it as? JsonObject)?.let(::slide) }.orEmpty()
        return DeskContent(
            block = if (str(body, "layout") == "comments") PageBlock.COMMENTS else PageBlock.SLIDESHOW,
            theme = PageTheme.entries.firstOrNull { it.name.lowercase() == str(body, "theme") } ?: PageTheme.CLASSIC,
            slides = deck,
            script = emptyList(),
            version = version.toInt(),
            businessName = str(settings, "displayName") ?: account,
            about = str(body, "bio").orEmpty(),
            hours = settings?.get("hours")?.takeIf { it !is JsonNull }?.let(VoiciCallHoursSettings::parseHours),
            maxQueue = int("maxQueue", DeskContent(PageBlock.SLIDESHOW, PageTheme.CLASSIC, emptyList(), emptyList(), 0).maxQueue),
            maxWaitMin = int("maxWaitMin", 60),
            smsDailyMax = int("smsDailyMax", 100),
        )
    }

    private fun slide(o: JsonObject): Slide? {
        val layout = SlideLayout.entries.firstOrNull { it.name.lowercase() == str(o, "layout") } ?: return null
        return Slide(
            id = str(o, "id") ?: return null,
            layout = layout,
            title = str(o, "title").orEmpty(),
            body = str(o, "body").orEmpty(),
            bullets = (o["bullets"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty(),
            fields = (o["fields"] as? JsonArray)?.mapNotNull { f ->
                (f as? JsonObject)?.let {
                    FormField(str(it, "id") ?: return@let null, str(it, "label").orEmpty(), FieldKind.entries.firstOrNull { k -> k.name.lowercase() == str(it, "kind") } ?: FieldKind.TEXT)
                }
            }.orEmpty(),
            image = str(o, "image"),
        )
    }

    fun body(c: DeskContent): JsonObject = buildJsonObject {
        put("v", 1)
        put("bio", c.about.trim())
        put("theme", c.theme.name.lowercase())
        put("layout", if (c.block == PageBlock.COMMENTS) "comments" else "slideshow")
        put("deck", buildJsonArray {
            c.slides.forEach { s ->
                add(buildJsonObject {
                    put("id", s.id); put("layout", s.layout.name.lowercase()); put("title", s.title.trim())
                    if (s.body.isNotBlank()) put("body", s.body.trim().take(600))
                    s.image?.let { put("image", it) }
                    if (s.layout == SlideLayout.LIST) put("bullets", buildJsonArray { s.bullets.filter { it.isNotBlank() }.forEach { add(JsonPrimitive(it.trim().take(160))) } })
                    if (s.layout == SlideLayout.FORM) put("fields", buildJsonArray {
                        s.fields.forEach { f ->
                            add(buildJsonObject {
                                put("id", f.id); put("label", f.label.trim().take(160))
                                // The signed format has no multiple choice; such a field is asked as text.
                                put("kind", if (f.kind == FieldKind.CHOICE) "text" else f.kind.name.lowercase())
                            })
                        }
                    })
                })
            }
        })
    }

    /** The settings to sign: what was published with the edited values over it, so fields this build doesn't know stay. */
    fun settings(c: DeskContent, published: JsonObject?, newInboxPubHex: () -> String): JsonObject {
        val edited: Map<String, JsonElement> = mapOf(
            "displayName" to JsonPrimitive(c.businessName.trim()),
            "hours" to (c.hours?.toJson() ?: JsonNull),
            "maxQueue" to JsonPrimitive(c.maxQueue),
            "maxWaitMin" to JsonPrimitive(c.maxWaitMin),
            "smsDailyMax" to JsonPrimitive(c.smsDailyMax),
        )
        val base = published ?: JsonObject(mapOf("inboxPubHex" to JsonPrimitive(newInboxPubHex()), "powBits" to JsonPrimitive(NEW_PAGE_POW_BITS)))
        return JsonObject(base + edited)
    }
}
