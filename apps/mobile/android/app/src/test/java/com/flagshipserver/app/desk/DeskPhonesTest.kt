package com.flagshipserver.app.desk

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.core.OrgHttp
import com.flagshipserver.app.core.OrgReadTokens
import com.flagshipserver.app.core.pq.DeskDevice
import com.flagshipserver.app.core.pq.DeskOrders
import com.flagshipserver.app.core.pq.OrgApproval
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.viewmodels.DeskApprover
import com.flagshipserver.app.viewmodels.DeskPhonesViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.Base64

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DeskPhonesTest {
    private val org = "0a".repeat(16)
    private val sent = mutableListOf<Pair<String, JsonObject>>()
    private var added = false

    @Before fun main() = Dispatchers.setMain(UnconfinedTestDispatcher())
    @After fun reset() = Dispatchers.resetMain()

    private fun store(name: String) =
        DeskPhoneStore(ApplicationProvider.getApplicationContext<Context>().getSharedPreferences(name, Context.MODE_PRIVATE))

    private fun json(s: String) = Json.parseToJsonElement(s).jsonObject

    /** `.com` as far as desk phones go: what waits, what was added, and every body posted. */
    private fun com(phone: DeskPhoneStore) = OrgHttp { method, path, body ->
        if (body != null) sent += path to body
        val waiting = """{"desk":"${phone.desk}","name":"Marie","deskPub":"${phone.deskPub}","kemPub":"${phone.kemPub}"}"""
        when {
            path.endsWith("/status") -> if (added) 200 to json("""{"account":"acme","repId":"${"1".repeat(32)}","name":"Marie"}""") else 404 to json("{}")
            path.endsWith("read-token") -> 403 to json("{}")
            method == "GET" && path.endsWith("/desks") -> 200 to json(if (added) """{"desks":[{"record":$waiting}],"revocations":[]}""" else """{"desks":[],"revocations":[]}""")
            method == "GET" && path.endsWith("desk-requests") -> 200 to json(if (added) """{"requests":[]}""" else """{"requests":[$waiting]}""")
            else -> {
                if (path == "/api/orgs/$org/desks") added = true
                200 to json("{}")
            }
        }
    }

    private fun client(phone: DeskPhoneStore) = DeskOrgClient(com(phone), OrgReadTokens()) { 1_800_000_000_000 }

    @Test fun vectors() {
        val file = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "packages/protocol/test-vectors/desk-join/vectors.json") }.first { it.exists() }
        val v = json(file.readText())
        fun fields(k: String) = v[k]!!.jsonObject["fields"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content }
        fun canonical(k: String) = v[k]!!.jsonObject["canonical"]!!.jsonPrimitive.content
        val j = fields("join")
        assertEquals(canonical("join"), String(DeskOrders.join(j["orgId"]!!, j["desk"]!!, j["deskPub"]!!, j["kemPub"]!!, j["name"]!!, j["issuedAt"]!!.toLong())))
        val s = fields("status")
        assertEquals(canonical("status"), String(DeskOrders.status(s["orgId"]!!, s["desk"]!!, s["issuedAt"]!!.toLong())))
        val p = fields("push")
        assertEquals(canonical("push"), String(DeskOrders.push(p["orgId"]!!, p["desk"]!!, p["platform"]!!, p["token"]!!, p["issuedAt"]!!.toLong())))
        assertEquals(v["joinCode"]!!.jsonPrimitive.content, DeskOrders.joinCode(j["deskPub"]!!, j["kemPub"]!!))
    }

    @Test fun deviceVectors() {
        val file = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "packages/protocol/test-vectors/desk-device/vectors.json") }.first { it.exists() }
        val v = json(file.readText())
        val record = v["record"]!!.jsonObject
        val f = record["fields"]!!.jsonObject
        fun s(k: String) = f[k]!!.jsonPrimitive.content
        fun n(k: String) = s(k).toLong()
        val device = DeskDevice(
            s("orgId"), s("account"), s("desk"), s("repId"), s("deskPub"), s("kemPub"), s("name"),
            f["queues"]!!.jsonArray.map { it.jsonPrimitive.content }, n("oarVersion"), n("issuedAt"), n("expiresAt"),
        )
        assertEquals(record["canonical"]!!.jsonPrimitive.content, String(DeskOrders.device(device)))
        val revocation = v["revocation"]!!.jsonObject
        val r = revocation["fields"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content }
        assertEquals(
            revocation["canonical"]!!.jsonPrimitive.content,
            String(DeskOrders.revocation(r["orgId"]!!, r["desk"]!!, r["oarVersion"]!!.toLong(), r["issuedAt"]!!.toLong())),
        )
    }

    @Test fun inviteCode() {
        assertEquals(org to "acme", DeskInviteCode.parse(DeskInviteCode.make(org, "acme")))
        assertNull(DeskInviteCode.parse("https://flagshipserver.com/join"))
        assertNull(DeskInviteCode.parse("https://example.com/desk-join#o=$org&a=acme"))
    }

    @Test fun aPhoneAsksAndIsAddedByOneAdmin() = runBlocking {
        val phone = store("phone")
        val join = DeskJoinViewModel(phone, client(phone))
        join.scan(DeskInviteCode.make(org, "acme"))
        join.send("Marie")
        assertEquals(phone.joinCode, join.ui.value.code)
        join.check()
        assertNull(phone.profile)

        val seed = ByteArray(32) { 5 }
        val signed = mutableListOf<String>()
        val approver = DeskApprover { order, version, at ->
            signed += String(order).substringBefore('|')
            OrgApproval(org, version, "p", "0".repeat(64), "1".repeat(32), "2".repeat(64), at + 1, at, "sig")
        }
        val admin = DeskPhonesViewModel(org, "acme", client(phone), { 3 }, approver, { seed.copyOf() }, { 1_800_000_000_000 })
        admin.refresh()
        val waiting = admin.ui.value.roster!!.waiting.single()
        assertEquals(phone.joinCode, waiting.code)
        admin.add(waiting)

        assertEquals(listOf("flagship/desk-device/v1", "flagship/desk-inbox-key/v1"), signed)
        assertTrue(admin.ui.value.roster!!.waiting.isEmpty())
        assertEquals("Marie", admin.ui.value.roster!!.desks.single().name)
        // The page's inbox key reaches that phone, and only opens with its own key.
        val delivery = sent.first { it.first.endsWith("/inbox-key") }.second["delivery"]!!.jsonObject
        val sealed = Base64.getUrlDecoder().decode(delivery["sealed"]!!.jsonPrimitive.content)
        join.check()
        val profile = phone.profile!!
        val opened = PqHybrid.hybridOpen(profile.kemSeed, DeskProtocol.INBOX_KEY_PURPOSE, listOf(org.toByteArray(), profile.desk.toByteArray()), sealed)
        assertEquals(PqHex.encode(seed), PqHex.encode(opened.plaintext))
        assertEquals("acme", profile.account)
        assertNotNull(sent.first { it.first.endsWith("desk-requests") }.second["signature"])
    }

    @Test fun withoutTheInboxKeyThePhoneIsStillAdded() = runBlocking {
        val phone = store("other")
        DeskJoinViewModel(phone, client(phone)).apply { scan(DeskInviteCode.make(org, "acme")); send("Marie") }
        val admin = DeskPhonesViewModel(org, "acme", client(phone), { 1 }, { _, v, at -> OrgApproval(org, v, "p", "0".repeat(64), "1".repeat(32), "2".repeat(64), at + 1, at, "s") }, { null })
        admin.refresh()
        admin.add(admin.ui.value.roster!!.waiting.single())
        assertTrue(admin.ui.value.withoutNotes)
        assertTrue(sent.none { it.first.endsWith("/inbox-key") })
        admin.remove(phone.desk)
        assertTrue(sent.any { it.first.endsWith("/revoke") })
    }

    @Test fun theShiftCounterClimbsAndForgettingDropsTheKeys() {
        val phone = store("counter")
        assertEquals(1L, phone.next())
        assertEquals(2L, phone.next())
        val key = phone.deskPub
        phone.forget()
        assertTrue(phone.deskPub != key)
    }

    @Test fun erasingTheDeskDropsItsCertificate() {
        val app = ApplicationProvider.getApplicationContext<Context>()
        val certs = app.getSharedPreferences(DeskPhoneRoute.CERT_PREFS, Context.MODE_PRIVATE)
        certs.edit().putString("phone-cert.desk-x.chain", "pem").commit()
        DeskSession.forget(app)
        assertTrue(certs.all.isEmpty())
    }
}
