package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.BoxCommandReply
import com.flagshipserver.app.core.BoxCommandTransport
import com.flagshipserver.app.core.BoxCommander
import com.flagshipserver.app.core.Rescue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom

/**
 * Q01 P08: Add a device (D, an admin phone) and Join (S, a new phone) end to end over an in-memory QR pipe v3 relay and
 * an in-memory `.com` that verifies and stores the chain like the auth-state service (no receipt key: the interim).
 */
class EnrolV3Test {
    private val t0 = 1_790_000_000_000L
    private val sid = "a".repeat(64)
    private val rng = SecureRandom()
    private fun random(n: Int) = ByteArray(n).also(rng::nextBytes)

    private class World(val com: MemoryAuthStateCom, val session: CredentialSession, val admin: SoftwareCredentialSecrets, val umk: ByteArray, val srk: ByteArray)

    private fun world(perms: List<String> = listOf("admin", "order:apps", "order:lifecycle", "unlock:*", "use:apps", "use:directory", "wallet")): World {
        val admin = SoftwareCredentialSecrets.generate("phone")
        val record = admin.record("phone", CredentialCustody.HARDWARE_WRAPPED, t0 - 120_000)
        val g = MemoryAuthStateCom.genesis(admin, record, perms, t0 - 60_000)
        val com = MemoryAuthStateCom(g) { t0 }
        val gState = AuthState.verifyHop(null, g, null, t0)
        val chain = CredentialChainRecord(
            accountId = CredentialSession.str(gState.body["accountId"])!!, credId = record.credIdHex, record = record.canonicalJson,
            genesisHash = gState.stateHash, hops = listOf(AuthState.canonicalJson(g)),
        )
        return World(com, CredentialSession(chain, t0), admin, random(32), random(32))
    }

    private fun secretsFor(w: World): suspend (String, List<String>) -> Map<String, ByteArray> = { kind, perms ->
        val sub = EnrolmentV3.deriveSubRoots(w.srk)
        EnrolmentV3.secretsAllowed(kind, perms).associateWith { name ->
            when (name) {
                "umk" -> w.umk
                "srk" -> w.srk
                "wallet" -> random(32)
                else -> sub.getValue(name)
            }
        }
    }

    private fun cred(s: SoftwareCredentialSecrets, r: CredentialRecord) = EnrolCredential(r, s, s.kemUnlockSeed, s.kemBackupSeed)

    @Test
    fun adminPhoneAddsAPhoneThatJoins() = runBlocking {
        val w = world()
        val behind = w.session.chain
        val (d, s) = MemoryQrRelayV3.pair()
        val newPhone = SoftwareCredentialSecrets.generate("phone")
        val rec = newPhone.record("phone", CredentialCustody.HARDWARE_WRAPPED, t0 - 1_000)
        val link = CompletableDeferred<String>()
        var shown: EnrolApproveV3.Request? = null
        val approved = async {
            EnrolApproveV3.run(
                w.session, { w.admin }, w.com.client(), { _, _ -> d }, "flagshipserver.com",
                showQr = { link.complete(it) },
                confirm = { req -> shown = req; req.defaultKept.toList() + "admin" - "order:lifecycle" },
                secretsFor = secretsFor(w), now = { t0 },
            )
        }
        val url = link.await()
        assertTrue(url.startsWith("https://flagshipserver.com/join#v=3&c=enrol"))
        var sasSeen = ""
        val joined = EnrolJoinV3.join(
            url, "Harbour tablet", listOf("admin", "order:apps", "order:lifecycle", "restore-unlock", "use:apps", "wallet"),
            cred(newPhone, rec), { _, _ -> s }, emptyList(), onSas = { sasSeen = it; true }, now = { t0 },
        )
        val out = approved.await()

        assertEquals(sasSeen, shown!!.sas)
        assertEquals("phone", shown!!.kind)
        assertEquals(EnrolmentV3.fingerprint(rec.credIdHex), shown!!.fingerprint)
        assertEquals(setOf("order:apps", "order:lifecycle", "use:apps", "wallet"), shown!!.defaultKept)
        assertTrue(shown!!.offersAdmin)
        assertEquals(rec.credIdHex, out.credId)
        assertEquals(2L, out.version)
        assertEquals(listOf("admin", "order:apps", "use:apps", "wallet"), joined.permissions)
        assertArrayEquals(w.umk, joined.secrets["umk"])
        assertArrayEquals(w.srk, joined.secrets["srk"])
        assertEquals(setOf("srk", "umk", "visitor-root", "wallet"), joined.secrets.keys)
        assertEquals(true, joined.chain.receipt?.interim)
        assertEquals(2L, w.session.version)

        val sj = CredentialSession(joined.chain, t0)
        assertEquals(CredentialActionState.OK, sj.actionState("app.install", sid, now = t0))
        assertEquals(CredentialActionState.NEEDS_APPROVAL, sj.actionState("server.update", sid, now = t0))
        assertEquals(CredentialActionState.NEEDS_FRESH, sj.actionState("app.install", sid, now = t0 + 25 * 3_600_000L))
        val cmd = sj.signCommand("app.install", sid, JsonObject(mapOf("app" to JsonPrimitive("notes"))), { t0 }, { newPhone })
        assertNotNull(CredentialSession.str(cmd.command.payload["opId"]))
        assertEquals(rec.credIdHex, cmd.sig.cred)
        assertArrayEquals(w.umk, sj.openEnrolSecrets(newPhone.kemBackupSeed!!, t0)["umk"])

        assertEquals(2, w.com.entries.size)
        sj.refresh(w.com.client(), { newPhone }, { t0 })
        assertEquals("harbour", sj.chain.username)

        assertPhoneBehindCatchesUpFromItsBox(behind, w)
    }

    /** A phone holding the chain from before the approval takes the missing entry from its box (`/api/rescue/history`). */
    private suspend fun assertPhoneBehindCatchesUpFromItsBox(behind: CredentialChainRecord, w: World) {
        var held = behind
        val asked = mutableListOf<Int>()
        val digest = "cd".repeat(32)
        val commander = BoxCommander(
            session = { CredentialSession(held, t0) }, signer = { w.admin }, client = w.com.client(),
            transport = object : BoxCommandTransport {
                override suspend fun postToBox(serverDomain: String, body: JsonObject) = BoxCommandReply(500, JsonObject(emptyMap()))
                override suspend fun deposit(accountId: String, body: JsonObject) = BoxCommandReply(500, JsonObject(emptyMap()))
            },
            persist = { held = it }, now = { t0 },
        )
        fun page(entries: List<JsonElement>, more: Boolean) = JsonObject(mapOf("entries" to JsonArray(entries), "more" to JsonPrimitive(more)))

        // Entries that don't verify are not kept.
        commander.catchUp(digest, "test") { _, _ -> page(listOf(w.com.entries.first()), false) }
        assertEquals(1, held.hops.size)

        commander.catchUp(digest, "test") { after, sig ->
            asked += after
            Credential.verifySignature(w.admin.edPub, w.admin.mldsaPub, Rescue.TAG_RESCUE_HISTORY, Rescue.historyBytes(digest, after), sig)
            page(w.com.entries.drop(after).take(1), w.com.entries.size > after + 1)
        }
        assertEquals(listOf(1), asked)
        assertEquals(w.com.entries.size, held.hops.size)
        assertEquals(2L, CredentialSession(held, t0).version)
    }

    @Test
    fun aMemberPhoneByDefaultGetsNoUmk() = runBlocking {
        val w = world()
        val (d, s) = MemoryQrRelayV3.pair()
        val newPhone = SoftwareCredentialSecrets.generate("phone")
        val rec = newPhone.record("phone", CredentialCustody.SOFTWARE, t0 - 1_000)
        val link = CompletableDeferred<String>()
        val approved = async {
            EnrolApproveV3.run(w.session, { w.admin }, w.com.client(), { _, _ -> d }, "flagshipserver.com", { link.complete(it) },
                { it.defaultKept.toList() }, secretsFor(w), now = { t0 })
        }
        val joined = EnrolJoinV3.join(link.await(), "x", listOf("admin", "restore-unlock", "use:apps", "use:directory"), cred(newPhone, rec),
            { _, _ -> s }, emptyList(), onSas = { true }, now = { t0 })
        approved.await()
        assertEquals(listOf("use:apps", "use:directory"), joined.permissions)
        assertEquals(setOf("directory-key", "visitor-root"), joined.secrets.keys)
        assertFalse(CredentialSession(joined.chain, t0).isAdmin)
    }

    @Test
    fun aConflictingHopIsReSignedOnTheHeadThatWon() = runBlocking {
        val w = world()
        val other = SoftwareCredentialSecrets.generate("phone")
        val otherRec = other.record("phone", CredentialCustody.SOFTWARE, t0 - 2_000)
        w.com.raceBeforeNextPost = AuthStateHops.enrolChange(w.session.state, w.admin, w.session.credId, otherRec, listOf("use:apps"), t0)
        val (d, s) = MemoryQrRelayV3.pair()
        val newPhone = SoftwareCredentialSecrets.generate("phone")
        val rec = newPhone.record("phone", CredentialCustody.SOFTWARE, t0 - 1_000)
        val link = CompletableDeferred<String>()
        val approved = async {
            EnrolApproveV3.run(w.session, { w.admin }, w.com.client(), { _, _ -> d }, "x", { link.complete(it) }, { it.defaultKept.toList() },
                secretsFor(w), now = { t0 })
        }
        val joined = EnrolJoinV3.join(link.await(), "x", listOf("use:apps"), cred(newPhone, rec), { _, _ -> s }, emptyList(), onSas = { true }, now = { t0 })
        assertEquals(3L, approved.await().version)
        assertEquals(3, w.com.entries.size)
        assertEquals(listOf("use:apps"), joined.permissions)
    }

    @Test
    fun aNoOnTheNewDeviceEndsTheSessionForBoth() = runBlocking {
        val w = world()
        val (d, s) = MemoryQrRelayV3.pair()
        val newPhone = SoftwareCredentialSecrets.generate("phone")
        val rec = newPhone.record("phone", CredentialCustody.SOFTWARE, t0 - 1_000)
        val link = CompletableDeferred<String>()
        val approver = async {
            runCatching {
                EnrolApproveV3.run(w.session, { w.admin }, w.com.client(), { _, _ -> d }, "x", { link.complete(it) }, { it.requested },
                    secretsFor(w), now = { t0 })
            }
        }
        try {
            EnrolJoinV3.join(link.await(), "x", listOf("use:apps"), cred(newPhone, rec), { _, _ -> s }, emptyList(), onSas = { false }, now = { t0 })
            fail("joined after a No")
        } catch (e: QrPipeException) {
            assertEquals("session-closed", e.code)
        }
        assertEquals("session-closed", (approver.await().exceptionOrNull() as? QrPipeException)?.code)
        assertEquals(1, w.com.entries.size)
    }

    @Test
    fun aMemberCannotApprove() = runBlocking {
        val w = world()
        val member = SoftwareCredentialSecrets.generate("phone")
        val rec = member.record("phone", CredentialCustody.SOFTWARE, t0 - 1_000)
        val change = AuthStateHops.enrolChange(w.session.state, w.admin, w.session.credId, rec, listOf("use:apps"), t0)
        val chain = w.session.chain.copy(credId = rec.credIdHex, record = rec.canonicalJson, hops = w.session.chain.hops + AuthState.canonicalJson(change))
        val ms = CredentialSession(chain, t0)
        val (d, _) = MemoryQrRelayV3.pair()
        var shownQr = false
        try {
            EnrolApproveV3.run(ms, { member }, w.com.client(), { _, _ -> d }, "x", { shownQr = true }, { it.requested }, secretsFor(w), now = { t0 })
            fail("a member approved")
        } catch (e: CredentialSessionException) {
            assertEquals("needs-admin-device", e.code)
        }
        assertFalse(shownQr)
    }

    @Test
    fun joinLinksAreReadOnlyFromJoinPaths() {
        val d = QrDisplayer("enrol", now = t0)
        val url = d.url("flagshipserver.com")
        assertNotNull(EnrolJoinV3.parseLink(url))
        assertNotNull(EnrolJoinV3.parseLink("#" + url.substringAfter('#')))
        assertEquals(null, EnrolJoinV3.parseLink(url.replace("/join#", "/share#")))
        assertEquals(null, EnrolJoinV3.parseLink("hello"))
    }
}
