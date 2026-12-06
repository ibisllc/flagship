package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.CommandV1
import com.flagshipserver.app.core.pq.Credential
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialCustody
import com.flagshipserver.app.core.pq.CredentialRecord
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.MemoryAuthStateCom
import com.flagshipserver.app.core.pq.SoftwareCredentialSecrets
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Q01 P32: owner orders as `flagship/command/v1` commands through [BoxCommander], against the in-memory `.com` and a
 * recording transport. The head lists no server (a join is the box's), so the account-wide ops run end to end and the
 * server-bound ones are refused as the phone would refuse them.
 */
class BoxCommandTest {
    private val t0 = 1_790_000_000_000L

    private class Transport : BoxCommandTransport {
        val boxPosts = mutableListOf<Pair<String, JsonObject>>()
        val deposits = mutableListOf<Pair<String, JsonObject>>()
        var failNext = false
        var reply = BoxCommandReply(200, JsonObject(mapOf("ok" to JsonPrimitive(true), "state" to JsonPrimitive("done"), "outcome" to JsonObject(mapOf("adopted" to JsonPrimitive(true))))))
        override suspend fun postToBox(serverDomain: String, body: JsonObject): BoxCommandReply {
            if (failNext) { failNext = false; throw java.io.IOException("offline") }
            boxPosts += serverDomain to body; return reply
        }
        override suspend fun deposit(accountId: String, body: JsonObject): BoxCommandReply {
            if (failNext) { failNext = false; throw java.io.IOException("offline") }
            deposits += accountId to body; return reply
        }
    }

    private class World(val commander: BoxCommander, val transport: Transport, val record: CredentialRecord, val session: CredentialSession, val persisted: IntArray)

    private fun world(permissions: List<String> = listOf("admin", "order:lifecycle", "use:directory")): World {
        val admin = SoftwareCredentialSecrets.generate("phone")
        val record = admin.record("phone", CredentialCustody.HARDWARE_WRAPPED, t0 - 120_000)
        val g = MemoryAuthStateCom.genesis(admin, record, permissions, t0 - 60_000)
        val com = MemoryAuthStateCom(g) { t0 }
        val gState = AuthState.verifyHop(null, g, null, t0)
        var chain = CredentialChainRecord(
            accountId = CredentialSession.str(gState.body["accountId"])!!, credId = record.credIdHex, record = record.canonicalJson,
            genesisHash = gState.stateHash, hops = listOf(AuthState.canonicalJson(g)),
        )
        val persisted = intArrayOf(0)
        val transport = Transport()
        val commander = BoxCommander(
            session = { CredentialSession(chain, t0) }, signer = { admin }, client = com.client(),
            transport = transport, persist = { chain = it; persisted[0]++ }, now = { t0 },
        )
        return World(commander, transport, record, CredentialSession(chain, t0), persisted)
    }

    private fun order(ids: List<String> = listOf("ab".repeat(16))) = BoxCommandRequest(
        op = "server.order", payload = JsonObject(mapOf("order" to JsonArray(ids.map { JsonPrimitive(it) }))),
        delivery = BoxCommandDelivery.LANE, reason = "test",
    )

    @Test fun anAccountWideOrderIsSignedWithTheCredentialAndDepositedInTheLane() = runBlocking {
        val w = world()
        val answer = w.commander.send(order())
        assertEquals(BoxCommandRoute.LANE, answer.via)
        assertEquals(1, w.transport.deposits.size)
        assertTrue(w.transport.boxPosts.isEmpty())
        assertEquals(w.session.accountId, w.transport.deposits[0].first)
        val cmd = w.transport.deposits[0].second["command"] as JsonObject
        assertEquals(JsonPrimitive("server.order"), cmd["op"])
        assertEquals(JsonPrimitive("*"), cmd["serverId"])
        assertEquals(JsonPrimitive(w.record.credIdHex), cmd["signer"])
        assertEquals(JsonPrimitive(t0), cmd["issuedAt"])
        assertNotNull((cmd["payload"] as JsonObject)["opId"])
        assertTrue("the refreshed chain is kept", w.persisted[0] > 0)

        // The signature verifies under the credential's keys over the §29.1 canonical bytes.
        val unsigned = CommandV1.Unsigned(
            op = "server.order", accountId = (cmd["accountId"] as JsonPrimitive).content, serverId = "*", signer = w.record.credIdHex,
            authVersion = (cmd["authVersion"] as JsonPrimitive).content.toLong(), stateHash = (cmd["stateHash"] as JsonPrimitive).content,
            payload = cmd["payload"] as JsonObject, nonce = (cmd["nonce"] as JsonPrimitive).content,
            issuedAt = t0, expiresAt = (cmd["expiresAt"] as JsonPrimitive).content.toLong(),
        )
        Credential.verifySignatureAmong(listOf(w.record), CommandV1.TAG, CommandV1.canonical(unsigned).toByteArray(), cmd["sig"])
    }

    @Test fun aCredentialWithoutThePermissionSignsNothing() = runBlocking {
        val w = world(permissions = listOf("admin"))
        assertEquals(BoxCommandGate.NEEDS_APPROVAL, w.commander.gate("server.order", null))
        try {
            w.commander.send(order())
            fail("signed without order:lifecycle")
        } catch (e: BoxCommandRefusal) {
            assertEquals("permission-denied", e.code)
            assertEquals(BoxCommandRefusal("permission-denied").sentence, e.sentence)
        }
        assertTrue(w.transport.deposits.isEmpty())
    }

    @Test fun aServerTheHeadDoesNotListIsRefusedBeforeAnythingIsSigned() = runBlocking {
        val w = world()
        assertEquals(BoxCommandGate.NOT_IN_ACCOUNT, w.commander.gate("server.power", "home.alice.flagship.services"))
        try {
            w.commander.send(BoxCommandRequest(op = "server.power", serverDomain = "home.alice.flagship.services",
                payload = JsonObject(mapOf("action" to JsonPrimitive("restart"))), delivery = BoxCommandDelivery.BOX, reason = "test"))
            fail("signed for a server the account does not list")
        } catch (e: BoxCommandRefusal) {
            assertEquals("not-in-account", e.code)
        }
        assertTrue(w.transport.boxPosts.isEmpty())
    }

    @Test fun anOrderWithNoAnswerRetriesAsTheSameOperation() = runBlocking {
        val w = world()
        w.transport.failNext = true
        try { w.commander.send(order()); fail("expected the transport error") } catch (_: java.io.IOException) {}
        // The first send never got an answer: signing the same intent again names the same opId.
        val first = w.commander.sign(order())
        val retry = w.commander.sign(order())
        assertEquals((first["payload"] as JsonObject)["opId"], (retry["payload"] as JsonObject)["opId"])

        // An answered order settles its intent: the same order again is a new operation.
        val w2 = world()
        w2.commander.send(order())
        w2.commander.send(order())
        val ids = w2.transport.deposits.map { ((it.second["command"] as JsonObject)["payload"] as JsonObject)["opId"] }
        assertEquals(2, ids.size)
        assertNotEquals(ids[0], ids[1])
    }

    @Test fun anAlreadySignedCommandGoesToTheBoxWithItsReceipt() = runBlocking {
        val w = world()
        val command = JsonObject(mapOf("op" to JsonPrimitive("server.order"), "issuedAt" to JsonPrimitive(t0)))
        val answer = w.commander.deliver(command, "home.alice.flagship.services")
        assertEquals(BoxCommandRoute.BOX, answer.via)
        assertEquals("home.alice.flagship.services", w.transport.boxPosts[0].first)
        assertEquals(JsonPrimitive("server.order"), (w.transport.boxPosts[0].second["command"] as JsonObject)["op"])
        assertEquals(JsonPrimitive(true), answer.outcome?.get("adopted"))
    }

    @Test fun refusalsCarryTheirCodeAndStatus() {
        fun refuse(status: Int, body: JsonObject): BoxCommandRefusal? = try {
            BoxCommander.accept(BoxCommandReply(status, body), BoxCommandRoute.BOX, JsonObject(emptyMap())); null
        } catch (e: BoxCommandRefusal) { e }
        fun o(vararg p: Pair<String, Any>) = JsonObject(p.associate { (k, v) -> k to (if (v is Boolean) JsonPrimitive(v) else JsonPrimitive(v as String)) })
        val stale = refuse(409, o("ok" to false, "code" to "auth-state-stale"))!!
        assertTrue(stale.isStale)
        val denied = refuse(403, o("ok" to false, "code" to "permission-denied"))!!
        assertEquals(403, denied.status)
        val backup = refuse(422, o("ok" to false, "code" to "over-backup-limit", "detail" to "This server holds 5 GB, more than 4 GB."))!!
        assertEquals("This server holds 5 GB, more than 4 GB.", backup.sentence)
        assertEquals("bad-encoding", refuse(400, o("ok" to false, "code" to "bad-encoding"))!!.code)
        assertEquals(null, refuse(200, o("ok" to true, "state" to "done")))
        assertNotNull("a failed operation is a refusal", refuse(200, o("ok" to true, "state" to "failed")))
        assertFalse(denied.isStale)
    }

    @Test fun theUnavailableCommanderMapsNothing() {
        assertEquals(emptyList<String>(), UnavailableBoxCommander.serverIds(listOf("ab")))
        assertEquals(emptyList<String>(), UnavailableBoxCommander.stks(listOf("cd")))
        assertEquals(BoxCommandGate.NO_CREDENTIAL, UnavailableBoxCommander.gate("server.power", "x"))
    }
}
