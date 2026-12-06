package com.flagshipserver.app.core

import com.flagshipserver.app.api.MockSecretMailboxClient
import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.BootUnlockV2
import com.flagshipserver.app.core.pq.BootUnlockV3
import com.flagshipserver.app.core.pq.Credential
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialCustody
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.MemoryAuthStateCom
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.ServerSlot
import com.flagshipserver.app.core.pq.SoftwareCredentialSecrets
import com.flagshipserver.app.core.pq.SoftwareHybridKey
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Q01 P20: the phone answers a start-up request on unlock v3 with its own credential: the share comes from its own wrap,
 * the reply is sealed to the request's reply key and signed by the credential, and under `lease` mode a lease is kept
 * deposited. The head, the credential and the box side are real; `.com` is the in-memory one and the mailbox is scripted.
 */
class BootUnlockV3FlowTest {
    private val t0 = 1_790_000_000_000L
    private val domain = "home.alice.flagship.services"
    private val share = ByteArray(64) { (it + 1).toByte() }

    private fun hkdf(secret: ByteArray, info: String): ByteArray {
        fun mac(key: ByteArray, data: ByteArray) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
        return mac(mac(ByteArray(32), secret), info.toByteArray() + byteArrayOf(1))
    }

    private class World(
        val flow: BootUnlockV3Flow, val mailbox: MockSecretMailboxClient, val secrets: SoftwareCredentialSecrets, val serverId: String,
        val replySeed: ByteArray, val leaseSeed: ByteArray, val marks: BootUnlockV3Flow.LeaseMarks, val accountId: String, val request: JsonObject,
        val bootPub: ByteArray, var shareGen: Long, val sessionHead: () -> AuthState.State,
    ) {
        fun sessionHead() = sessionHead.invoke()
    }

    private fun world(unlockMode: String = "approve", permissions: List<String> = listOf("admin", "order:lifecycle", "use:directory", "unlock:*"), wrapShareGen: Long = 1): World = runBlocking {
        val secrets = SoftwareCredentialSecrets(ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(32) { 3 }, ByteArray(32) { 4 })
        val record = secrets.record("phone", CredentialCustody.HARDWARE_WRAPPED, t0 - 120_000)
        val g = MemoryAuthStateCom.genesis(secrets, record, permissions, t0 - 60_000)
        val com = MemoryAuthStateCom(g) { t0 }
        val gState = AuthState.verifyHop(null, g, null, t0)
        var chain = CredentialChainRecord(
            accountId = CredentialSession.str(gState.body["accountId"])!!, credId = record.credIdHex, record = record.canonicalJson,
            genesisHash = gState.stateHash, hops = listOf(AuthState.canonicalJson(g)),
        )
        // The server joins through a reserved slot (§28.12).
        val stk = SoftwareHybridKey(ByteArray(32) { 21 }, ByteArray(32) { 22 })
        val serverId = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, stk.edPub + stk.mldsaPub))
        val enrol = ByteArray(32) { 31 }
        val session0 = CredentialSession(chain, t0)
        val slotKey = SoftwareHybridKey(hkdf(enrol, "flagship/server-join-key/ed25519/v1"), hkdf(enrol, "flagship/server-join-key/mldsa65/v1"))
        val reserve = ServerSlot.slotsChange(
            session0.state, secrets, session0.credId, ServerSlot.slots(session0.state.body, domain, ServerSlot.joinKey(enrol), t0 + 3_600_000, unlockMode, session0.credId, t0), t0,
        )
        com.client().postHops(session0.accountId, listOf(reserve))
        val afterReserve = AuthState.verifyHop(session0.state, reserve, session0.state.records, t0)
        val entry = JsonObject(mapOf(
            "serverId" to JsonPrimitive(serverId), "domain" to JsonPrimitive(domain), "stkEd" to JsonPrimitive(PqHex.encode(stk.edPub)),
            "stkMldsa" to JsonPrimitive(PqHex.encode(stk.mldsaPub)), "bootKeyId" to JsonPrimitive("bb".repeat(32)), "boxKemId" to JsonPrimitive("cc".repeat(32)),
            "custody" to JsonPrimitive("software"), "unlockMode" to JsonPrimitive(unlockMode),
        ))
        val joinBody = AuthState.applyServerJoin(afterReserve.body, entry, t0 + 1)
        val hash = AuthState.stateHash(joinBody)
        val accountId = CredentialSession.str(joinBody["accountId"])!!
        fun sig(role: String, key: SoftwareHybridKey, r: String): JsonObject {
            val s = Credential.sign(key, AuthState.TAG_SERVER_JOIN, AuthState.serverJoinMessage(r, accountId, hash))
            return JsonObject(mapOf("role" to JsonPrimitive(role), "ed" to JsonPrimitive(s.ed), "mldsa" to JsonPrimitive(s.mldsa)))
        }
        val join = JsonObject(mapOf("body" to joinBody, "sigs" to JsonArray(listOf(sig("join-slot", slotKey, "slot"), sig("server", stk, "server"))), "records" to JsonArray(emptyList())))
        com.client().postHops(accountId, listOf(join))
        // The phone's own chain, refreshed to the head with the server in it.
        val phone = CredentialSession(chain, t0)
        phone.refresh(com.client(), { secrets }, { t0 })
        chain = phone.chain

        val boot = SoftwareHybridKey(ByteArray(32) { 41 }, ByteArray(32) { 42 })
        val bootPub = boot.edPub + boot.mldsaPub
        val replySeed = ByteArray(32) { 51 }
        val leaseSeed = ByteArray(32) { 61 }
        val head = phone.state
        val request = signedRequest(boot, bootPub, replySeed, head.stateHash, CredentialSession.long(head.body["version"])!!, wrapShareGen)
        val mailbox = MockSecretMailboxClient()
        mailbox.bootRequestsV3 = listOf(JsonObject(mapOf("serverDomain" to JsonPrimitive(domain), "serverId" to JsonPrimitive(serverId), "request" to request)))
        // This credential's own wrap (§30.2), sealed by the box side.
        val unlockPub = PqHybrid.xwingPublicKey(secrets.kemUnlockSeed)
        val wrapCtx = listOf(PqHex.decode(accountId)!!, PqHex.decode(serverId)!!, ByteBuffer.allocate(8).putLong(wrapShareGen).array(), PqHex.decode(record.credIdHex)!!, ByteBuffer.allocate(8).putLong(CredentialSession.long(head.body["version"])!!).array())
        val wrapSealed = PqHybrid.hybridSeal(unlockPub, PqHybrid.HybridSealOptions(BootUnlockV3.TAG_DISK_UNLOCK_WRAP, PqHex.decode(serverId)!!, t0), wrapCtx, share)
        mailbox.unlockWrap = JsonObject(mapOf(
            "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "serverId" to JsonPrimitive(serverId), "credId" to JsonPrimitive(record.credIdHex),
            "shareGen" to JsonPrimitive(wrapShareGen), "shareId" to JsonPrimitive("aa".repeat(16)), "authVersion" to JsonPrimitive(CredentialSession.long(head.body["version"])!!),
            "sealed" to JsonPrimitive(PqHex.encode(wrapSealed)),
        ))
        mailbox.bootKeyBinding = BootKeyBindingWire(BootKeyBindingWire.Binding(domain, PqHex.encode(boot.edPub), t0), "00".repeat(64))
        val marks = BootUnlockV3Flow.LeaseMarks.InMemory()
        val leasePub = PqHybrid.hybridSealKeygen(leaseSeed).publicKey
        val material = BootUnlockV2.Material(domain, PqHex.encode(boot.edPub), bootPub, leasePub, "software", t0)
        val flow = BootUnlockV3Flow(
            mailbox = mailbox, session = { CredentialSession(chain, t0) }, signer = { secrets }, unlockSeed = { secrets.kemUnlockSeed.copyOf() }, client = com.client(),
            persist = { chain = it }, marks = marks, now = { t0 }, material = { _, _ -> material },
        )
        World(flow, mailbox, secrets, serverId, replySeed, leaseSeed, marks, accountId, request, bootPub, wrapShareGen) { CredentialSession(chain, t0).state }
    }

    private fun signedRequest(boot: SoftwareHybridKey, bootPub: ByteArray, replySeed: ByteArray, projHash: String, projVersion: Long, shareGen: Long): JsonObject {
        val replyPub = PqHybrid.hybridSealKeygen(replySeed).publicKey
        val r = BootUnlockV3.Request(
            domain, PqHex.encode(boot.edPub), BootUnlockV3.sigKeyId(bootPub), "4e".repeat(32), PqHex.encode(replyPub), t0 - 1000, t0 - 1000 + BootUnlockV3.REQUEST_LIFETIME_MS,
            projVersion, projHash, shareGen, "",
        )
        val sig = PqHybrid.hybridSign(PqHex.decode(PqHex.encode(boot.edSeed) + PqHex.encode(boot.mldsaSeed))!!, BootUnlockV3.TAG_UNLOCK_REQUEST_V3, BootUnlockV3.canonicalSecretRequest(r))
        return JsonObject(mapOf(
            "v" to JsonPrimitive(3), "purpose" to JsonPrimitive("unlock-key"), "serverDomain" to JsonPrimitive(r.serverDomain), "bootPubHex" to JsonPrimitive(r.bootPubHex),
            "bootKeyId" to JsonPrimitive(r.bootKeyId), "nonce" to JsonPrimitive(r.nonce), "replyKemPub" to JsonPrimitive(r.replyKemPub), "issuedAt" to JsonPrimitive(r.issuedAt),
            "expiresAt" to JsonPrimitive(r.expiresAt), "projVersion" to JsonPrimitive(r.projVersion), "projHash" to JsonPrimitive(r.projHash), "shareGen" to JsonPrimitive(r.shareGen),
            "sig" to JsonPrimitive(PqHex.encode(sig)),
        ))
    }

    private fun sha256Hex(b: ByteArray) = PqHex.encode(MessageDigest.getInstance("SHA-256").digest(b))

    @Test fun theListHoldsOnlyRequestsThatVerify() = runBlocking {
        val w = world()
        val pending = w.flow.pendingRequests()
        assertEquals(1, pending.size)
        assertEquals(domain, pending[0].serverDomain)
        assertEquals(w.serverId, pending[0].serverId)
        // A request the box signed with another key, or naming another server's id, is left out.
        val bad = JsonObject(w.request + ("sig" to JsonPrimitive("00".repeat(3373))))
        w.mailbox.bootRequestsV3 = listOf(JsonObject(mapOf("serverDomain" to JsonPrimitive(domain), "serverId" to JsonPrimitive(w.serverId), "request" to bad)))
        assertEquals(0, w.flow.pendingRequests().size)
        w.mailbox.bootRequestsV3 = listOf(JsonObject(mapOf("serverDomain" to JsonPrimitive(domain), "serverId" to JsonPrimitive("ab".repeat(32)), "request" to w.request)))
        assertEquals(0, w.flow.pendingRequests().size)
    }

    @Test fun anApprovalPostsAReplySealedToTheRequestAndSignedByTheCredential() = runBlocking {
        val w = world()
        w.flow.respond(domain)
        val (serverId, nonce, reply) = w.mailbox.bootRepliesV3.single()
        assertEquals(w.serverId, serverId)
        assertEquals("4e".repeat(32), nonce)
        assertEquals("unlock", reply["kind"]!!.jsonPrimitive.content)
        val sealed = PqHex.decode(reply["sealed"]!!.jsonPrimitive.content)!!
        val opened = PqHybrid.hybridOpen(
            w.replySeed, BootUnlockV3.TAG_BOOT_REPLY_V3,
            listOf(PqHex.decode(w.accountId)!!, PqHex.decode(w.serverId)!!, "unlock".toByteArray(), PqHex.decode(nonce)!!, ByteBuffer.allocate(8).putLong(w.shareGen).array()), sealed,
        )
        assertEquals(PqHex.encode(share), PqHex.encode(opened.plaintext))
        val req = BootUnlockV3.verifyRequest(w.request, w.bootPub, t0)
        val statement = BootUnlockV3.canonicalBootReply(
            BootUnlockV3.ReplyStatement(
                "unlock", w.accountId, w.serverId, req.bootKeyId, req.nonce, BootUnlockV3.kemKeyId(PqHex.decode(req.replyKemPub)!!), reply["signer"]!!.jsonPrimitive.content,
                req.projVersion, req.projHash, req.shareGen, sha256Hex(sealed), t0,
            ),
        )
        Credential.verifySignature(w.secrets.edPub, w.secrets.mldsaPub, BootUnlockV3.TAG_BOOT_REPLY_V3, statement, reply["sig"])
        assertEquals(1, w.mailbox.unlockWrapReads.size)
        assertEquals("approve mode deposits no lease", 0, w.mailbox.bootLeasesV4.size)
    }

    @Test fun aCredentialWithoutTheUnlockPermissionAnswersNothing() = runBlocking {
        val w = world(permissions = listOf("admin", "order:lifecycle", "use:directory"))
        try {
            w.flow.respond(domain)
            fail("answered without unlock:<server>")
        } catch (e: BootUnlockV3Flow.Refused) {
            assertEquals("needs-unlock-permission", e.code)
        }
        assertTrue(w.mailbox.bootRepliesV3.isEmpty())
        assertTrue("the wrap is not even read", w.mailbox.unlockWrapReads.isEmpty())
    }

    @Test fun aWrapOfAnotherGenerationIsStaleAndNothingIsPosted() = runBlocking {
        val w = world(wrapShareGen = 1)
        // The request names generation 2; this credential's wrap is still generation 1.
        val head = w.sessionHead()
        val boot = SoftwareHybridKey(ByteArray(32) { 41 }, ByteArray(32) { 42 })
        val req2 = signedRequest(boot, w.bootPub, w.replySeed, head.stateHash, CredentialSession.long(head.body["version"])!!, 2)
        w.mailbox.bootRequestsV3 = listOf(JsonObject(mapOf("serverDomain" to JsonPrimitive(domain), "serverId" to JsonPrimitive(w.serverId), "request" to req2)))
        try {
            w.flow.respond(domain)
            fail("answered a generation the wrap does not hold")
        } catch (e: BootUnlockV3Flow.Refused) {
            assertEquals("share-stale", e.code)
        }
        assertTrue(w.mailbox.bootRepliesV3.isEmpty())
    }

    @Test fun underLeaseModeAnApprovalKeepsALeaseDepositedAndDepositsAgainOnlyWhenTheProjectionMoves() = runBlocking {
        val w = world(unlockMode = "lease")
        w.flow.respond(domain)
        assertEquals(1, w.mailbox.bootRepliesV3.size)
        val (leaseDomain, lease) = w.mailbox.bootLeasesV4.single()
        assertEquals(domain, leaseDomain)
        val sealed = PqHex.decode(lease["sealed"]!!.jsonPrimitive.content)!!
        val opened = PqHybrid.hybridOpen(
            w.leaseSeed, BootUnlockV3.TAG_AUTO_UNLOCK_LEASE_V4,
            listOf(PqHex.decode(w.accountId)!!, PqHex.decode(w.serverId)!!, PqHex.decode(lease["leaseId"]!!.jsonPrimitive.content)!!, ByteBuffer.allocate(8).putLong(1).array()), sealed,
        )
        assertEquals(PqHex.encode(share), PqHex.encode(opened.plaintext))
        assertEquals("16", lease["maxUses"]!!.jsonPrimitive.content)
        // Nothing moved: the next tick finds it current.
        assertEquals("current", w.flow.ensureLeaseDeposited(domain))
        assertEquals(1, w.mailbox.bootLeasesV4.size)
    }

    @Test fun anApproveModeServerGetsNoLease() = runBlocking {
        val w = world(unlockMode = "approve")
        assertEquals("not-applicable", w.flow.ensureLeaseDeposited(domain))
        assertTrue(w.mailbox.bootLeasesV4.isEmpty())
    }

    @Test fun aRequestWithNoLiveRequestForTheServerIsRefusedInWords() = runBlocking {
        val w = world()
        w.mailbox.bootRequestsV3 = emptyList()
        try {
            w.flow.respond(domain)
            fail("answered nothing")
        } catch (e: SecretRequestCoordinator.CoordinatorException.NoPendingRequest) {
            assertTrue(e.message!!.contains(domain))
        }
    }
}
