// The owner's side of voi.ci comments on Android (VoiciCenter: acceptPendingComments, loadComments, deleteComment,
// blockCommenter; docs/voici-and-messages.md §15) against the in-memory `.com` (MockVoiciClient): a comment on a post
// with comments on is accepted under the page's owner key and readers can check it; one on a closed post is deleted;
// the owner deletes a comment and blocks its author.

package com.flagshipserver.app.core.voici

import com.flagshipserver.app.api.MockVoiciClient
import com.flagshipserver.app.api.VoiciAccountKeys
import com.flagshipserver.app.api.VoiciDeviceSigner
import com.flagshipserver.app.core.Endpoints
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VoiciCommentsFlowTest {
    private val root = ByteArray(32) { 0x31 }
    private val umk = ByteArray(32) { 0x32 }

    private class K(val umkSeed: ByteArray, val rootSeed: ByteArray) : VoiciKeyring {
        override fun username() = "alice"
        override fun umk() = umkSeed
        override fun holdsSensitiveKey(account: VoiciAccountKeys) = true
        override fun sensitiveNeedsPrompt() = false
        override suspend fun sensitiveSeed(reason: String) = rootSeed to "admin-root"
        override fun device() = VoiciDeviceSigner("d0".repeat(16), VoiciJs.hex(VoiciJs.edPub(ByteArray(32) { 3 })), Ed25519Sign(ByteArray(32) { 3 }))
        override suspend fun confirm(reason: String) {}
        override fun displayName() = "alice"
    }

    /** A visitor's comment, signed the way voi.ci signs one (B = a fixed P-256 key, delegated by the pseudonym). */
    private fun comment(mock: MockVoiciClient, pageId: String, postId: String, msgId: String, text: String): JsonObject {
        val secret = VoiciMessages.deriveMessagesSecret(ByteArray(32) { 0x44 })
        val p = VoiciMessages.deriveMessagesPseudonymKey(secret, pageId)
        val t = VoiciMessages.deriveMessagesThreadKey(secret, pageId)
        val pPub = VoiciJs.hex(p.publicKey)
        val now = mock.now()
        val att = MessagesAttestations.signMessagesKeyAttestation(pPub, 1, now - 1000, now + MessagesAttestations.MESSAGES_ATTESTATION_TTL_MS, ByteArray(64) { 7 }, mock.caSeed)
        val bPriv = ByteArray(32) { 0x66 }
        val d = WebDelegation("voici-messages", Endpoints.voiciOrigin, pageId, pPub, "p256", VoiciJs.hex(VoiciJs.p256PublicKey(bPriv)), now - 1000, now + 86_400_000, "5e".repeat(16))
        val ts = VoiciThreadStatement(pageId, pPub, VoiciJs.hex(t.publicKey), now - 1000)
        val cred = JsonObject(
            mapOf(
                "attestation" to att.toJson(),
                "delegation" to d.toJson(),
                "delegationSig" to JsonPrimitive(WebDelegations.signWebDelegation(d, p.seed)),
                "threadStmt" to ts.toJson(),
                "threadSig" to JsonPrimitive(VoiciMessages.signVoiciThreadStatement(ts, p.seed)),
            ),
        )
        val env = WebEnvelope(
            "voici-comment", pageId, VoiciComments.voiciCommentStream(pageId, postId), pPub, msgId, 1, now,
            WebEnvelopes.b64Encode(VoiciComments.voiciCommentBodyBytes(text)), cred,
        )
        return WebEnvelopes.signWebEnvelopeP256(env, bPriv).toJson()
    }

    @Test fun acceptDeleteBlock() = runBlocking {
        val mock = MockVoiciClient()
        mock.accounts["alice"] = VoiciAccountKeys("ee".repeat(32), VoiciJs.hex(VoiciJs.edPub(root)))
        val alice = VoiciCenter(mock, K(umk, root), VoiciVault(MemoryVoiciVaultStore()), { listOf(mock.caPub) }, scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined))
        alice.refresh()
        alice.acceptRules()
        val open = VoiciPost("11".repeat(16), mock.now(), null, "Comments welcome", emptyList(), comments = true)
        val closed = VoiciPost("22".repeat(16), mock.now(), null, "No comments", emptyList())
        alice.edit("post-add", post = open)
        alice.edit("post-add", post = closed)
        assertTrue(alice.publish("test"))
        val pageId = VoiciJs.str(mock.page("alice")!!["pageId"])!!
        mock.pendingComments["alice"] = mutableListOf(
            JsonObject(mapOf("postId" to JsonPrimitive(open.id), "envelope" to comment(mock, pageId, open.id, "c0".repeat(16), "Nice!"))),
            JsonObject(mapOf("postId" to JsonPrimitive(closed.id), "envelope" to comment(mock, pageId, closed.id, "c1".repeat(16), "Hi"))),
        )
        assertEquals(1, alice.acceptPendingComments())
        assertEquals(1, mock.commentDeletes.size)
        val got = requireNotNull(alice.loadComments(open.id))
        assertEquals(listOf("Nice!"), got.items.map { it.text })
        assertEquals(null, alice.blockCommenter(open.id, got.items.single()))
        assertTrue(mock.blocks["alice"].orEmpty().contains(got.items.single().from))
        assertEquals(0, alice.loadComments(open.id)!!.items.size)
    }

    @Test fun ownerCommentsAndPageMeta() = runBlocking {
        val mock = MockVoiciClient()
        mock.accounts["alice"] = VoiciAccountKeys("ee".repeat(32), VoiciJs.hex(VoiciJs.edPub(root)))
        val alice = VoiciCenter(mock, K(umk, root), VoiciVault(MemoryVoiciVaultStore()), { listOf(mock.caPub) }, scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined))
        alice.refresh()
        alice.acceptRules()
        val open = VoiciPost("33".repeat(16), mock.now(), null, "Comments welcome", emptyList(), comments = true)
        alice.edit("post-add", post = open)
        assertTrue(alice.publish("test"))
        val pageId = VoiciJs.str(mock.page("alice")!!["pageId"])!!
        // The owner comments as the page; readers see it as the owner's, and the owner can delete it.
        assertEquals(null, alice.postOwnerComment(open.id, "Thanks for reading!"))
        assertEquals("too-short", alice.postOwnerComment(open.id, ""))
        // Below the UI: a blank comment is refused and nothing is sent; spaces around a comment are trimmed.
        assertEquals("too-short", alice.postOwnerComment(open.id, "  \n\t "))
        assertEquals(1, alice.loadComments(open.id)!!.items.size)
        assertEquals(null, alice.postOwnerComment(open.id, "  Glad you came.\n"))
        val both = requireNotNull(alice.loadComments(open.id))
        assertEquals(setOf("Thanks for reading!", "Glad you came."), both.items.map { it.text }.toSet())
        assertEquals(null, alice.deleteComment(open.id, both.items.single { it.text == "Glad you came." }.msgId))
        val got = requireNotNull(alice.loadComments(open.id))
        assertEquals(listOf("Thanks for reading!" to true), got.items.map { it.text to it.owner })
        assertEquals(null, alice.deleteComment(open.id, got.items.single().msgId))
        assertEquals(0, alice.loadComments(open.id)!!.items.size)
        // "Quoted by" and a renamed original's current name, from the page's meta.
        mock.quoteCounts["$pageId/${open.id}"] = 2
        mock.pageNames["ab".repeat(16)] = "carol-new"
        alice.loadPageMeta()
        assertEquals(2L, alice.pageMeta.value.quotedBy[open.id])
        assertEquals("carol-new", alice.pageMeta.value.refName(VoiciPostRef("carol-old", "ab".repeat(16), "cd".repeat(16), 0, "ef".repeat(32))))
    }
}
