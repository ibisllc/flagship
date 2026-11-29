// voi.ci comments (docs/voici-and-messages.md §15): the comment stream of a post, the comment envelope and its
// checks, the owner's accept and delete, the follow order and the comment report. Kotlin twin of
// packages/protocol/src/voiciComments.ts; the shared vectors in packages/protocol/test-vectors/voici-comments/ lock
// the bytes.

package com.flagshipserver.app.core.voici

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

data class VoiciCommentAccept(val pageId: String, val postId: String, val msgId: String, val from: String, val envHash: String, val acceptedAt: Long) {
    fun toJson(signature: String? = null): JsonObject {
        val m = linkedMapOf<String, JsonElement>(
            "pageId" to JsonPrimitive(pageId),
            "postId" to JsonPrimitive(postId),
            "msgId" to JsonPrimitive(msgId),
            "from" to JsonPrimitive(from),
            "envHash" to JsonPrimitive(envHash),
            "acceptedAt" to JsonPrimitive(acceptedAt),
        )
        if (signature != null) m["signature"] = JsonPrimitive(signature)
        return JsonObject(m)
    }
}

data class VoiciCommentDelete(val pageId: String, val postId: String, val msgId: String, val issuedAt: Long) {
    fun toJson() = JsonObject(
        linkedMapOf("pageId" to JsonPrimitive(pageId), "postId" to JsonPrimitive(postId), "msgId" to JsonPrimitive(msgId), "issuedAt" to JsonPrimitive(issuedAt)),
    )
}

data class VoiciAcceptedComment(val envelope: WebEnvelope, val text: String, val accept: VoiciCommentAccept)

/** The page owner's own comment under one of their posts (§15.2): signed by the page's owner key, no accept. */
data class VoiciOwnerComment(val pageId: String, val postId: String, val msgId: String, val text: String, val sentAt: Long) {
    fun toJson() = JsonObject(
        linkedMapOf(
            "pageId" to JsonPrimitive(pageId),
            "postId" to JsonPrimitive(postId),
            "msgId" to JsonPrimitive(msgId),
            "text" to JsonPrimitive(text),
            "sentAt" to JsonPrimitive(sentAt),
        ),
    )
}

/** One row a reader shows from either kind of stream item; [owner] marks the page owner's own. */
data class VoiciStreamComment(val msgId: String, val from: String, val text: String, val sentAt: Long, val owner: Boolean)

object VoiciComments {
    const val TAG_VOICI_COMMENTS = "flagship/voici-comments/v1"
    const val TAG_VOICI_COMMENT_ACCEPT = "flagship/voici-comment-accept/v1"
    const val TAG_VOICI_COMMENT_DELETE = "flagship/voici-comment-delete/v1"
    const val TAG_VOICI_COMMENT_FOLLOW = "flagship/voici-comment-follow/v1"
    const val TAG_VOICI_OWNER_COMMENT = "flagship/voici-owner-comment/v1"
    const val VOICI_COMMENT_KIND = "voici-comment"
    const val VOICI_COMMENT_MAX_CHARS = 1000
    const val VOICI_COMMENT_MAX_BODY_BYTES = 4 * 1024
    private const val SKEW_MS = 10 * 60_000L

    private fun hex(s: String?, bytes: Int) = WebEnvelopes.isLowerHex(s, bytes)
    private fun no(code: String): VoiciOutcome<Nothing> = VoiciOutcome.Refused(code)
    private fun need(ok: Boolean, tag: String) {
        if (!ok) throw IllegalArgumentException("$tag: bad field")
    }

    fun voiciCommentStream(pageId: String, postId: String): String {
        need(hex(pageId, 16) && hex(postId, 16), TAG_VOICI_COMMENTS)
        return WebEnvelopes.sha256Hex("$TAG_VOICI_COMMENTS|$pageId|$postId")
    }

    /** The message text rules, at most 1,000 code points; null when it passes, else the refusal. */
    fun checkVoiciCommentText(text: String?): String? {
        VoiciText.checkVoiciText(VoiciTextField.messageText, text)?.let { return it }
        return if (text!!.codePointCount(0, text.length) > VOICI_COMMENT_MAX_CHARS) "too-long" else null
    }

    fun voiciCommentBodyBytes(text: String): ByteArray {
        need(checkVoiciCommentText(text) == null, VOICI_COMMENT_KIND)
        return WebEnvelopes.canonicalJsonBytes(JsonObject(linkedMapOf("v" to JsonPrimitive(1), "text" to JsonPrimitive(text))))
    }

    /** The public body {v:1, text} of a comment envelope, canonical, ≤ 4 KiB; null when malformed. */
    fun parseVoiciCommentBody(bodyB64: String?): String? {
        val bytes = WebEnvelopes.b64Decode(bodyB64) ?: return null
        if (bytes.size > VOICI_COMMENT_MAX_BODY_BYTES) return null
        val text = VoiciJs.utf8Fatal(bytes) ?: return null
        val o = VoiciJs.obj(VoiciJs.parseJson(text)) ?: return null
        if (!VoiciJs.exactKeys(o, listOf("v", "text")) || !VoiciJs.isNumEq(o["v"], 1)) return null
        val t = VoiciJs.str(o["text"]) ?: return null
        if (checkVoiciCommentText(t) != null) return null
        val canon = try {
            WebEnvelopes.canonicalJson(o)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return if (canon == text) t else null
    }

    /**
     * A comment, cheapest first (voiciComments.ts checkVoiciComment): size, schema, kind, body, audience, conv,
     * blocked, revoked, rate hook, attestation, delegation, thread statement, B's signature, freshness when `fresh`.
     */
    fun checkVoiciComment(
        input: Any?,
        pageId: String,
        postId: String,
        origin: String,
        caKeys: Collection<String>,
        now: Long,
        fresh: Boolean = false,
        blocked: Set<String>? = null,
        revoked: Set<String>? = null,
        rateLimit: ((WebEnvelope) -> String?)? = null,
    ): VoiciOutcome<WebEnvelope> {
        when (input) {
            is String -> if (VoiciJs.utf8(input).size > WebEnvelopes.WEB_ENVELOPE_MAX_BYTES) return no("too-large")
            is JsonElement -> if (VoiciJs.utf8(input.toString()).size > WebEnvelopes.WEB_ENVELOPE_MAX_BYTES) return no("too-large")
            else -> return no("malformed")
        }
        val env = WebEnvelopes.parseWebEnvelope(input, VOICI_COMMENT_MAX_BODY_BYTES) ?: return no("malformed")
        if (env.kind != VOICI_COMMENT_KIND || env.sigAlg != "p256") return no("wrong-kind")
        if (!hex(env.from, 32) || !hex(env.conv, 32) || env.seq != 1L) return no("malformed")
        parseVoiciCommentBody(env.bodyB64) ?: return no("malformed")
        val c = env.cred
        if (!VoiciJs.exactKeys(c, listOf("attestation", "delegation", "delegationSig", "threadStmt", "threadSig"))) return no("malformed")
        if (env.audience != pageId) return no("wrong-audience")
        if (env.conv != voiciCommentStream(pageId, postId)) return no("wrong-conv")
        if (blocked?.contains(env.from) == true) return no("blocked")
        val delegatePub = VoiciJs.str(VoiciJs.obj(c["delegation"])?.get("delegatePub"))
        if (delegatePub != null && revoked?.contains(delegatePub) == true) return no("revoked")
        rateLimit?.invoke(env)?.let { return no(it) }
        val att = MessagesAttestations.checkMessagesKeyAttestation(c["attestation"], caKeys, now, env.from).valueOrNull() ?: return no("bad-attestation")
        val del = WebDelegations.checkWebDelegation(
            c["delegation"], VoiciJs.str(c["delegationSig"]),
            WebDelegations.Want("voici-messages", origin, pageId, env.from, now, att.expiresAt),
        ).valueOrNull() ?: return no("bad-delegation")
        val ts = VoiciMessages.parseVoiciThreadStatement(c["threadStmt"])
        val threadSig = VoiciJs.str(c["threadSig"])
        if (ts == null || ts.pageId != pageId || ts.pseudonymPub != env.from || threadSig == null) return no("bad-thread")
        if (!WebEnvelopes.ed25519VerifyHex(threadSig, VoiciMessages.canonicalVoiciThreadStatement(ts), env.from)) return no("bad-thread")
        if (!WebEnvelopes.verifyWebEnvelopeSignature(env, del.delegatePub)) return no("bad-signature")
        if (fresh && Math.abs(env.sentAt - now) > SKEW_MS) return no("stale")
        return VoiciOutcome.Ok(env)
    }

    fun voiciCommentHash(envelope: WebEnvelope): String = WebEnvelopes.sha256Hex(WebEnvelopes.canonicalJsonBytes(envelope.toJson()))

    fun canonicalVoiciCommentAccept(a: VoiciCommentAccept): ByteArray {
        need(hex(a.pageId, 16) && hex(a.postId, 16) && hex(a.msgId, 16) && hex(a.from, 32) && hex(a.envHash, 32) && a.acceptedAt >= 0, TAG_VOICI_COMMENT_ACCEPT)
        return VoiciJs.utf8(listOf(TAG_VOICI_COMMENT_ACCEPT, a.pageId, a.postId, a.msgId, a.from, a.envHash, a.acceptedAt.toString()).joinToString("|"))
    }

    /** The accept for a checked comment on `postId`, signed by the owner messages signing seed. Returns (accept, signature). */
    fun signVoiciCommentAccept(envelope: WebEnvelope, postId: String, acceptedAt: Long, ownerSignSeed: ByteArray): Pair<VoiciCommentAccept, String> {
        val a = VoiciCommentAccept(envelope.audience, postId, envelope.msgId, envelope.from, voiciCommentHash(envelope), acceptedAt)
        return a to VoiciJs.hex(VoiciJs.edSign(ownerSignSeed, canonicalVoiciCommentAccept(a)))
    }

    fun parseVoiciCommentAccept(o: JsonObject?): VoiciCommentAccept? {
        if (o == null || !VoiciJs.exactKeys(o, listOf("pageId", "postId", "msgId", "from", "envHash", "acceptedAt"))) return null
        val a = VoiciCommentAccept(
            VoiciJs.str(o["pageId"]) ?: return null,
            VoiciJs.str(o["postId"]) ?: return null,
            VoiciJs.str(o["msgId"]) ?: return null,
            VoiciJs.str(o["from"]) ?: return null,
            VoiciJs.str(o["envHash"]) ?: return null,
            VoiciJs.time(o["acceptedAt"]) ?: return null,
        )
        return try {
            canonicalVoiciCommentAccept(a)
            a
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** A stream item {envelope, accept} as a reader checks it (§15.2): no time checks. */
    fun verifyVoiciAcceptedComment(item: JsonElement?, pageId: String, postId: String, ownerSignPub: String): VoiciAcceptedComment? {
        val o = VoiciJs.obj(item) ?: return null
        if (!VoiciJs.exactKeys(o, listOf("envelope", "accept"))) return null
        val acc = VoiciJs.obj(o["accept"]) ?: return null
        val signature = VoiciJs.str(acc["signature"]) ?: return null
        val accept = parseVoiciCommentAccept(JsonObject(acc.filterKeys { it != "signature" })) ?: return null
        val env = WebEnvelopes.parseWebEnvelope(o["envelope"], VOICI_COMMENT_MAX_BODY_BYTES) ?: return null
        if (env.kind != VOICI_COMMENT_KIND || env.sigAlg != "p256" || env.audience != pageId) return null
        if (accept.pageId != pageId || accept.postId != postId || accept.msgId != env.msgId || accept.from != env.from) return null
        if (env.conv != voiciCommentStream(pageId, postId) || accept.envHash != voiciCommentHash(env)) return null
        if (!WebEnvelopes.ed25519VerifyHex(signature, canonicalVoiciCommentAccept(accept), ownerSignPub)) return null
        val text = parseVoiciCommentBody(env.bodyB64) ?: return null
        val del = WebDelegations.parseWebDelegation(env.cred["delegation"]) ?: return null
        val delSig = VoiciJs.str(env.cred["delegationSig"]) ?: return null
        if (del.principalPub != env.from || del.audience != pageId) return null
        if (!WebEnvelopes.ed25519VerifyHex(delSig, WebDelegations.canonicalWebDelegation(del), env.from)) return null
        if (!WebEnvelopes.verifyWebEnvelopeSignature(env, del.delegatePub)) return null
        return VoiciAcceptedComment(env, text, accept)
    }

    fun canonicalVoiciOwnerComment(c: VoiciOwnerComment): ByteArray {
        need(hex(c.pageId, 16) && hex(c.postId, 16) && hex(c.msgId, 16) && checkVoiciCommentText(c.text) == null && c.sentAt >= 0, TAG_VOICI_OWNER_COMMENT)
        return VoiciJs.utf8(listOf(TAG_VOICI_OWNER_COMMENT, c.pageId, c.postId, c.msgId, WebEnvelopes.sha256Hex(c.text), c.sentAt.toString()).joinToString("|"))
    }

    fun signVoiciOwnerComment(c: VoiciOwnerComment, ownerSignSeed: ByteArray): String = VoiciJs.hex(VoiciJs.edSign(ownerSignSeed, canonicalVoiciOwnerComment(c)))

    fun parseVoiciOwnerComment(o: JsonObject?): VoiciOwnerComment? {
        if (o == null || !VoiciJs.exactKeys(o, listOf("pageId", "postId", "msgId", "text", "sentAt"))) return null
        val c = VoiciOwnerComment(
            VoiciJs.str(o["pageId"]) ?: return null,
            VoiciJs.str(o["postId"]) ?: return null,
            VoiciJs.str(o["msgId"]) ?: return null,
            VoiciJs.str(o["text"]) ?: return null,
            VoiciJs.time(o["sentAt"]) ?: return null,
        )
        return try {
            canonicalVoiciOwnerComment(c)
            c
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** A stream item {owner, signature} on (pageId, postId), signed by the page's current owner key. */
    fun verifyVoiciOwnerComment(item: JsonElement?, pageId: String, postId: String, ownerSignPub: String): VoiciOwnerComment? {
        val o = VoiciJs.obj(item) ?: return null
        if (!VoiciJs.exactKeys(o, listOf("owner", "signature"))) return null
        val sig = VoiciJs.str(o["signature"]) ?: return null
        val c = parseVoiciOwnerComment(VoiciJs.obj(o["owner"])) ?: return null
        if (c.pageId != pageId || c.postId != postId) return null
        return if (WebEnvelopes.ed25519VerifyHex(sig, canonicalVoiciOwnerComment(c), ownerSignPub)) c else null
    }

    /** Either kind of stream item as one row, or null when it doesn't verify. */
    fun verifyVoiciStreamItem(item: JsonElement?, pageId: String, postId: String, ownerSignPub: String): VoiciStreamComment? {
        val o = VoiciJs.obj(item) ?: return null
        if (o.containsKey("owner")) {
            val c = verifyVoiciOwnerComment(o, pageId, postId, ownerSignPub) ?: return null
            return VoiciStreamComment(c.msgId, ownerSignPub, c.text, c.sentAt, owner = true)
        }
        val v = verifyVoiciAcceptedComment(o, pageId, postId, ownerSignPub) ?: return null
        return VoiciStreamComment(v.envelope.msgId, v.envelope.from, v.text, v.envelope.sentAt, owner = false)
    }

    fun canonicalVoiciCommentDelete(d: VoiciCommentDelete): ByteArray {
        need(hex(d.pageId, 16) && hex(d.postId, 16) && hex(d.msgId, 16) && d.issuedAt >= 0, TAG_VOICI_COMMENT_DELETE)
        return VoiciJs.utf8(listOf(TAG_VOICI_COMMENT_DELETE, d.pageId, d.postId, d.msgId, d.issuedAt.toString()).joinToString("|"))
    }

    fun signVoiciCommentDelete(d: VoiciCommentDelete, ownerSignSeed: ByteArray): String = VoiciJs.hex(VoiciJs.edSign(ownerSignSeed, canonicalVoiciCommentDelete(d)))

    fun verifyVoiciCommentDelete(o: JsonObject?, signature: String?, ownerSignPub: String): VoiciCommentDelete? {
        if (o == null || signature == null || !VoiciJs.exactKeys(o, listOf("pageId", "postId", "msgId", "issuedAt"))) return null
        val d = VoiciCommentDelete(
            VoiciJs.str(o["pageId"]) ?: return null,
            VoiciJs.str(o["postId"]) ?: return null,
            VoiciJs.str(o["msgId"]) ?: return null,
            VoiciJs.time(o["issuedAt"]) ?: return null,
        )
        return try {
            if (WebEnvelopes.ed25519VerifyHex(signature, canonicalVoiciCommentDelete(d), ownerSignPub)) d else null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    fun canonicalVoiciCommentFollow(stream: String, op: String, endpointHash: String, issuedAt: Long): ByteArray {
        need(hex(stream, 32) && (op == "on" || op == "off") && hex(endpointHash, 32) && issuedAt >= 0, TAG_VOICI_COMMENT_FOLLOW)
        return VoiciJs.utf8(listOf(TAG_VOICI_COMMENT_FOLLOW, stream, op, endpointHash, issuedAt.toString()).joinToString("|"))
    }

    fun canonicalVoiciCommentReport(pageId: String, postId: String, msgId: String, reason: String, note: String, issuedAt: Long): ByteArray {
        need(
            hex(pageId, 16) && hex(postId, 16) && hex(msgId, 16) && reason in VoiciMessages.VOICI_REPORT_REASONS &&
                VoiciText.checkVoiciText(VoiciTextField.reportNote, note) == null && issuedAt >= 0,
            "flagship/voici-report/v1",
        )
        return VoiciJs.utf8(listOf("flagship/voici-report/v1", "comment", pageId, postId, msgId, reason, WebEnvelopes.sha256Hex(note), issuedAt.toString()).joinToString("|"))
    }
}
