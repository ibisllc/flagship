// Replays packages/protocol/test-vectors/voici-comments/vectors.json (tools/voici-comments-vectors.ts) against the
// Kotlin port (VoiciComments.kt and the post fields in VoiciPage.kt). Mirrors
// packages/protocol/tests/voiciCommentsVectors.test.ts.

package com.flagshipserver.app.core.voici

import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.a
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.h
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.l
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.o
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.s
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.sOrNull
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VoiciCommentsVectorsTest {
    private val V: JsonObject by lazy { Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/voici-comments/vectors.json").readText()).jsonObject }
    private val keys by lazy { V.o("keys") }
    private fun utf8(b: ByteArray) = String(b, Charsets.UTF_8)

    @Test fun streamsTextPosts() {
        for (c in V.a("streams")) {
            val x = c.jsonObject
            assertEquals(x.s("stream"), VoiciComments.voiciCommentStream(x.s("pageId"), x.s("postId")))
        }
        for (c in V.a("text")) {
            val x = c.jsonObject
            assertEquals(x.s("text"), x.sOrNull("expected"), VoiciComments.checkVoiciCommentText(x.s("text")))
        }
        for (c in V.a("posts")) {
            val x = c.jsonObject
            val got = VoiciPage.parseVoiciPost(x["post"])
            if (x["ok"]!!.jsonPrimitive.boolean) {
                assertNotNull(x.s("name"), got)
                assertEquals(x.s("name"), x["parsed"], got!!.toJson())
            } else {
                assertNull(x.s("name"), got)
            }
        }
    }

    @Test fun commentChecks() {
        val env = WebEnvelopes.parseWebEnvelope(V.o("comment")["envelope"])!!
        assertEquals(V.o("comment").s("hash"), VoiciComments.voiciCommentHash(env))
        for (c in V.a("commentChecks")) {
            val x = c.jsonObject
            val ctx = x.o("ctx")
            val got = VoiciComments.checkVoiciComment(
                x["envelope"],
                ctx.s("pageId"),
                ctx.s("postId"),
                ctx.s("origin"),
                ctx["caKeys"]!!.jsonArray.map { it.jsonPrimitive.content },
                ctx.l("now"),
                fresh = ctx["fresh"]?.jsonPrimitive?.booleanOrNull ?: false,
                blocked = ctx["blocked"]?.jsonArray?.map { it.jsonPrimitive.content }?.toSet(),
                revoked = ctx["revoked"]?.jsonArray?.map { it.jsonPrimitive.content }?.toSet(),
                rateLimit = if (ctx["rateLimited"]?.jsonPrimitive?.booleanOrNull == true) ({ _ -> "rate-limited" }) else null,
            )
            assertEquals(x.s("name"), x.s("expected"), got.code)
        }
    }

    @Test fun acceptReaderDeleteFollowReport() {
        val acc = V.o("accept")
        val env = WebEnvelopes.parseWebEnvelope(V.o("comment")["envelope"])!!
        val a = VoiciComments.parseVoiciCommentAccept(acc.o("accept"))!!
        assertEquals(acc.s("canonical"), utf8(VoiciComments.canonicalVoiciCommentAccept(a)))
        val (again, sig) = VoiciComments.signVoiciCommentAccept(env, keys.s("postId"), a.acceptedAt, h(keys.s("ownerSignSeed")))
        assertEquals(a, again)
        assertEquals(acc.s("signature"), sig)
        for (c in V.a("readerChecks")) {
            val x = c.jsonObject
            val w = x.o("want")
            val got = VoiciComments.verifyVoiciAcceptedComment(x["item"], w.s("pageId"), w.s("postId"), w.s("ownerSignPub"))
            assertEquals(x.s("name"), x["ok"]!!.jsonPrimitive.boolean, got != null)
        }
        val oc = V.o("ownerComment")
        val own = requireNotNull(VoiciComments.parseVoiciOwnerComment(oc.o("comment")))
        assertEquals(oc.s("canonical"), utf8(VoiciComments.canonicalVoiciOwnerComment(own)))
        assertEquals(oc.s("signature"), VoiciComments.signVoiciOwnerComment(own, h(keys.s("ownerSignSeed"))))
        for (c in V.a("ownerChecks")) {
            val x = c.jsonObject
            val w = x.o("want")
            val got = VoiciComments.verifyVoiciOwnerComment(x["item"], w.s("pageId"), w.s("postId"), w.s("ownerSignPub"))
            assertEquals(x.s("name"), x["ok"]!!.jsonPrimitive.boolean, got != null)
        }
        assertEquals(true, VoiciComments.verifyVoiciStreamItem(oc["item"], keys.s("pageId"), keys.s("postId"), keys.s("ownerSignPub"))?.owner)
        val d = V.o("delete")
        val del = VoiciCommentDelete(d.o("del").s("pageId"), d.o("del").s("postId"), d.o("del").s("msgId"), d.o("del").l("issuedAt"))
        assertEquals(d.s("canonical"), utf8(VoiciComments.canonicalVoiciCommentDelete(del)))
        assertEquals(d.s("signature"), VoiciComments.signVoiciCommentDelete(del, h(keys.s("ownerSignSeed"))))
        for (c in V.a("deleteChecks")) {
            val x = c.jsonObject
            val got = VoiciComments.verifyVoiciCommentDelete(x["del"] as? JsonObject, x.s("signature"), x.s("ownerSignPub"))
            assertEquals(x.s("name"), x["ok"]!!.jsonPrimitive.boolean, got != null)
        }
        val f = V.o("follow")
        val fo = f.o("follow")
        assertEquals(WebEnvelopes.sha256Hex(f.s("endpoint")), fo.s("endpointHash"))
        val fb = VoiciComments.canonicalVoiciCommentFollow(fo.s("stream"), fo.s("op"), fo.s("endpointHash"), fo.l("issuedAt"))
        assertEquals(f.s("canonical"), utf8(fb))
        assertTrue(WebEnvelopes.p256VerifyP1363(f.s("signature"), fb, keys.s("browserPub")))
        val r = V.o("report")
        val ro = r.o("report")
        val rb = VoiciComments.canonicalVoiciCommentReport(ro.s("pageId"), ro.s("postId"), ro.s("msgId"), ro.s("reason"), ro.s("note"), ro.l("issuedAt"))
        assertEquals(r.s("canonical"), utf8(rb))
        assertTrue(WebEnvelopes.p256VerifyP1363(r.s("signature"), rb, keys.s("browserPub")))
        assertTrue(V["description"] !is JsonNull)
    }
}
