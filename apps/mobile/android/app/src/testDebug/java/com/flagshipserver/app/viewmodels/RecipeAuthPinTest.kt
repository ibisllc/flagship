package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.RecipeAuthPin
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/** Q01 P48: Kotlin's pin body is the bytes the box verifies (the shared TS vector). */
class RecipeAuthPinTest {
    private fun vectors(): JsonObject {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "packages/protocol/test-vectors/recipe-auth-pin/vectors.json").exists()) dir = dir.parentFile
        return Json.parseToJsonElement(File(dir, "packages/protocol/test-vectors/recipe-auth-pin/vectors.json").readText()).jsonObject
    }

    @Test fun theSharedVectorVerifiesOverKotlinsBytes() {
        val v = vectors()
        val pin = v["pin"]!!.jsonObject
        fun s(k: String) = pin[k]!!.jsonPrimitive.content
        fun n(k: String) = pin[k]!!.jsonPrimitive.long
        val body = RecipeAuthPin.body(s("accountId"), s("genesisHash"), n("headVersion"), s("headHash"), s("serverDomain"), s("serial"), s("joinKeyId"), n("issuedAt"))
        val record = v["record"]!!.jsonObject
        val result = AuthState.verifyCredentialSignature(
            record["edPub"]!!.jsonPrimitive.content, record["mldsaPub"]!!.jsonPrimitive.content, RecipeAuthPin.TAG,
            AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8), pin["sig"]!!.jsonObject,
        )
        assertEquals("ok", result)
        // The reserved slot's key derives from the recipe's enrolment secret as in the box's TypeScript (§28.12).
        val joinKey = v["joinKey"]!!.jsonObject
        fun k(o: JsonObject, name: String) = o[name]!!.jsonPrimitive.content
        val secret = requireNotNull(com.flagshipserver.app.core.HexUtil.decode(k(joinKey, "enrolmentSecretHex")))
        val key = com.flagshipserver.app.core.pq.ServerSlot.joinKey(secret)
        for (name in listOf("id", "edPub", "mldsaPub")) assertEquals(k(joinKey, name), k(key, name))
        assertEquals(s("joinKeyId"), k(key, "id"))
    }
}
