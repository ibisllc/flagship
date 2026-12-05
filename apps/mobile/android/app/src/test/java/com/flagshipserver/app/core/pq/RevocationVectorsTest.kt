package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/revocation/vectors.json (pq-suites.md §33.1, §30.7, §34.5; Q01 P28):
// the credentials edit, the report and the unattended-lease re-deposit gate.
class RevocationVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/revocation/vectors.json")

    private fun JsonObject.s(k: String) = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun strings(o: JsonObject?, k: String) = o?.get(k)?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList()

    private fun edit(e: JsonObject): Revocation.Edit {
        val id = e.s("credId")!!
        return when (e.s("type")) {
            "revoke" -> Revocation.Edit.Revoke(id)
            "permissions" -> Revocation.Edit.Permissions(id, strings(e, "permissions"))
            else -> Revocation.Edit.Label(id, e.s("label"))
        }
    }

    @Test fun vectors() {
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size > 20)
        for (c in cases) {
            val name = c.s("name")
            val input = c["input"]!!.jsonObject
            val output = c["output"] as? JsonObject
            when (c.s("kind")) {
                "edit" -> {
                    val creds = input["credentials"]!!.jsonArray.map { it.jsonObject }
                    if (c.s("expect") == "ok") {
                        val next = Revocation.credentialEdit(creds, edit(input["edit"]!!.jsonObject))
                        assertEquals(name, AuthState.canonicalJson(output!!["credentials"]!!), AuthState.canonicalJson(kotlinx.serialization.json.JsonArray(next)))
                        assertEquals(name, strings(output, "revoked"), Revocation.revoked(creds, next))
                    } else {
                        try {
                            Revocation.credentialEdit(creds, edit(input["edit"]!!.jsonObject))
                            fail("$name: expected ${c.s("expect")}")
                        } catch (e: Revocation.Failure) {
                            assertEquals(name, c.s("expect"), e.code)
                        }
                    }
                }
                "report" -> {
                    val e = input["entry"]!!.jsonObject
                    val r = Revocation.report(e.s("kind")!!, e.s("custody")!!, strings(e, "permissions"), input["compromise"]?.jsonPrimitive?.booleanOrNull == true)
                    assertEquals(name, output!!.s("rotation"), r.rotation)
                    assertEquals(name, output["items"]!!.jsonArray.map { it.jsonObject.s("item") to it.jsonObject.s("action") }, r.items.map { it.item to it.action })
                }
                "redeposit" -> assertEquals(
                    name, strings(output, "servers"),
                    Revocation.unattendedRedeposits(input["body"]!!.jsonObject, input.s("credId")!!, input["now"]!!.jsonPrimitive.long),
                )
                "allowed" -> assertEquals(
                    name, output!!["allowed"]!!.jsonPrimitive.booleanOrNull,
                    Revocation.permissionAllowed(input.s("kind")!!, input.s("level"), input.s("permission")!!, strings(input, "servers")),
                )
                "widened" -> assertEquals(name, strings(output, "secrets"), Revocation.widenedSecrets(input.s("kind")!!, strings(input, "before"), strings(input, "after")))
                else -> fail("unknown kind in $name")
            }
        }
    }
}
