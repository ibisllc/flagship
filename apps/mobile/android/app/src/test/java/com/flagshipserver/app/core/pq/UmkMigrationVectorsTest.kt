package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest

// The Kotlin reader of packages/protocol/test-vectors/umk-migration/vectors.json (pq-suites.md §33.2-§33.4; Q01 P27):
// the staged rotation's hop, seals and holders, opening a delivery, and the box journal's rules.
class UmkMigrationVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/umk-migration/vectors.json")
    private val creds = PqVectors.load("packages/protocol/test-vectors/credential/vectors.json")["fixtures"]!!.jsonObject["credentials"]!!.jsonObject
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun fx(label: String) = MessageDigest.getInstance("SHA-256").digest("flagship/q01-fixture/v1|$label".toByteArray())
    private fun states(hops: List<JsonElement>, now: Long): List<AuthState.State> {
        val out = ArrayList<AuthState.State>()
        for (hop in hops) out.add(AuthState.verifyHop(out.lastOrNull(), hop, now = now))
        return out
    }

    @Test fun vectors() {
        val now = v["now"]!!.jsonPrimitive.long
        val f = v["fixtures"]!!.jsonObject
        for (c in v["cases"]!!.jsonArray.map { it.jsonObject }) {
            val name = c.s("name")
            val expect = c.s("expect")
            val i = c["input"]!!.jsonObject
            val out = c["output"] as? JsonObject
            when (c.s("kind")) {
                "stage" -> {
                    if (expect != "ok") continue
                    val st = states(i["chain"]!!.jsonArray.toList() + out!!["hop"]!!, now)
                    assertEquals(name, out.s("stateHash"), st.last().stateHash)
                    assertEquals(name, out["holders"]!!.jsonArray.map { it.jsonPrimitive.content }, UmkRotation.holders(st.last().body, creds[i.s("initiator")]!!.jsonObject.s("credId")))
                    val seeds = mapOf(f.s("personA") to fx("ra/escrow-kem"), f.s("personB") to fx("ra2/escrow-kem"))
                    for (s in out["umkSeals"]!!.jsonArray.map { it.jsonObject }) {
                        val (umk, srk) = RecoveryRecordV4.openUmk(seeds[s.s("personId")]!!, f.s("accountId"), s.s("personId"), out["toEpoch"]!!.jsonPrimitive.long, s.s("umkSeal"))
                        assertEquals(name, listOf(f.s("umk2"), f.s("newSrk")), listOf(x(umk), x(srk)))
                    }
                }
                "open" -> {
                    val hops = i["hops"]!!.jsonArray.toList()
                    val st = states(hops, now)
                    val holder = i.s("holder")
                    var got: UmkRotation.Opened? = null
                    val seen = try {
                        got = UmkRotation.openDelivery(i["delivery"]!!, st, hops, st.last(), creds[holder]!!.jsonObject.s("credId"), fx("$holder/kem-backup"), now)
                        "ok"
                    } catch (e: UmkRotation.Failure) {
                        e.code
                    }
                    assertEquals(name, expect, seen)
                    got?.let { o ->
                        val m = mutableMapOf<String, JsonElement>(
                            "migrationId" to JsonPrimitive(o.migrationId), "toEpoch" to JsonPrimitive(o.toEpoch), "newUmk" to JsonPrimitive(x(o.newUmk)),
                            "oldUmk" to JsonPrimitive(x(o.oldUmk)), "newSrk" to JsonPrimitive(x(o.newSrk)),
                        )
                        o.oldSrk?.let { m["oldSrk"] = JsonPrimitive(x(it)) }
                        assertEquals(name, AuthState.canonicalJson(out!!), AuthState.canonicalJson(JsonObject(m)))
                    }
                }
                "journal" -> {
                    val r = i["record"]!!.jsonObject
                    val comp = r["compromise"]!!.jsonPrimitive.content == "true"
                    assertEquals(name, out!!["path"]!!.jsonArray.map { it.jsonPrimitive.content }, UmkRotation.migrationPath(comp, r.s("reencrypt")))
                    assertEquals(name, out.s("next"), UmkRotation.nextStep(r.s("step"), comp, r.s("reencrypt")))
                    assertEquals(name, out.s("exposure"), UmkRotation.diskExposure(r.s("step"), comp, r.s("reencrypt")))
                }
                "advance" -> {
                    val at = (c["at"] as? JsonPrimitive)?.long ?: now
                    if (expect == "ok") {
                        assertEquals(name, AuthState.canonicalJson(out!!["record"]!!), AuthState.canonicalJson(UmkRotation.advance(i["record"]!!.jsonObject, i.s("to"), at)))
                    } else {
                        try {
                            UmkRotation.advance(i["record"]!!.jsonObject, i.s("to"), at)
                            fail("$name: expected $expect")
                        } catch (e: UmkRotation.Failure) {
                            assertEquals(name, expect, e.code)
                        }
                    }
                }
                "destroy" -> assertEquals(name, out!!["destroyable"]!!.jsonPrimitive.content == "true", UmkRotation.oldMaterialDestroyable(i["records"]!!.jsonArray.map { it.jsonObject }))
                "archive" -> assertEquals(
                    name, out!!.s("statement"),
                    UmkRotation.archiveRewrapStatement(i.s("accountId"), i.s("serverId"), i.s("migrationId"), i.s("archiveId"), i.s("newRecipientKeyId"), i.s("wrapDigest")),
                )
                else -> fail("unknown kind in $name")
            }
        }
    }
}
