package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.PqVectors
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The phone's reader of the signed feature rights against packages/protocol/test-vectors/feature-rights/vectors.json
 * and the CA's hybrid key against packages/protocol/test-vectors/ca-key-pq/vectors.json.
 */
class FeatureRightsVectorsTest {
    private val k = PqVectors.load("packages/protocol/test-vectors/ca-key-pq/vectors.json")
    private val v = PqVectors.load("packages/protocol/test-vectors/feature-rights/vectors.json")
    private val now = v["now"]!!.jsonPrimitive.long

    private fun trust(keys: List<String>? = null, bindings: List<JsonElement>? = null, pinIds: List<String>? = null) = FeatureRights.Trust(
        keys ?: listOf(k["caEd25519PubHex"]!!.jsonPrimitive.content),
        bindings ?: listOf(k["holderBinding"]!!),
        CaLeasePq.Pin(pinIds ?: k["pin"]!!.jsonObject["keyIds"]!!.jsonArray.map { it.jsonPrimitive.content }, emptyList()),
    )

    private fun reason(f: () -> Unit): String? = try { f(); null } catch (r: FeatureRights.Refusal) { r.reason }

    private fun str(o: JsonObject, key: String) = (o[key] as? JsonPrimitive)?.content

    @Test fun theCaKeyStatement() {
        val b = FeatureRights.verifyCaKeyPq(k["caPq"], trust(), now)
        assertEquals(k["caEd25519PubHex"]!!.jsonPrimitive.content, b.ed25519PubHex)
        for (r in k["refused"]!!.jsonArray.map { it.jsonObject }) {
            val t = trust((r["authorizedCaKeys"] as? kotlinx.serialization.json.JsonArray)?.map { it.jsonPrimitive.content }, r["holderBindings"]!!.jsonArray.toList())
            assertEquals(str(r, "why"), str(r, "reason"), reason { FeatureRights.verifyCaKeyPq(r["caPq"], t, now) })
        }
        assertEquals("ca-pq-pin-unconfigured", reason { FeatureRights.verifyCaKeyPq(k["caPq"], trust(pinIds = emptyList()), now) })
    }

    private fun expect(e: JsonObject) = listOf(str(e, "subjectKind")!!, str(e, "subjectId")!!, str(e, "audience"))
    private fun running(e: JsonObject) = (e["allowRunning"] as? JsonPrimitive)?.booleanOrNull ?: false

    @Test fun theDocument() {
        for (a in v["accepted"]!!.jsonArray.map { it.jsonObject }) {
            val signed = a["signed"]!!.jsonObject
            assertEquals(str(a, "canonicalUtf8"), FeatureRights.canonical(signed).decodeToString())
            val (kind, sid, aud) = expect(a["expect"]!!.jsonObject)
            val got = FeatureRights.verify(signed, kind!!, sid!!, aud, now, trust(), running(a["expect"]!!.jsonObject))
            val known = a["knownRights"]!!.jsonObject
            assertEquals(str(a, "why"), known.keys, got.doc.rights.keys)
            for ((id, raw) in known) assertEquals(id, FeatureRights.value(raw), got.doc.rights[id])
        }
        for (r in v["refused"]!!.jsonArray.map { it.jsonObject }) {
            val e = r["expect"]!!.jsonObject
            val (kind, sid, aud) = expect(e)
            val at = (r["now"] as? JsonPrimitive)?.longOrNull ?: now
            assertEquals(str(r, "why"), str(r, "reason"), reason { FeatureRights.verify(r["doc"], kind!!, sid!!, aud, at, trust(), running(e)) })
        }
        for (r in v["running"]!!.jsonArray.map { it.jsonObject }) {
            val e = r["expect"]!!.jsonObject
            val (kind, sid, aud) = expect(e)
            val got = FeatureRights.verify(r["doc"], kind!!, sid!!, aud, r["now"]!!.jsonPrimitive.long, trust(), running(e))
            assertEquals(str(r, "why"), r["fresh"]!!.jsonPrimitive.booleanOrNull, got.fresh)
        }
        for (u in v["updates"]!!.jsonArray.map { it.jsonObject }) {
            fun mark(x: JsonElement?): FeatureRights.Mark? {
                val o = x as? JsonObject ?: return null
                return FeatureRights.Mark(o["incarnation"]!!.jsonPrimitive.long, o["keyEpoch"]!!.jsonPrimitive.long, o["policyRevision"]!!.jsonPrimitive.long, o["issuedAt"]!!.jsonPrimitive.long)
            }
            val want = (u["refusal"] as? JsonPrimitive)?.takeIf { u["refusal"] !is JsonNull }?.content
            assertEquals(str(u, "why"), want, FeatureRights.updateRefusal(mark(u["held"]), mark(u["next"])!!))
        }
    }

    @Test fun theHolderKeepsTheNewestAndSaysWhatItKnows() = runBlocking {
        val doc = v["accepted"]!!.jsonArray[0].jsonObject["signed"]!!.jsonObject
        val store = MemoryRightsStore()
        val h = FeatureRightsHolder(store)
        val t = trust()
        val a = h.load("account", "alice", now, { t }) { 200 to doc }
        val known = a.status(now) as RightsStatus.Known
        assertEquals("pro", known.doc.plan)
        assertTrue(!known.offline)
        // Offline: the held document until its expiry, then unknown (never Free).
        val off = h.load("account", "alice", now + 1, { t }) { null }
        assertTrue((off.status(now + 1) as RightsStatus.Known).offline)
        assertEquals(RightsStatus.Unknown, off.status(known.doc.expiresAt))
        // A format this build doesn't read asks for an update.
        val newer = JsonObject(doc + ("version" to JsonPrimitive(2)))
        assertEquals(RightsStatus.Update, FeatureRightsHolder(MemoryRightsStore()).load("account", "alice", now, { t }) { 200 to newer }.status(now))
        // Stored and read back by a fresh holder on the same device.
        assertEquals(known.doc.signature, FeatureRightsHolder(store).held("account", "alice")?.signature)
    }
}
