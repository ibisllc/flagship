package com.flagshipserver.app.desk

import com.flagshipserver.app.core.OrgClientException
import com.flagshipserver.app.core.OrgHttp
import com.flagshipserver.app.core.OrgReadTokens
import com.flagshipserver.app.core.OrgJson
import com.flagshipserver.app.core.pq.DeskDevice
import com.flagshipserver.app.core.pq.DeskOrders
import com.flagshipserver.app.core.pq.OrgApproval
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put

private fun JsonObject.text(k: String) = (this[k] as? JsonPrimitive)?.contentOrNull
private fun JsonObject.list(k: String) = (this[k] as? JsonArray)?.filterIsInstance<JsonObject>() ?: emptyList()

/** A phone on the helpdesk, or one waiting to be added. */
data class DeskEntry(val desk: String, val name: String, val deskPub: String, val kemPub: String) {
    val code: String get() = DeskOrders.joinCode(deskPub, kemPub)
}

data class DeskRoster(val desks: List<DeskEntry>, val waiting: List<DeskEntry>)

private fun entry(o: JsonObject): DeskEntry? {
    return DeskEntry(o.text("desk") ?: return null, o.text("name") ?: return null, o.text("deskPub") ?: return null, o.text("kemPub") ?: return null)
}

/** `.com`'s org routes for desk phones. An admin's writes carry their approval; a phone's carry its own signature. */
class DeskOrgClient(
    private val http: OrgHttp,
    private val readTokens: OrgReadTokens = OrgReadTokens.shared,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private fun check(result: Pair<Int, JsonObject>): JsonObject {
        val (status, json) = result
        if (status !in 200..299) throw OrgClientException(status, json.text("code") ?: json.text("error") ?: "")
        return json
    }

    private suspend fun read(orgId: String, path: String): JsonObject {
        val mint: suspend (String, JsonObject) -> Pair<Int, JsonObject> = { p, b -> http.call("POST", p, b) }
        suspend fun send(force: Boolean): Pair<Int, JsonObject> {
            val token = readTokens.token(orgId, force, now(), mint)
            return http.call("GET", "/api/orgs/$orgId/$path", null, token?.let { mapOf("authorization" to "Bearer $it") } ?: emptyMap())
        }
        val first = send(false)
        return check(if (first.first == 401) send(true) else first)
    }

    private suspend fun post(path: String, body: JsonObject) = check(http.call("POST", path, body))

    suspend fun roster(orgId: String): DeskRoster {
        val listed = read(orgId, "desks")
        val removed = listed.list("revocations").mapNotNull { (it["revocation"] as? JsonObject)?.text("desk") }.toSet()
        val desks = listed.list("desks").mapNotNull { (it["record"] as? JsonObject)?.let(::entry) }.filter { it.desk !in removed }
        val waiting = read(orgId, "desk-requests").list("requests").mapNotNull(::entry).filter { w -> desks.none { it.desk == w.desk } }
        return DeskRoster(desks, waiting)
    }

    suspend fun add(record: DeskDevice, approval: OrgApproval) {
        post("/api/orgs/${record.orgId}/desks", buildJsonObject {
            put("record", buildJsonObject {
                put("orgId", record.orgId); put("account", record.account); put("desk", record.desk); put("repId", record.repId)
                put("deskPub", record.deskPub); put("kemPub", record.kemPub); put("name", record.name)
                put("queues", buildJsonArray { record.queues.forEach { add(JsonPrimitive(it)) } })
                put("oarVersion", record.oarVersion); put("issuedAt", record.issuedAt); put("expiresAt", record.expiresAt)
            })
            put("approvals", buildJsonArray { add(OrgJson.approval(approval)) })
        })
    }

    suspend fun remove(orgId: String, desk: String, oarVersion: Long, issuedAt: Long, approval: OrgApproval) {
        post("/api/orgs/$orgId/desks/$desk/revoke", buildJsonObject {
            put("revocation", buildJsonObject { put("orgId", orgId); put("desk", desk); put("oarVersion", oarVersion); put("issuedAt", issuedAt) })
            put("approvals", buildJsonArray { add(OrgJson.approval(approval)) })
        })
    }

    suspend fun sendInboxKey(orgId: String, desk: String, sealed: String, oarVersion: Long, issuedAt: Long, approval: OrgApproval) {
        post("/api/orgs/$orgId/desks/$desk/inbox-key", buildJsonObject {
            put("delivery", buildJsonObject {
                put("orgId", orgId); put("desk", desk); put("sealed", sealed); put("oarVersion", oarVersion); put("issuedAt", issuedAt)
            })
            put("approvals", buildJsonArray { add(OrgJson.approval(approval)) })
        })
    }

    private fun signed(orgId: String, desk: String, signature: String, fields: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit) = buildJsonObject {
        put("request", buildJsonObject { put("orgId", orgId); put("desk", desk); fields() })
        put("signature", signature)
    }

    /** The waiting phone's own side. [sign] is its desk key. */
    suspend fun askToJoin(orgId: String, desk: String, deskPub: String, kemPub: String, name: String, sign: (ByteArray) -> String) {
        val at = now()
        post("/api/orgs/$orgId/desk-requests", signed(orgId, desk, sign(DeskOrders.join(orgId, desk, deskPub, kemPub, name, at))) {
            put("deskPub", deskPub); put("kemPub", kemPub); put("name", name); put("issuedAt", at)
        })
    }

    /** The account, rep id and name once an admin has added this phone; null while it isn't a desk. */
    suspend fun status(orgId: String, desk: String, sign: (ByteArray) -> String): Triple<String, String, String>? {
        val at = now()
        return try {
            val got = post("/api/orgs/$orgId/desks/$desk/status", signed(orgId, desk, sign(DeskOrders.status(orgId, desk, at))) { put("issuedAt", at) })
            Triple(got.text("account")!!, got.text("repId")!!, got.text("name")!!)
        } catch (e: OrgClientException) {
            if (e.status == 404) null else throw e
        }
    }

    suspend fun registerPush(orgId: String, desk: String, platform: String, token: String, sign: (ByteArray) -> String) {
        val at = now()
        post("/api/orgs/$orgId/desks/$desk/push", signed(orgId, desk, sign(DeskOrders.push(orgId, desk, platform, token, at))) {
            put("platform", platform); put("token", token); put("issuedAt", at)
        })
    }
}
