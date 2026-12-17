package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.CommandV1
import com.flagshipserver.app.core.pq.Credential
import com.flagshipserver.app.core.pq.CredentialActionState
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.CredentialSessionException
import com.flagshipserver.app.core.pq.CredentialSigner
import com.flagshipserver.app.core.pq.StrictJson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Owner orders to a box as `flagship/command/v1` commands (docs/architecture-v2/pq-suites.md §29; Q01 P32). The phone
 * signs with its own credential and hands the command to the box (`POST /api/commands`) or to `.com`'s box command
 * lane, which keeps it for a box that is offline and for the orders every server of the account reads (`server.order`,
 * `server.self-delete`). Kotlin counterpart of iOS `BoxCommand.swift` and the webapp's `lib/boxCommand.js`.
 */

/** Where a command goes. */
enum class BoxCommandDelivery {
    /** Straight to the box; an unreachable box is an error (an order that only makes sense now). */
    BOX,

    /** Straight to the box, else into the lane (an order that may wait for the box). */
    BOX_THEN_LANE,

    /** Into the lane (an account-wide order, or one for a box that may be gone). */
    LANE,
}

enum class BoxCommandRoute { BOX, LANE }

/** One order the phone wants a box (or the account) to run. */
class BoxCommandRequest(
    val op: String,
    /** The server's domain; null for an account-wide op (`server.order`, `server.self-delete`). */
    val serverDomain: String? = null,
    val payload: JsonObject = JsonObject(emptyMap()),
    val delivery: BoxCommandDelivery = BoxCommandDelivery.BOX_THEN_LANE,
    /** What the biometric prompt says if the credential is not open yet. */
    val reason: String,
    /** Beside the command, hex (`server.umk-migrate`'s sealed passphrase). */
    val attachment: String? = null,
    /** Run before anything is signed: a fresh biometric for an order that asks one every time. */
    val confirm: (suspend () -> Unit)? = null,
)

class BoxCommandAnswer(
    val via: BoxCommandRoute,
    /** The signed command as it went out (its `issuedAt` is the order's time). */
    val command: JsonObject,
    /** The box's answer `{ ok, op, state, outcome }`, or the lane's `{ ok, expiresAt }`. */
    val body: JsonObject,
) {
    val issuedAt: Long get() = (command["issuedAt"] as? JsonPrimitive)?.longOrNull ?: 0L
    val outcome: JsonObject? get() = body["outcome"] as? JsonObject
}

/** A refusal of a command: the box's or `.com`'s answer, or this phone's own check before signing. */
class BoxCommandRefusal(val code: String, val status: Int = 0, val detail: String? = null) : Exception("box-command: $code ($status)") {
    /** An answer that means "try again": a state the box or `.com` is still waiting for. */
    val isStale: Boolean get() = code == "auth-state-stale" || code == "auth-state-unknown"

    /** The sentence for the person. */
    val sentence: String get() = sentence(code, detail)

    override val message: String get() = sentence

    companion object {
        /** Codes whose `detail` is the box's sentence for the person (how much space, what to do instead). */
        val BOX_SENTENCE = setOf("over-backup-limit", "peer-backup-not-available", "backup-busy", "no-keys", "debug-refused", "debug-stale")

        fun sentence(code: String, detail: String?): String {
            if (code in BOX_SENTENCE && !detail.isNullOrEmpty()) return detail
            return when (code) {
                "auth-state-stale", "auth-state-unknown" -> FSStrings.get(R.string.box_command_waiting_state)
                "permission-denied", "no-credential" -> FSStrings.get(R.string.box_command_not_allowed)
                "in-progress" -> FSStrings.get(R.string.box_command_in_progress)
                "outcome-unknown" -> FSStrings.get(R.string.box_command_outcome_unknown)
                "op-expired", "expired" -> FSStrings.get(R.string.box_command_too_old)
                "unsupported-version" -> FSStrings.get(R.string.box_command_unsupported)
                "not-in-account" -> FSStrings.get(R.string.box_command_not_in_account)
                else -> FSStrings.get(R.string.box_command_refused, code)
            }
        }
    }
}

/** A server of the account as the head lists it. */
data class AccountServerEntry(val serverId: String, val domain: String, val stkEd: String) {
    companion object {
        /** The servers the session's verified head lists. */
        fun list(s: CredentialSession): List<AccountServerEntry> =
            (s.state.body["servers"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { e ->
                val o = e as? JsonObject ?: return@mapNotNull null
                val id = str(o["serverId"]) ?: return@mapNotNull null
                val d = str(o["domain"]) ?: return@mapNotNull null
                val k = str(o["stkEd"]) ?: return@mapNotNull null
                AccountServerEntry(id, d, k)
            } ?: emptyList()

        private fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
    }
}

/** Whether this phone may send an op now (a check that opens nothing and asks nothing). */
enum class BoxCommandGate {
    OK,

    /** The credential lacks the op's permission: "Ask an admin device". */
    NEEDS_APPROVAL,

    /** This phone holds no credential. */
    NO_CREDENTIAL,

    /** The head does not list the server (yet). */
    NOT_IN_ACCOUNT,
}

/** What the screens use to send owner orders. The live one signs with the phone's credential; the mock gym's records. */
interface BoxCommanding {
    /** May this phone send [op] for [serverDomain] (null: the account) with [payload]? */
    fun gate(op: String, serverDomain: String? = null, payload: JsonObject = JsonObject(emptyMap())): BoxCommandGate

    /** The servers the phone's verified head lists. */
    fun servers(): List<AccountServerEntry>

    /** The head's entry for [domain], fetching a newer head once when it is missing (a box that just joined). */
    suspend fun lookUp(domain: String, reason: String): AccountServerEntry? = servers().firstOrNull { it.domain == domain.lowercase() }

    /**
     * Brings this phone's account copy up to the box's before an offline order (`.com` may be gone): [fetch] asks the
     * box for the entries after `after`, signed for [helloDigest]; they are kept only if they verify on this phone.
     */
    suspend fun catchUp(helloDigest: String, reason: String, fetch: suspend (after: Int, sig: JsonObject) -> JsonObject?) {}

    /** Signs [request] and delivers it. Throws [BoxCommandRefusal] for an answer that says no. */
    suspend fun send(request: BoxCommandRequest): BoxCommandAnswer

    /** Signs [request] without delivering it (the account-deletion bundle, a migration's freeze carry the signed command). */
    suspend fun sign(request: BoxCommandRequest): JsonObject

    /** Hands an already signed command to the box at [serverDomain] (an account-wide order every online box takes now). */
    suspend fun deliver(command: JsonObject, serverDomain: String): BoxCommandAnswer

    /** The server ids of [stks] (the order's names for servers), in the same order; unknown keys are left out. */
    fun serverIds(ofStks: List<String>): List<String> {
        val by = servers().associate { it.stkEd.lowercase() to it.serverId }
        return ofStks.mapNotNull { by[it.lowercase()] }
    }

    /** The server keys of [ids], in the same order; unknown ids are left out. */
    fun stks(ofServerIds: List<String>): List<String> {
        val by = servers().associate { it.serverId to it.stkEd.lowercase() }
        return ofServerIds.mapNotNull { by[it] }
    }
}

/** The answer to a command post: a status and a JSON body (empty object when none). */
data class BoxCommandReply(val status: Int, val body: JsonObject)

/** How a signed command travels (injectable for tests). */
interface BoxCommandTransport {
    /** `POST https://<serverDomain>/api/commands` over the box-pinned session. */
    suspend fun postToBox(serverDomain: String, body: JsonObject): BoxCommandReply

    /** `POST /api/accounts/<accountId>/box-commands` at `.com`. */
    suspend fun deposit(accountId: String, body: JsonObject): BoxCommandReply
}

/** The app-wide OkHttp client carries the box certificate pins, so a rogue `.com` certificate cannot take an order in flight. */
class LiveBoxCommandTransport(
    private val client: OkHttpClient,
    private val comBase: () -> String = { Endpoints.controlBaseUrl },
) : BoxCommandTransport {
    private suspend fun post(url: String, body: JsonObject): BoxCommandReply = withContext(Dispatchers.IO) {
        val req = Request.Builder().url(url)
            .post(AuthState.canonicalJson(body).toRequestBody("application/json".toMediaType()))
            .build()
        client.newCall(req).execute().use { r ->
            BoxCommandReply(r.code, StrictJson.parse(r.body?.string() ?: "") as? JsonObject ?: JsonObject(emptyMap()))
        }
    }

    override suspend fun postToBox(serverDomain: String, body: JsonObject): BoxCommandReply {
        val host = serverDomain.trim().trim('/').lowercase()
        return post("https://$host/api/commands", body)
    }

    override suspend fun deposit(accountId: String, body: JsonObject): BoxCommandReply =
        post(comBase().trimEnd('/') + "/api/accounts/$accountId/box-commands", body)
}

/**
 * Signs with a [CredentialSession] and delivers through a [BoxCommandTransport].
 *
 * Before it signs: a head that does not list the server yet, or an F op without a fresh receipt, is refreshed once
 * (the chain is kept through [persist]). An intent that had no definite answer (no connection, "in progress") keeps its
 * `opId` for ten minutes, so a retry of the same order is the same operation (§29.4).
 */
class BoxCommander(
    private val session: () -> CredentialSession?,
    private val signer: suspend (reason: String) -> CredentialSigner,
    private val client: AuthStateClient = AuthStateClient(),
    private val transport: BoxCommandTransport,
    private val persist: (CredentialChainRecord) -> Unit = {},
    private val now: () -> Long = { System.currentTimeMillis() },
) : BoxCommanding {
    private val intents = HashMap<String, Pair<String, Long>>()

    companion object {
        const val INTENT_KEEP_MS = 600_000L
        private const val HISTORY_PAGES = 64

        internal fun serverId(s: CredentialSession, domain: String?): String? {
            if (domain == null) return "*"
            return AccountServerEntry.list(s).firstOrNull { it.domain == domain.lowercase() }?.serverId
        }

        /** 2xx with the gate's `state: done` (or the lane's `ok`) is an answer; anything else is a refusal with its code. */
        internal fun accept(r: BoxCommandReply, via: BoxCommandRoute, command: JsonObject): BoxCommandAnswer {
            val code = (r.body["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            val detail = (r.body["detail"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (r.status in 200..299) {
                val state = (r.body["state"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                if (via == BoxCommandRoute.BOX && state != null && state != "done") throw BoxCommandRefusal(code ?: "op-failed", r.status, detail)
                return BoxCommandAnswer(via, command, r.body)
            }
            if (r.status == 422) throw BoxCommandRefusal(code ?: "op-failed", r.status, detail)
            throw BoxCommandRefusal(code ?: "http-${r.status}", r.status, detail)
        }
    }

    override fun servers(): List<AccountServerEntry> = runCatching { session() }.getOrNull()?.let { AccountServerEntry.list(it) } ?: emptyList()

    override fun gate(op: String, serverDomain: String?, payload: JsonObject): BoxCommandGate {
        val s = runCatching { session() }.getOrNull() ?: return BoxCommandGate.NO_CREDENTIAL
        val sid = serverId(s, serverDomain) ?: return BoxCommandGate.NOT_IN_ACCOUNT
        return if (s.actionState(op, sid, payload, now()) == CredentialActionState.NEEDS_APPROVAL) BoxCommandGate.NEEDS_APPROVAL else BoxCommandGate.OK
    }

    override suspend fun lookUp(domain: String, reason: String): AccountServerEntry? {
        servers().firstOrNull { it.domain == domain.lowercase() }?.let { return it }
        val s = runCatching { session() }.getOrNull() ?: return null
        try {
            s.refresh(client, { signer(reason) }, now)
            persist(s.chain)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
        }
        return AccountServerEntry.list(s).firstOrNull { it.domain == domain.lowercase() }
    }

    override suspend fun catchUp(helloDigest: String, reason: String, fetch: suspend (after: Int, sig: JsonObject) -> JsonObject?) {
        val s = runCatching { session() }.getOrNull() ?: return
        val key = signer(reason)
        for (page in 0 until HISTORY_PAGES) {
            val after = s.chain.hops.size
            val got = try {
                val sig = Credential.sign(key, Rescue.TAG_RESCUE_HISTORY, Rescue.historyBytes(helloDigest, after))
                val o = fetch(after, sig.json() as JsonObject) ?: return
                val entries = o["entries"] as? JsonArray
                if (entries.isNullOrEmpty() || !s.follow(entries, now())) return
                o
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                return
            }
            persist(s.chain)
            if ((got["more"] as? JsonPrimitive)?.booleanOrNull != true) return
        }
    }

    /** The session ready to sign [request], and its serverId: refreshed once when the head lacks the server or the op needs a fresher receipt. */
    private suspend fun prepared(request: BoxCommandRequest): Pair<CredentialSession, String> {
        val s = runCatching { session() }.getOrNull() ?: throw BoxCommandRefusal("no-credential")
        suspend fun refresh() {
            try {
                s.refresh(client, { signer(request.reason) }, now)
                persist(s.chain)
            } catch (_: CredentialSessionException) {
                // a revoked credential is refused by the permission check below
            } catch (_: Exception) {
            }
        }
        var sid = serverId(s, request.serverDomain)
        if (sid == null) {
            refresh()
            sid = serverId(s, request.serverDomain)
        }
        val serverId = sid ?: throw BoxCommandRefusal("not-in-account")
        var state = s.actionState(request.op, serverId, request.payload, now())
        if (state == CredentialActionState.NEEDS_FRESH) {
            refresh()
            state = s.actionState(request.op, serverId, request.payload, now())
        }
        return when (state) {
            CredentialActionState.OK -> s to serverId
            CredentialActionState.NEEDS_APPROVAL -> throw BoxCommandRefusal("permission-denied")
            CredentialActionState.NEEDS_FRESH -> throw BoxCommandRefusal("auth-state-stale")
        }
    }

    private fun intentKey(r: BoxCommandRequest, serverId: String): String? {
        val p = JsonObject(r.payload.filterKeys { it != "opId" })
        val h = runCatching { CommandV1.payloadHash(p) }.getOrNull() ?: return null
        return listOf(r.op, serverId, h).joinToString("|")
    }

    private fun opId(key: String?): String {
        if (key == null) return CommandV1.opId(now())
        synchronized(intents) {
            val t = now()
            intents.entries.removeAll { t - it.value.second >= INTENT_KEEP_MS }
            intents[key]?.let { return it.first }
            val id = CommandV1.opId(t)
            intents[key] = id to t
            return id
        }
    }

    private fun settle(key: String?, definite: Boolean) {
        if (key == null || !definite) return
        synchronized(intents) { intents.remove(key) }
    }

    override suspend fun sign(request: BoxCommandRequest): JsonObject {
        request.confirm?.invoke()
        val (s, serverId) = prepared(request)
        val payload = if ((request.payload["opId"] as? JsonPrimitive)?.isString == true) request.payload
        else JsonObject(request.payload + ("opId" to JsonPrimitive(opId(intentKey(request, serverId)))))
        try {
            return s.signCommand(request.op, serverId, payload, now, { signer(request.reason) }).wire()
        } catch (e: CredentialSessionException) {
            throw when (e.code) {
                "needs-admin-device" -> BoxCommandRefusal("permission-denied")
                "auth-state-stale" -> BoxCommandRefusal("auth-state-stale")
                else -> e
            }
        }
    }

    override suspend fun send(request: BoxCommandRequest): BoxCommandAnswer {
        val command = sign(request)
        val key = (command["serverId"] as? JsonPrimitive)?.content?.let { intentKey(request, it) }
        val accountId = (command["accountId"] as? JsonPrimitive)?.content ?: throw BoxCommandRefusal("bad-encoding")
        val beside = HashMap<String, JsonElement>()
        beside["command"] = command
        request.attachment?.let { beside["attachment"] = JsonPrimitive(it) }

        val domain = request.serverDomain
        if (request.delivery != BoxCommandDelivery.LANE && domain != null) {
            try {
                val answer = deliver(command, domain, request.attachment)
                settle(key, true)
                return answer
            } catch (e: BoxCommandRefusal) {
                settle(key, !(e.code == "in-progress" || e.code == "outcome-unknown"))
                throw e
            } catch (e: Exception) {
                if (request.delivery != BoxCommandDelivery.BOX_THEN_LANE) throw e
            }
        }
        val r = transport.deposit(accountId, JsonObject(beside))
        try {
            val answer = accept(r, BoxCommandRoute.LANE, command)
            settle(key, true)
            return answer
        } catch (e: BoxCommandRefusal) {
            settle(key, true)
            throw e
        }
    }

    override suspend fun deliver(command: JsonObject, serverDomain: String): BoxCommandAnswer = deliver(command, serverDomain, null)

    internal suspend fun deliver(command: JsonObject, serverDomain: String, attachment: String?): BoxCommandAnswer {
        val body = HashMap<String, JsonElement>()
        body["command"] = command
        attachment?.let { body["attachment"] = JsonPrimitive(it) }
        runCatching { session()?.chain?.receipt?.raw }.getOrNull()?.let { raw -> StrictJson.parse(raw)?.takeIf { it !is JsonNull }?.let { body["receipt"] = it } }
        return accept(transport.postToBox(serverDomain, JsonObject(body)), BoxCommandRoute.BOX, command)
    }
}

/** The commander of an environment nobody wired (previews): every order is refused as not allowed. */
object UnavailableBoxCommander : BoxCommanding {
    override fun gate(op: String, serverDomain: String?, payload: JsonObject) = BoxCommandGate.NO_CREDENTIAL
    override fun servers(): List<AccountServerEntry> = emptyList()
    override suspend fun send(request: BoxCommandRequest): BoxCommandAnswer = throw BoxCommandRefusal("no-credential")
    override suspend fun sign(request: BoxCommandRequest): JsonObject = throw BoxCommandRefusal("no-credential")
    override suspend fun deliver(command: JsonObject, serverDomain: String): BoxCommandAnswer = throw BoxCommandRefusal("no-credential")
}
