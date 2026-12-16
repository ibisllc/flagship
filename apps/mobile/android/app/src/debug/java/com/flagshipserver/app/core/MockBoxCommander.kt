package com.flagshipserver.app.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The mock gym's commander (Q01 P32): records every order, answers from [handler] and gates by [allowed]. A server's id
 * is its key (the gym's pods carry the key they were given). Port of iOS `MockBoxCommander`.
 */
class MockBoxCommander : BoxCommanding {
    class Sent(val op: String, val serverDomain: String?, val payload: JsonObject, val delivery: BoxCommandDelivery)

    private val lock = Any()
    private val _sent = mutableListOf<Sent>()
    private val _delivered = mutableListOf<String>()

    val sent: List<Sent> get() = synchronized(lock) { _sent.toList() }

    /** The servers a signed command was handed to directly, in order. */
    val delivered: List<String> get() = synchronized(lock) { _delivered.toList() }

    /** False: this device lacks the permission (every gate says needs-approval). */
    @Volatile var allowed: Boolean = true

    /** Thrown by the next [send], then cleared. */
    @Volatile var nextError: Throwable? = null

    /** Thrown by the next [deliver], then cleared. */
    @Volatile var nextDeliverError: Throwable? = null

    /** Servers (lowercase domains) whose box cannot be reached: delivery to them throws. */
    @Volatile var unreachable: Set<String> = emptySet()

    /** The clock the mock stamps commands with. */
    @Volatile var now: () -> Long = { System.currentTimeMillis() }

    /** Applies an order to the mock world and returns the box's outcome. */
    @Volatile var handler: (suspend (BoxCommandRequest) -> JsonObject?)? = null

    override fun gate(op: String, serverDomain: String?, payload: JsonObject) = if (allowed) BoxCommandGate.OK else BoxCommandGate.NEEDS_APPROVAL
    override fun servers(): List<AccountServerEntry> = emptyList()
    override suspend fun lookUp(domain: String, reason: String) = AccountServerEntry("cd".repeat(32), domain.lowercase(), "ef".repeat(32))
    override fun serverIds(ofStks: List<String>): List<String> = ofStks.map { it.lowercase() }
    override fun stks(ofServerIds: List<String>): List<String> = ofServerIds

    private fun takeError(): Throwable? = synchronized(lock) { nextError.also { nextError = null } }

    override suspend fun send(request: BoxCommandRequest): BoxCommandAnswer {
        request.confirm?.invoke()
        takeError()?.let { throw it }
        if (!allowed) throw BoxCommandRefusal("permission-denied")
        val outcome = handler?.invoke(request)
        synchronized(lock) { _sent.add(Sent(request.op, request.serverDomain, request.payload, request.delivery)) }
        com.flagshipserver.app.api.MockSignatures.noteCommand(request.op)
        val command = JsonObject(mapOf("op" to JsonPrimitive(request.op), "issuedAt" to JsonPrimitive(now()), "payload" to request.payload))
        val body = HashMap<String, kotlinx.serialization.json.JsonElement>()
        body["ok"] = JsonPrimitive(true); body["op"] = JsonPrimitive(request.op); body["state"] = JsonPrimitive("done")
        outcome?.let { body["outcome"] = it }
        return BoxCommandAnswer(if (request.delivery == BoxCommandDelivery.LANE) BoxCommandRoute.LANE else BoxCommandRoute.BOX, command, JsonObject(body))
    }

    override suspend fun deliver(command: JsonObject, serverDomain: String): BoxCommandAnswer {
        synchronized(lock) { nextDeliverError.also { nextDeliverError = null } }?.let { throw it }
        if (serverDomain.lowercase() in unreachable) throw java.io.IOException("unreachable")
        synchronized(lock) { _delivered.add(serverDomain.lowercase()) }
        return BoxCommandAnswer(BoxCommandRoute.BOX, command, JsonObject(mapOf("ok" to JsonPrimitive(true), "state" to JsonPrimitive("done"))))
    }

    override suspend fun sign(request: BoxCommandRequest): JsonObject {
        request.confirm?.invoke()
        if (!allowed) throw BoxCommandRefusal("permission-denied")
        synchronized(lock) { _sent.add(Sent(request.op, request.serverDomain, request.payload, request.delivery)) }
        com.flagshipserver.app.api.MockSignatures.noteCommand(request.op)
        return JsonObject(mapOf("op" to JsonPrimitive(request.op), "payload" to request.payload))
    }
}

/**
 * Wires the commands a mock box runs to a mock screens client: debug access, the backup policy and "back up now" change
 * the state its views read, as the real box's executors do. [perServer] gives a server its own client.
 */
fun MockBoxCommander.attach(
    screens: com.flagshipserver.app.api.MockScreensClient,
    perServer: (String) -> com.flagshipserver.app.api.MockScreensClient? = { null },
    clock: () -> Long = { System.currentTimeMillis() },
    access: com.flagshipserver.app.api.MockServiceAccessClient? = null,
) {
    handler = { req ->
        val box = req.serverDomain?.let(perServer) ?: screens
        fun str(k: String) = (req.payload[k] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
        fun long(k: String) = (req.payload[k] as? JsonPrimitive)?.content?.toLongOrNull() ?: 0L
        fun view(v: com.flagshipserver.app.api.DebugAccessView) = kotlinx.serialization.json.Json.encodeToJsonElement(com.flagshipserver.app.api.DebugAccessView.serializer(), v)
        try {
            when (req.op) {
                "debug.grant" -> box.applyDebugGrant(str("sshPublicKey"), long("endsAt"), clock()).let {
                    JsonObject(mapOf("change" to JsonPrimitive(it.change), "debugAccess" to view(it.debugAccess)))
                }
                "debug.revoke" -> box.applyDebugRevoke(clock()).let {
                    JsonObject(mapOf("change" to JsonPrimitive(it.change), "debugAccess" to view(it.debugAccess)))
                }
                "server.backup-policy" -> {
                    box.applyBackupPolicy(str("policy"), long("limitBytes"), (req.payload["vault"] as? JsonPrimitive)?.content == "true", clock())
                    null
                }
                "server.backup-now" -> {
                    box.applyBackupNow()
                    JsonObject(mapOf("started" to JsonPrimitive(true)))
                }
                "members.rank" -> {
                    box.applyRank(str("ref"), str("target"), str("rank"))
                    null
                }
                "members.access-mode", "members.remove", "members.invite-withdraw" -> {
                    access?.applyCommand(req.op, req.payload, clock())
                    null
                }
                else -> null
            }
        } catch (e: com.flagshipserver.app.api.ScreensError.Http) {
            throw mockRefusal(e)
        }
    }
}

/** What a mock client's `{error, code}` refusal looks like as the box's command answer. */
fun mockRefusal(e: com.flagshipserver.app.api.ScreensError.Http): BoxCommandRefusal {
    val o = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(e.body) as? JsonObject }.getOrNull()
    fun str(k: String) = (o?.get(k) as? JsonPrimitive)?.takeIf { it.isString }?.content
    return BoxCommandRefusal(str("code") ?: "op-failed", e.status, str("error") ?: e.body)
}
