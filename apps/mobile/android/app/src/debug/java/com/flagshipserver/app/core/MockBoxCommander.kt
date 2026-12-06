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
