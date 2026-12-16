package com.flagshipserver.app.api

import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HttpClientFactory
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.JsonHttpTransport
import com.flagshipserver.app.core.OkHttpJsonTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.net.URLEncoder

/**
 * Mock-mode box + `.com` for Access control (iOS MockServiceAccessClient's
 * twin): each app starts open to all with no invites; a mode command,
 * create or revoke takes effect in memory (a create is member-tier unless the
 * gym seeds an admin device). Never touches the network, so a demo or gym session
 * doesn't call a real box with a made-up name.
 */
class MockServiceAccessClient : ServiceAccessClient() {
    private val modes = mutableMapOf<String, String>()
    private val invites = mutableListOf<ServiceInviteRow>()

    override suspend fun getAccessState(serverDomain: String, serviceRef: String): ServiceAccessState =
        ServiceAccessState(modes[serviceRef] ?: "open", 0)

    /** Every mode order and removal this box took, in order. */
    val modeOrders: MutableList<Pair<String, String>> = mutableListOf()
    val removals: MutableList<String> = mutableListOf()
    val withdrawals: MutableList<String> = mutableListOf()

    /** Store screenshots (StoreWorld): [ref] in [mode] with these invites already redeemed. */
    fun seed(ref: String, mode: String, rows: List<ServiceInviteRow>) {
        modes[ref] = mode
        invites += rows
    }

    /** Back to every app open with no invites (a new gym launch; one process runs them all). */
    fun reset() {
        modes.clear()
        invites.clear()
        modeOrders.clear()
        removals.clear()
        withdrawals.clear()
    }

    /** The box's `members.access-mode`, `members.remove` and `members.invite-withdraw` executors. */
    fun applyCommand(op: String, payload: JsonObject, at: Long) {
        fun str(k: String) = payload[k]?.jsonPrimitive?.contentOrNull.orEmpty()
        when (op) {
            "members.access-mode" -> {
                val mode = if (str("mode") == "members") "restricted" else "open"
                modes[str("ref")] = mode
                modeOrders += str("ref") to mode
            }
            "members.remove" -> removals += str("target")
            "members.invite-withdraw" -> {
                val id = str("inviteId")
                withdrawals += id
                invites.replaceAll { if (it.inviteId.lowercase() == id) it.copy(revokedAt = at) else it }
            }
        }
    }

    override suspend fun withdrawInvite(serverDomain: String, revoke: JsonObject, signatureHex: String): Int {
        revoke["inviteId"]?.jsonPrimitive?.contentOrNull?.let { withdrawals += it }
        return 0
    }

    override suspend fun listInvites(
        username: String,
        authorAidHex: String,
        issuedAt: Long,
        sigHex: String,
    ): List<ServiceInviteRow> = invites.toList()

    override suspend fun createInvite(username: String, request: JsonObject, signatureHex: String) {
        fun str(k: String) = request[k]?.jsonPrimitive?.contentOrNull
        invites += ServiceInviteRow(
            inviteId = str("inviteId") ?: return,
            serviceRef = str("serviceRef") ?: return,
            encryptedBundleHex = str("encryptedBundle") ?: return,
            boundAidHex = null,
            boundAt = null,
            createdAt = str("issuedAt")?.toLongOrNull(),
            revokedAt = null,
            maxRedemptions = str("maxRedemptions")?.toIntOrNull(),
            expiresAt = str("expiresAt")?.toLongOrNull(),
            approvalMode = str("approvalMode"),
            creatorTier = if (com.flagshipserver.app.core.GymSeams.forceAdminRoot) "admin" else "member",
            creatorDeviceId = str("deviceId"),
        )
    }

    override suspend fun revokeInvite(username: String, request: JsonObject, signatureHex: String) {
        val id = request["inviteId"]?.jsonPrimitive?.contentOrNull ?: return
        val at = request["issuedAt"]?.jsonPrimitive?.longOrNull ?: System.currentTimeMillis()
        invites.replaceAll { if (it.inviteId == id) it.copy(revokedAt = at) else it }
    }

    companion object {
        /** One per process, so a mode change survives leaving the screen. */
        val shared = MockServiceAccessClient()
    }
}
