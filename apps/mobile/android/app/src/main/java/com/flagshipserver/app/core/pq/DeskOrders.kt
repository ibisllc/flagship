package com.flagshipserver.app.core.pq

import java.security.MessageDigest

/** A helpdesk desk phone's signed orders (protocol deskDevice.ts, deskCall.ts, deskJoin.ts; vectors `desk-device`). */
data class DeskDevice(
    val orgId: String,
    val account: String,
    val desk: String,
    val repId: String,
    val deskPub: String,
    val kemPub: String,
    val name: String,
    val queues: List<String>,
    val oarVersion: Long,
    val issuedAt: Long,
    val expiresAt: Long,
)

object DeskOrders {
    private fun digest(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun joined(vararg parts: Any) = parts.joinToString("|").toByteArray(Charsets.UTF_8)

    fun device(r: DeskDevice): ByteArray = joined(
        "flagship/desk-device/v1", r.orgId, r.account, r.desk, r.repId, r.deskPub, digest(r.kemPub), digest(r.name),
        r.queues.joinToString(","), r.oarVersion, r.issuedAt, r.expiresAt,
    )

    fun revocation(orgId: String, desk: String, oarVersion: Long, issuedAt: Long): ByteArray =
        joined("flagship/desk-device-revoke/v1", orgId, desk, oarVersion, issuedAt)

    /** [sealed] is the base64url envelope, exactly as sent. */
    fun inboxKey(orgId: String, desk: String, sealed: String, oarVersion: Long, issuedAt: Long): ByteArray =
        joined("flagship/desk-inbox-key/v1", orgId, desk, digest(sealed), oarVersion, issuedAt)

    fun join(orgId: String, desk: String, deskPub: String, kemPub: String, name: String, issuedAt: Long): ByteArray =
        joined("flagship/desk-join/v1", orgId, desk, deskPub, digest(kemPub), digest(name), issuedAt)

    fun status(orgId: String, desk: String, issuedAt: Long): ByteArray = joined("flagship/desk-status/v1", orgId, desk, issuedAt)

    fun push(orgId: String, desk: String, platform: String, token: String, issuedAt: Long): ByteArray =
        joined("flagship/desk-push/v1", orgId, desk, platform, digest(token), issuedAt)

    /** Six digits of both keys, shown on the rep's phone and beside their name on the admin's. */
    fun joinCode(deskPub: String, kemPub: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest("$deskPub|$kemPub".toByteArray(Charsets.UTF_8))
        val n = (0 until 4).fold(0L) { acc, i -> (acc shl 8) or (d[i].toLong() and 0xff) }
        return (n % 1_000_000).toString().padStart(6, '0')
    }
}
