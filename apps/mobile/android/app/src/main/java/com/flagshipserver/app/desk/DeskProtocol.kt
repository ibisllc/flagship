package com.flagshipserver.app.desk

import java.security.MessageDigest

/** What a desk phone signs (packages/protocol deskShift.ts and deskCall.ts; vectors `desk-call`). */
object DeskProtocol {
    const val INBOX_KEY_PURPOSE = "flagship/desk-inbox-key/v1"

    private fun sha256Hex(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    private fun digest(s: String) = sha256Hex(s.toByteArray(Charsets.UTF_8))
    private fun joined(vararg parts: Any) = parts.joinToString("|").toByteArray(Charsets.UTF_8)

    fun shift(orgId: String, repId: String, desk: String, dir: String, counter: Long, at: Long): ByteArray =
        joined("flagship/desk-shift/v1", orgId, repId, desk, dir, counter, at)

    fun queueAction(account: String, desk: String, action: String, callId: String, issuedAt: Long): ByteArray =
        joined("flagship/desk-queue/v1", account, desk, action, callId, issuedAt)

    fun callOffer(account: String, callId: String, callerXwingPub: String, offerSdp: String, issuedAt: Long): ByteArray =
        joined("flagship/desk-call-offer/v1", account, callId, callerXwingPub, digest(offerSdp), issuedAt)

    fun callAnswer(
        account: String, desk: String, callId: String, offer: ByteArray, xwingCiphertext: String, answerSdp: String,
        turnUser: String, turnSecret: String, issuedAt: Long,
    ): ByteArray = joined(
        "flagship/desk-call-answer/v1", account, desk, callId, sha256Hex(offer), xwingCiphertext, digest(answerSdp),
        turnUser, digest(turnSecret), issuedAt,
    )
}
