package com.flagshipserver.app.desk

import com.flagshipserver.app.calls.CallFrameCrypto
import com.flagshipserver.app.calls.CallMediaEngine
import com.flagshipserver.app.calls.CallTurnCredential
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.voici.VoiciCalls
import com.flagshipserver.app.phoneroute.CallTurnGate
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.SecureRandom

/**
 * One audio call answered by this desk phone: the caller's offer goes to the media engine, the signed answer goes back
 * through the queue, and the caller's TURN stream arrives on this phone's own desk name. Video is not offered.
 */
class DeskCall(
    private val profile: DeskProfile,
    private val api: DeskApi,
    private val media: CallMediaEngine,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val random = SecureRandom()

    private fun hex(n: Int) = HexUtil.encode(ByteArray(n).also(random::nextBytes))

    /** Throws when the offer is unusable, this build has no media engine, or the queue refuses the answer. */
    suspend fun answer(callId: String, offer: CallOfferIn) {
        if (VoiciCalls.checkSdp(offer.offerSdp, VoiciCalls.MEDIA_AUDIO) != null) throw DeskRefused("bad-offer")
        val offerBytes = DeskProtocol.callOffer(profile.account, callId, offer.callerXwingPub, offer.offerSdp, offer.issuedAt)
        val turn = CallTurnCredential(hex(16), hex(32))
        val (ciphertext, secret) = VoiciCalls.encapsulate(HexUtil.decode(offer.callerXwingPub) ?: throw DeskRefused("bad-offer"))
        try {
            val sdp = VoiciCalls.mungeSdp(media.answer(offer.offerSdp, false, turn))
            val ct = HexUtil.encode(ciphertext)
            val at = now()
            val bytes = DeskProtocol.callAnswer(profile.account, profile.desk, callId, offerBytes, ct, sdp, turn.user, turn.secret, at)
            val keys = VoiciCalls.frameKeys(secret, offerBytes, bytes)
            // Armed before the answer leaves: the caller may connect as soon as they see it.
            CallTurnGate.arm(CallTurnGate.Credential(turn.user, turn.secret))
            api.act("answer", callId, buildJsonObject {
                put("xwingCiphertext", ct); put("answerSdp", sdp); put("turnUser", turn.user); put("turnSecret", turn.secret)
                put("issuedAt", at); put("signature", api.signAnswer(bytes))
            })
            media.start(CallFrameCrypto(callId, keys, null))
        } catch (e: Exception) {
            stop()
            throw e
        } finally {
            secret.fill(0)
        }
    }

    fun setMuted(muted: Boolean) = media.setMuted(muted)

    fun stop() {
        CallTurnGate.disarm()
        media.stop()
    }
}
