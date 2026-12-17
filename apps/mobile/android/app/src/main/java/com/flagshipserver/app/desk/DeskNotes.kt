package com.flagshipserver.app.desk

import com.flagshipserver.app.core.pq.PqHybrid
import java.util.Base64

/**
 * A caller's note is sealed to the page's inbox key, which an admin seals in turn to each desk phone
 * (protocol orgPage.ts and deskCall.ts). Null when either seal doesn't open.
 */
object DeskNotes {
    const val NOTE_PURPOSE = "flagship/desk-note/v1"

    fun open(profile: DeskProfile, inboxSealed: String?, callId: String, note: String): String? = runCatching {
        val b64 = Base64.getUrlDecoder()
        fun ctx(a: String, b: String) = listOf(a.toByteArray(), b.toByteArray())
        val inbox = PqHybrid.hybridOpen(profile.kemSeed, DeskProtocol.INBOX_KEY_PURPOSE, ctx(profile.orgId, profile.desk), b64.decode(inboxSealed!!)).plaintext
        String(PqHybrid.hybridOpen(inbox, NOTE_PURPOSE, ctx(profile.account, callId), b64.decode(note)).plaintext, Charsets.UTF_8)
    }.getOrNull()
}
