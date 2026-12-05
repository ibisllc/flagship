// "Connect to an existing account": one field takes an account name or a
// pairing link. A name signs in (resolve → recovery / demo); a pairing link or
// bare `sid=…&pk=…` code joins through the pairing relay. Same rules as iOS
// ConnectInput and the webapp's lib/connectAccount.js. Pure: no UI, no network.

package com.flagshipserver.app.core

import com.flagshipserver.app.R

sealed interface ConnectInput {
    data object Empty : ConnectInput
    /** A QR pipe v3 /join link or its bare `v=3&…` fragment. */
    data class Pairing(val link: String, val raw: String) : ConnectInput
    data class Name(val name: String) : ConnectInput
    /** A link, but not a pairing link (or one missing its session). */
    data object BadLink : ConnectInput

    sealed interface Field {
        data object None : Field
        data class SignIn(val name: String) : Field
        data class Join(val link: String) : Field
        data class Error(val message: String) : Field
    }

    companion object {
        val BAD_LINK get() = FSStrings.get(R.string.that_link_isnt_a_pairing_link)

        private val SCHEME = Regex("^[A-Za-z][A-Za-z0-9+.-]*://")
        private val SESSION_PARAM = Regex("(^|[?&#])(v|sid|pk)=")

        fun classify(text: String): ConnectInput {
            val raw = text.trim()
            if (raw.isEmpty()) return Empty
            if (com.flagshipserver.app.core.pq.EnrolJoinV3.parseLink(raw) != null) return Pairing(raw, raw)
            if (SCHEME.containsMatchIn(raw) || "/join" in raw || SESSION_PARAM.containsMatchIn(raw)) return BadLink
            return Name(raw.lowercase().removePrefix("@"))
        }

        /** The one field: a name signs in, a pairing link or code joins. */
        fun readField(text: String): Field = when (val c = classify(text)) {
            Empty -> Field.None
            is Pairing -> Field.Join(c.link)
            BadLink -> Field.Error(BAD_LINK)
            // The account-name format (D12): the specific line for what is wrong with it.
            is Name -> VoiciName.problem(c.name)?.let { Field.Error(VoiciName.problemText(it)) } ?: Field.SignIn(c.name)
        }
    }
}
