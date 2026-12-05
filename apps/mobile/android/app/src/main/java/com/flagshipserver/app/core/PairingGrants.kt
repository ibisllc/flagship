package com.flagshipserver.app.core

/**
 * The member scopes of a legacy device grant (the recovered device's registration in AccountKeyService). Device
 * pairing no longer writes grants (Q01 P08: enrolment v3 adds a credential to the account's state); this goes with the
 * native recovery flows in P26.
 */
object PairingGrants {
    val MEMBER_SCOPES: List<String> = listOf("browse", "install-service", "vibe-code", "view-directory")
}
