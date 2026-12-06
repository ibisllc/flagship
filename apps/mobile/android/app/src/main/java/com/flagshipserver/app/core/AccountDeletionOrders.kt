// The account-deletion order — the Kotlin mirror of iOS `FlagshipCore/AccountDeletionOrders.swift` and the
// `account-self-delete` envelope in `packages/protocol/src/legacyEnvelopes.ts`.
//
// It is OWNER-IRK-signed and issued ONLY inside the last-device deletion ceremony (typed-username + biometric). `.com`
// verifies it against the username's registered IRK. It enforces "no other active device", then HARD-DELETES the
// username row (the name frees immediately) + tears down every server the account owns.
//
// The opt-in "ask all my servers to delete their content" order is a `server.self-delete` command v1 now
// (BoxCommand.kt; Q01 P32). It is NEVER standalone: `.com` accepts it ONLY when atomically bundled with a valid
// account-self-delete (docs/account-deletion-and-name-reclaim.md §5).
//
// The canonical bytes MUST stay byte-identical to the TS generator and the Swift mirror:
//
//   flagship/account-self-delete/v1|<username>|<issuedAt>
//
// `username` is lowercased into the canonical bytes (matching the TS `.toLowerCase()`).

package com.flagshipserver.app.core

object AccountSelfDeleteOrder {
    const val CANONICAL_TAG = "flagship/account-self-delete/v1"

    fun canonicalBytes(username: String, issuedAt: Long): ByteArray =
        listOf(CANONICAL_TAG, username.lowercase(), issuedAt.toString())
            .joinToString("|")
            .toByteArray(Charsets.UTF_8)
}
