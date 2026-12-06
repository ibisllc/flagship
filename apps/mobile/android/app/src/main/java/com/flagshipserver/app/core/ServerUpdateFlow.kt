package com.flagshipserver.app.core

/**
 * Commit-hash checks for the "Update this server" flow (docs/server-update-mechanism.md). The order itself is a
 * `server.update` command v1 (`BoxCommand.kt`; `UpdateServerViewModel`, Q01 P32).
 */
object ServerUpdateFlow {
    /** A full lowercase git commit SHA: the only commit form this flow accepts (the maintainer-endorsement check is box-side). */
    fun isValidCommit(s: String): Boolean =
        s.length == 40 && s.all { it in '0'..'9' || it in 'a'..'f' }
}
