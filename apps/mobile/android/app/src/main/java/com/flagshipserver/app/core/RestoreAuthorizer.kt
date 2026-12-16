package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.ServerBackupV3
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Lets a box restore one backup (pq-suites.md §31.4, §31.8): the content key sealed to that box's receive key, and the
 * `server.restore` command naming that exact envelope. Returns the envelope, handed over at commit.
 */
fun interface RestoreAuthorizer {
    suspend fun authorize(serverDomain: String, backup: ServerBackupFormat.Opened, into: String): String

    companion object {
        const val NEW_SERVER = "new-server"
        const val RUNNING_SERVER = "running-server"
    }
}

class LiveRestoreAuthorizer(
    private val commander: BoxCommanding,
    /** This phone's (accountId, credId); null when it holds no credential. */
    private val me: () -> Pair<String, String>?,
    /** The box's receive key, verified under the STK the account's head lists for it. */
    private val boxKemPub: suspend (serverDomain: String, stkEdHex: String) -> ByteArray,
    private val now: () -> Long = { System.currentTimeMillis() },
) : RestoreAuthorizer {
    override suspend fun authorize(serverDomain: String, backup: ServerBackupFormat.Opened, into: String): String {
        val domain = serverDomain.lowercase()
        val reason = FSStrings.get(com.flagshipserver.app.R.string.restore_a_backup_on, domain.substringBefore('.'))
        val (accountId, credId) = me() ?: throw BoxCommandRefusal("no-credential")
        val box = commander.lookUp(domain, reason) ?: throw BoxCommandRefusal("not-in-account")
        val data = backup.body.data
        val envelope = ServerBackupV3.sealRestoreEnvelope(
            accountId = accountId, destinationServerId = box.serverId, archiveId = backup.file.archiveId,
            archiveDigest = data.sha256, boxKemPub = boxKemPub(domain, box.stkEd), senderId = credId,
            contentKey = backup.contentKey, issuedAt = now(),
        )
        commander.send(
            BoxCommandRequest(
                op = "server.restore", serverDomain = domain,
                payload = JsonObject(
                    mapOf(
                        "archiveId" to JsonPrimitive(backup.file.archiveId),
                        "archiveDigest" to JsonPrimitive(data.sha256),
                        "bytes" to JsonPrimitive(data.bytes),
                        "keyEnvelopeDigest" to JsonPrimitive(ServerBackupV3.restoreEnvelopeDigest(envelope)),
                        "into" to JsonPrimitive(into),
                    ),
                ),
                delivery = BoxCommandDelivery.BOX, reason = reason,
            ),
        )
        return envelope
    }
}

/** The phone's own credential and `.com`'s copy of the box's receive key (checked under the head's STK). */
fun restoreAuthorizer(commander: BoxCommanding): RestoreAuthorizer = Variant.restoreAuthorizer(commander) ?: LiveRestoreAuthorizer(
    commander = commander,
    me = { com.flagshipserver.app.keystore.PhoneCredentialStore.shared.chain()?.let { it.accountId to it.credId } },
    boxKemPub = { domain, stkEd ->
        val mailbox = com.flagshipserver.app.keystore.AccountKeyService.rekeyDeps?.mailbox ?: throw BoxCommandRefusal("auth-state-unknown")
        com.flagshipserver.app.core.pq.BoxKem.fetchVerified(domain, stkEd, mailbox.fetchPqKeyBinding(domain), mailbox.fetchBoxKem(domain))
    },
)
