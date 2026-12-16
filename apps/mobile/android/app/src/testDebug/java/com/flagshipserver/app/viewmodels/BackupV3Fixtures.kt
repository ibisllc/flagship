// A v3 backup made the way a box makes one, for the restore flows' tests.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.RestoreAuthorizer
import com.flagshipserver.app.core.ServerBackupFormat
import com.flagshipserver.app.core.pq.AccountBackupRecipient
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.ServerBackupV3

internal object BackupV3Fixtures {
    val umk = ByteArray(32) { 0xab.toByte() }
    const val ACCOUNT = "7913ef20e9134e139d814ca540fb508f"
    private val SERVER = "0b".repeat(32)

    fun keys(of: ByteArray = umk) = ServerBackupFormat.AccountKeys(listOf(of))

    /** The backup file's bytes; a passcode slot with a tiny Argon2id cost when [passcode] is given. */
    fun file(archiveId: String, contentKey: ByteArray, bodyJson: String, passcode: String? = null): ByteArray {
        val ids = ServerBackupV3.Ids(ACCOUNT, SERVER, archiveId)
        val pub = PqHybrid.hybridSealKeygen(AccountBackupRecipient.deriveSeed(umk)).publicKey
        val keyId = PqHex.encode(PqHybrid.pqKeyId(PqHybrid.SUITE_HYBRID_SEAL_V1, pub))
        val account = ServerBackupV3.sealWrap(ids, "account", keyId, pub, contentKey, 1_792_000_000_000)
        val slots = listOfNotNull(passcode?.let { passcodeSlot(archiveId, contentKey, it) }, account)
        return ServerBackupV3.serialize(ServerBackupV3.seal(ids, contentKey, slots, bodyJson.toByteArray(), ByteArray(12) { 1 })).toByteArray()
    }

    private fun passcodeSlot(archiveId: String, contentKey: ByteArray, passcode: String): ServerBackupV3.Slot {
        val kdf = com.flagshipserver.app.api.ServerBackupKdf(m = 64, t = 1, p = 1, saltHex = "00".repeat(16))
        return ServerBackupV3.wrapPasscodeSlot(archiveId, contentKey, ServerBackupFormat.passcodeKek(passcode, kdf), kdf, ByteArray(12))
    }
}

/** Records what each `server.restore` was for and hands back a recognisable envelope. */
internal class FakeRestoreAuthorizer : RestoreAuthorizer {
    data class Asked(val serverDomain: String, val archiveId: String, val contentKey: String, val into: String)

    val asked = mutableListOf<Asked>()

    override suspend fun authorize(serverDomain: String, backup: ServerBackupFormat.Opened, into: String): String {
        synchronized(asked) {
            asked += Asked(serverDomain, backup.file.archiveId, com.flagshipserver.app.core.HexUtil.encode(backup.contentKey), into)
        }
        return envelope(backup.contentKey)
    }

    companion object {
        fun envelope(contentKey: ByteArray) = "ee" + com.flagshipserver.app.core.HexUtil.encode(contentKey)
    }
}
