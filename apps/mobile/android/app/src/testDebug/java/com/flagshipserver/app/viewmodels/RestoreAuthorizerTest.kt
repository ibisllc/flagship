// The real `server.restore` authorization: the envelope the box can open, and the command naming exactly it.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.AccountServerEntry
import com.flagshipserver.app.core.BoxCommandDelivery
import com.flagshipserver.app.core.BoxCommandRefusal
import com.flagshipserver.app.core.BoxCommanding
import com.flagshipserver.app.core.LiveRestoreAuthorizer
import com.flagshipserver.app.core.MockBoxCommander
import com.flagshipserver.app.core.RestoreAuthorizer
import com.flagshipserver.app.core.ServerBackupFormat
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.ServerBackupV3
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RestoreAuthorizerTest {
    private val domain = "home.demo.flagship.services"
    private val archiveId = "00112233445566778899aabbccddeeff"
    private val contentKey = ByteArray(32) { 0x42 }
    private val box = PqHybrid.hybridSealKeygen(ByteArray(32) { 9 })
    private val body = """{"createdAt":1,"server":{"name":"home","domain":"$domain","bootUnlockMode":"auto","diskEncryption":"luks"},""" +
        """"apps":[],"left":[],"includes":[],"excludes":[],"data":{"fileName":"home.flagship-data","bytes":123,"sha256":"${"ab".repeat(32)}","frameBytes":1024}}"""
    private val opened = ServerBackupFormat.openWithAccountKeys(
        ServerBackupFormat.parse(BackupV3Fixtures.file(archiveId, contentKey, body)), BackupV3Fixtures.keys(),
    )!!

    private fun commander(mock: MockBoxCommander) = object : BoxCommanding by mock {
        override suspend fun lookUp(domain: String, reason: String) =
            AccountServerEntry("cd".repeat(32), domain, "ef".repeat(32)).takeIf { domain == this@RestoreAuthorizerTest.domain }
    }

    private fun authorizer(mock: MockBoxCommander) = LiveRestoreAuthorizer(
        commander = commander(mock), me = { BackupV3Fixtures.ACCOUNT to "0a".repeat(32) },
        boxKemPub = { _, _ -> box.publicKey }, now = { 1_792_000_000_000 },
    )

    @Test fun theCommandNamesTheEnvelopeItReturns() = runBlocking {
        val mock = MockBoxCommander()
        val envelope = authorizer(mock).authorize(domain.uppercase(), opened, RestoreAuthorizer.NEW_SERVER)
        val sent = mock.sent.single()
        assertEquals("server.restore", sent.op)
        assertEquals(domain, sent.serverDomain)
        assertEquals(BoxCommandDelivery.BOX, sent.delivery)
        fun p(k: String) = sent.payload[k]!!.jsonPrimitive.content
        assertEquals(archiveId, p("archiveId"))
        assertEquals("ab".repeat(32), p("archiveDigest"))
        assertEquals("123", p("bytes"))
        assertEquals("new-server", p("into"))
        assertEquals(ServerBackupV3.restoreEnvelopeDigest(envelope), p("keyEnvelopeDigest"))
        // The box opens it with its receive key: sealed for this server, this archive and these bytes.
        fun h(s: String) = com.flagshipserver.app.core.HexUtil.decode(s)!!
        val context = listOf(h(BackupV3Fixtures.ACCOUNT), h("cd".repeat(32)), h(archiveId), "restore".toByteArray(), h("ab".repeat(32)))
        val open = PqHybrid.hybridOpen(ByteArray(32) { 9 }, ServerBackupV3.PURPOSE_WRAP, context, h(envelope))
        assertTrue(open.plaintext.contentEquals(contentKey))
    }

    @Test fun aServerTheHeadDoesNotListGetsNothing() = runBlocking {
        val mock = MockBoxCommander()
        try {
            authorizer(mock).authorize("other.demo.flagship.services", opened, RestoreAuthorizer.RUNNING_SERVER)
            fail("authorized a server the account doesn't list")
        } catch (e: BoxCommandRefusal) {
            assertEquals("not-in-account", e.code)
        }
        assertTrue(mock.sent.isEmpty())
    }
}
