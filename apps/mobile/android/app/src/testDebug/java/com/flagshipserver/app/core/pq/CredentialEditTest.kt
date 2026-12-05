package com.flagshipserver.app.core.pq

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.SecureRandom

/** Q01 P28: removing, narrowing and naming a credential as an admin-signed `change` (pq-suites §33.1), against the in-memory `.com`. */
class CredentialEditTest {
    private val t0 = 1_790_000_000_000L

    private fun lastCreds(com: MemoryAuthStateCom): List<JsonObject> =
        ((com.entries.last().jsonObject["body"] as JsonObject)["credentials"] as JsonArray).map { it.jsonObject }

    @Test fun anAdminPhoneNarrowsNamesAndRemovesAnotherCredential() = runBlocking {
        val admin = SoftwareCredentialSecrets.generate("phone")
        val record = admin.record("phone", CredentialCustody.HARDWARE_WRAPPED, t0 - 120_000)
        val g = MemoryAuthStateCom.genesis(admin, record, listOf("admin", "order:lifecycle", "use:directory"), t0 - 60_000)
        val com = MemoryAuthStateCom(g) { t0 }
        val gState = AuthState.verifyHop(null, g, null, t0)
        val chain = CredentialChainRecord(
            accountId = CredentialSession.str(gState.body["accountId"])!!, credId = record.credIdHex, record = record.canonicalJson,
            genesisHash = gState.stateHash, hops = listOf(AuthState.canonicalJson(g)),
        )
        val session = CredentialSession(chain, t0)
        val browser = SoftwareCredentialSecrets.generate("browser")
        val bRecord = browser.record("browser", CredentialCustody.SOFTWARE, t0 - 30_000)
        val join = AuthStateHops.enrolChange(session.state, admin, session.credId, bRecord, listOf("order:apps", "unlock:*", "use:directory", "wallet"), t0 - 20_000)
        com.client().postHops(session.accountId, listOf(join))

        val dir = ByteArray(32).also(SecureRandom()::nextBytes)
        val cd = CredentialDirectory(session, com.client(), { admin }) { t0 }
        var persisted = 0
        cd.edit(CredentialDirectory.EditRequest.Permissions(bRecord.credIdHex, listOf("unlock:*", "use:directory"))) { persisted++ }
        assertEquals(listOf("unlock:*", "use:directory"), CredentialSession.perms(lastCreds(com).first { CredentialSession.str(it["id"]) == bRecord.credIdHex }))
        assertTrue(persisted > 0)

        cd.edit(CredentialDirectory.EditRequest.Label(bRecord.credIdHex, "Kitchen laptop"), dir)
        val label = CredentialSession.str(lastCreds(com).first { CredentialSession.str(it["id"]) == bRecord.credIdHex }["label"])!!
        assertEquals("Kitchen laptop", SubRoots.openCredentialLabel(dir, session.accountId, bRecord.credIdHex, label))

        val out = cd.edit(CredentialDirectory.EditRequest.Revoke(bRecord.credIdHex))
        assertEquals("offered", out.report?.rotation)
        assertEquals(listOf("directory-key", "unlock-wraps"), out.report?.items?.map { it.item })
        assertNull(lastCreds(com).firstOrNull { CredentialSession.str(it["id"]) == bRecord.credIdHex })

        try {
            cd.edit(CredentialDirectory.EditRequest.Revoke(session.credId))
            fail("removed the last admin")
        } catch (e: Revocation.Failure) {
            assertEquals("no-admin-left", e.code)
        }
    }
}
