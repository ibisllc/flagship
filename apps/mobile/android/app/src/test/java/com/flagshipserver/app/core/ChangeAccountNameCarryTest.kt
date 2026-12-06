// Settings → "Change your account name" on an account in use: after `.com`'s rename the phone signs everything again
// under the new name, as the webapp's settle does (lib/chooseName.js settleRenamedAccount): the grants, the server
// order, the serving setting and its first lease, direct access and the derived direct names, the voi.ci page's index
// and the sealed Messages state and call hours. A resume after a crash runs the same settle. iOS twin:
// ChangeAccountNameCarryTests.swift.

package com.flagshipserver.app.core

import com.flagshipserver.app.api.AccountDirectoryGrant
import com.flagshipserver.app.api.AccountDirectoryResponse
import com.flagshipserver.app.api.AccountServingEntry
import com.flagshipserver.app.api.AccountServingResponse
import com.flagshipserver.app.api.DirectAccountState
import com.flagshipserver.app.api.DirectNameState
import com.flagshipserver.app.api.DirectServerState
import com.flagshipserver.app.api.MockDirectNamesClient
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.MockSecretMailboxClient
import com.flagshipserver.app.api.MockVoiciClient
import com.flagshipserver.app.api.VoiciAccountKeys
import com.flagshipserver.app.core.voici.MessagesState
import com.flagshipserver.app.core.voici.VoiciCallHours
import com.flagshipserver.app.core.voici.VoiciCallHoursSetting
import com.flagshipserver.app.core.voici.VoiciCallHoursSettings
import com.flagshipserver.app.core.voici.VoiciMessages
import com.flagshipserver.app.core.voici.VoiciPage
import com.flagshipserver.app.core.voici.VoiciPieceRef
import com.flagshipserver.app.core.voici.VoiciVectorsTest
import com.flagshipserver.app.viewmodels.CreatedAccount
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.long
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class ChangeAccountNameCarryTest {
    private val old = "acme"
    private val new = "acme-tools"
    private val deviceId = "a".repeat(32)
    private val otherDevice = "b".repeat(32)
    private val stk = "c".repeat(64)
    private val boxPub = "d".repeat(64)
    private val now = 1_800_000_000_000L
    private val home = "home.$old.flagship.services"
    private val newHome = "home.$new.flagship.services"
    private val hours = VoiciCallHours("1111100", "0900", "1800", "UTC")

    private val adminSeed = ByteArray(32) { 1 }
    private val irkSeed = ByteArray(32) { 2 }
    private val deviceSeed = ByteArray(32) { 3 }
    private val umk = ByteArray(32) { 7 }
    private val adminPub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(adminSeed).publicKey)
    private val keys = AccountRenameReHome.Keys(adminSeed, adminPub, { Ed25519Sign(irkSeed).sign(it) }, deviceSeed, umk)

    private val server = MockFlagshipServerClient()
    private val mailbox = MockSecretMailboxClient()
    private val commander = MockBoxCommander()
    private val direct = MockDirectNamesClient()
    private val voici = MockVoiciClient(now = { now })
    private val app = AppState()
    private val minted = mutableListOf<JsonObject>()
    private val revoked = mutableListOf<String>()
    private val adopted = mutableListOf<String>()
    private var pageSeq = 0L

    /** The sign-up choice's side (quote, payment, rename), as `.com` answers a free name grant. */
    private class Com : NameChoiceOps {
        val calls = mutableListOf<String>()
        override suspend fun createAccount(suggested: String) = error("Settings opens the existing account")
        override suspend fun quote(oldName: String, newName: String, grant: NameGrant?) = NameQuote.Available(10, paid = true)
        override suspend fun walletBalance() = 0
        override suspend fun buyPack(units: Int) = PackOutcome.Failed
        override suspend fun rename(oldName: String, newName: String, payment: NameChoicePayment, units: Int, grant: NameGrant?) { calls += "rename:$newName" }
        override suspend fun ownsName(name: String): Boolean? = true
        override suspend fun settle(p: PendingNameChoice) = error("Settings settles itself")
        override suspend fun onboard(name: String, previous: String?, account: CreatedAccount) = Unit
        override fun bindPq() = Unit
    }

    private fun grant(id: String, device: String, scopes: String) =
        AccountDirectoryGrant(id, old, device, "e".repeat(64), scopes, now - 1_000, now + 1_000_000, "", null, "irk")

    @Before fun setUp() {
        server.simulatedLatencyMs = 0
        val grants = listOf(grant("own-grant", deviceId, """["admin"]"""), grant("their-grant", otherDevice, """["browse"]"""))
        server.accountDirectories = mapOf(old to AccountDirectoryResponse(old, grants = grants), new to AccountDirectoryResponse(new, grants = grants))
        app.addProfile(Profile(cloudName = old, deviceId = deviceId, accountDisplayName = "Acme", deviceDisplayName = "Pixel"))
        mailbox.serving += AccountServingEntry(
            home, boxPub, 2,
            SignedServingPolicy(ServingPolicy(old, boxPub, 2, 3, "7d", "stop-apps", AccountRenameCarry.boxScopeSha256(home, old)!!, 1), "0".repeat(128)),
        )
        direct.scripted = DirectAccountState(
            servers = listOf(DirectServerState(home, true, listOf("1.2.3.4"))),
            names = listOf(DirectNameState("blog--$old.fshp.app", home, true, state = "published"), DirectNameState("mine.fshp.app", home, true, state = "published")),
        )

        // `.com` moved the page, the state and the call hours to the new name; each is still signed or sealed for the old.
        voici.accounts[new] = VoiciAccountKeys(HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(irkSeed).publicKey), adminPub)
        val v = Json.parseToJsonElement(VoiciVectorsTest.vectorsFile("packages/protocol/test-vectors/voici-calls/vectors.json").readText()).jsonObject
        val idx = VoiciPage.parseVoiciPageIndex(v["pageV2"]!!.jsonObject["signed"])!!
        val body = idx.body.copy(username = old, signerKind = "admin-root", pieces = idx.body.pieces + VoiciPieceRef("share", "ab".repeat(32), 100))
        pageSeq = body.seq
        for (p in body.pieces) voici.pieces["${body.pageId}/${p.sha256}"] = ByteArray(p.size.toInt())
        voici.putStoredIndex(new, VoiciPage.signVoiciPageIndex(body, adminSeed).toJson())
        voici.states[new] = VoiciMessages.sealMessagesState(VoiciMessages.deriveMessagesStateKey(umk), old, 3, MessagesState()).toJson()
        voici.callSettingsBlobs[new] = VoiciCallHoursSettings.seal(VoiciCallHoursSettings.deriveKey(umk), old, 2, VoiciCallHoursSetting(hours, 5))
    }

    private fun ops(store: PendingNameChoiceStore, com: NameChoiceOps = Com()): SettingsNameChoiceOps {
        val reads = object : SettingsNameChoiceOps.Reads {
            override suspend fun directory(username: String, deviceId: String, seed: ByteArray) = server.accountDirectory(username, AccountDirectoryAuthorizationStub)
            override suspend fun serving(username: String) = mailbox.fetchServing(username)
            override suspend fun direct(username: String) = direct.state(username)
            override fun serverOrder() = listOf(stk)
        }
        val reHome = AccountRenameReHome(
            mintGrant = { _, g, _ -> minted += g },
            revokeGrant = { _, r, _ -> revoked += r["grantId"]!!.jsonPrimitive.content },
            server = server,
            now = { now },
        )
        val carrier = AccountRenameCarrier(
            voici = voici, mailbox = mailbox, direct = direct, box = { null },
            renewer = { u -> ServingRenewer(u, mailbox, null, renewalKey = { null }, silentAdminRoot = { null }, deviceKeyPub = { null },
                delegation = { _, _ -> null }, recordDelegation = {}, now = { now }) },
            apex = "flagship.services", commander = commander, now = { now },
        )
        return SettingsNameChoiceOps(com, app, reads, reHome, carrier, { keys }) { _, n, _ -> adopted += n }
    }

    private fun assertCarried() {
        // Grants: this device's under the new name, its old one revoked, the other device's signed again.
        assertTrue(minted.any { it["username"]!!.jsonPrimitive.content == new && it["deviceId"]!!.jsonPrimitive.content == deviceId })
        assertTrue(minted.any { it["deviceId"]!!.jsonPrimitive.content == otherDevice && it["username"]!!.jsonPrimitive.content == new })
        assertTrue("own-grant" in revoked && "their-grant" in revoked)

        // The server order.
        val order = commander.sent.last { it.op == "server.order" }
        assertEquals(BoxCommandDelivery.LANE, order.delivery)
        assertEquals(listOf(stk), (order.payload["order"] as kotlinx.serialization.json.JsonArray).map { (it as kotlinx.serialization.json.JsonPrimitive).content })

        // The serving setting for the server's new name, one generation up, and its first lease.
        val (policyUser, posted) = mailbox.servingPolicies.last()
        assertEquals(new, policyUser)
        assertEquals(new, posted.policy.account)
        assertEquals(4L, posted.policy.policyGen)
        assertEquals("7d", posted.policy.grace)
        assertEquals(AccountRenameCarry.boxScopeSha256(newHome, new), posted.policy.scopeSha256)
        assertTrue(ServingAuthority.verifyEd25519(ServingAuthority.canonical(posted.policy), posted.signature, adminPub))
        assertEquals(new, mailbox.servingLeasePosts.last().second.leases.first().lease.account)

        // Direct access and the derived name (the vanity name is left as it is).
        val access = direct.accessOrders.last()
        assertEquals(newHome, access.order.serverDomain)
        assertTrue(DirectAccess.verify(access.order, access.signatureHex, HexUtil.decode(adminPub)!!))
        assertEquals(listOf("blog--$new.fshp.app"), direct.nameOrders.map { it.order.name })
        assertEquals(newHome, direct.nameOrders.first().order.serverDomain)

        // The page: one seq up under the new name, the share card left out.
        val page = VoiciPage.checkVoiciPageIndex(voici.storedIndex(new), new, "admin-root", adminPub).valueOrNull()
        assertNotNull("page signed for $new", page)
        assertEquals(pageSeq + 1, page!!.body.seq)
        assertFalse(page.body.pieces.any { it.role == "share" })

        // Messages state and call hours: sealed for the new name, one version up.
        assertNotNull(VoiciMessages.openMessagesState(VoiciMessages.deriveMessagesStateKey(umk), new, voici.states[new]))
        assertEquals(4L, voici.states[new]!!["version"]!!.jsonPrimitive.long)
        assertEquals(hours, VoiciCallHoursSettings.open(VoiciCallHoursSettings.deriveKey(umk), new, voici.callSettingsBlobs[new])?.hours)

        assertEquals(listOf(new), adopted)
    }

    @Test fun aRenameSignsThePageMessagesServingAndDirectAgainUnderTheNewName() = runBlocking {
        val store = MemoryPendingNameChoiceStore()
        val f = ChooseNameFlow(old, ops(store), NameGrant(new, "abc", Long.MAX_VALUE, free = true), store, settings = true) { "grant-2" }
        f.acceptWarning()
        f.submit(new, NameChoicePayment.Granted, confirm = new)
        assertEquals(ChooseNameFlow.Phase.Done(new), f.phase.value)
        assertCarried()
        assertEquals(PendingNameChoice.SETTLED, store.get()?.stage)
    }

    /** The app died after `.com`'s rename: at the next unlock the resume runs the Settings settle, from the carry the
     *  pending record kept, not the sign-up finisher. */
    @Test fun aCrashAfterTheRenameResumesWithTheWholeSettle() = runBlocking {
        val carry = AccountRenameCarry.of(AccountServingResponse(mailbox.serving.toList()), direct.scripted, listOf(stk))
        val store = MemoryPendingNameChoiceStore(
            PendingNameChoice(old, new, deviceId, "own-grant", "grant-2", "Acme", "Pixel", PendingNameChoice.RENAMED, fromSettings = true, carry = carry),
        )
        val prev = AccountNameChoice.store to AccountNameChoice.settingsOps
        val signUp = AccountNameChoice.ops
        try {
            AccountNameChoice.store = store
            AccountNameChoice.ops = { error("a Settings rename never resumes through the sign-up finisher") }
            AccountNameChoice.settingsOps = { ops(store) }
            AccountNameChoice.resumeIfPending()
        } finally {
            AccountNameChoice.store = prev.first
            AccountNameChoice.settingsOps = prev.second
            AccountNameChoice.ops = signUp
        }
        assertCarried()
        assertNull(store.get())
    }

    @Test fun thePendingRecordKeepsTheCarry() {
        val carry = AccountRenameCarry(policies = listOf(AccountRenameCarry.Policy(home, boxPub, 1, 1, "30d", "stop-apps")), serverOrder = listOf(stk))
        val rec = PendingNameChoice(old, new, deviceId, "g", "n", "A", "D", fromSettings = true, carry = carry)
        assertEquals(rec, Json.decodeFromString(PendingNameChoice.serializer(), Json.encodeToString(PendingNameChoice.serializer(), rec)))
        // A record from before the carry still reads (a sign-up rename).
        val legacy = Json.decodeFromString(PendingNameChoice.serializer(),
            """{"oldName":"a","newName":"b","deviceId":"d","oldGrantId":"g","newGrantId":"n","accountDisplayName":"A","deviceDisplayName":"D","stage":"renamed"}""")
        assertFalse(legacy.fromSettings)
        assertNull(legacy.carry)
    }

    @Test fun theScopeHashAndDerivedNamesMatchTheWebapp() {
        // packages/protocol/test-vectors/serving-authority nameLists[0].
        assertEquals("1bdf6b5c9528dd6376f4f02d531aa421be802476507ba57d0a80c3ad76f12feb",
            AccountRenameCarry.boxScopeSha256("home.alice.flagship.services", "alice"))
        assertNull(AccountRenameCarry.boxScopeSha256("home.bob.flagship.services", "alice"))
        assertEquals("blog--acme-tools.fshp.app", AccountRenameCarry.renamedDirectName("blog--acme.fshp.app", "acme", "acme-tools"))
        assertNull(AccountRenameCarry.renamedDirectName("mine.fshp.app", "acme", "acme-tools"))
        assertNull(AccountRenameCarry.renamedDirectName("--acme.fshp.app", "acme", "acme-tools"))
    }

    private companion object {
        val AccountDirectoryAuthorizationStub = com.flagshipserver.app.api.AccountDirectoryAuthorization("a".repeat(32), "0".repeat(64), "r", 0, "0".repeat(128))
    }
}
