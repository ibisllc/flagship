// Import-flow contract for the `.flagshipkey` account backup (webapp
// views/recovery.js runKeyfileImport, d72230077 + 32ae66831). Wraps a known
// seed with the canonical Keyfile writer, then drives the import VM:
//   - a file that holds the account's current key signs this device in at
//     once: no re-pair, no grace, the registered key (any client's) is the
//     one this device signs with
//   - a file that doesn't is refused with a sentence and installs nothing
//   - a v2 file's admin root is kept only when it is the account's (the one
//     `.com` serves, and this device's pin if it has one)
// Wrong passphrase / non-keyfile map to the approved copy.

package com.flagshipserver.app.viewmodels

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.api.UsernameClaimRequest
import com.flagshipserver.app.keystore.IrkLineage
import com.flagshipserver.app.keystore.Keyfile
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class KeyfileImportFlowTest {

    private val seed = ByteArray(32) { (it + 1).toByte() }
    private val passphrase = "correct horse battery staple"
    private val fast = Keyfile.ArgonParams(m = 256, t = 1, p = 1)

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        Keystore.attachForTest(ctx.getSharedPreferences("keyfile-import-test", Context.MODE_PRIVATE))
        Keystore.wipeAllProfiles()
    }

    @After
    fun tearDown() {
        Keystore.wipeAllProfiles()
    }

    private fun keyfileFor(username: String): String {
        val meta = Keyfile.Meta(username = username, accountId = null, createdAt = "2026-05-25T12:00:00.000Z")
        return Keyfile.wrap(seed, passphrase, meta, fast)
    }

    private fun vm(server: MockFlagshipServerClient, app: AppState) =
        KeyfileImportViewModel(server = server, app = app, now = { 1_000L }, settleDevice = { settled++ })

    /** `.com` holds [username] under the IRK its creating client registered. */
    private suspend fun registered(
        server: MockFlagshipServerClient,
        username: String,
        scheme: IrkLineage.Scheme = IrkLineage.Scheme.ANDROID,
        version: Int = 1,
        umk: ByteArray = seed,
    ): String {
        val pub = IrkLineage.key(umk, scheme, version).pubHex
        server.claimUsername(UsernameClaimRequest(UsernameClaimRequest.Inner(username, pub, 1L), signature = ""))
        return pub
    }

    private val adminRoot = ByteArray(32) { (0x40 + it).toByte() }
    private val adminRootPub get() = HexUtil.encode(com.google.crypto.tink.subtle.Ed25519Sign.KeyPair.newKeyPairFromSeed(adminRoot).publicKey)

    private fun v2KeyfileFor(username: String, root: ByteArray? = adminRoot): String {
        val meta = Keyfile.Meta(username = username, accountId = null, createdAt = "2026-05-25T12:00:00.000Z")
        return Keyfile.wrapAccount(seed, root, emptyList(), passphrase, meta, fast)
    }

    private var settled = 0

    @Test
    fun import_aFileHoldingTheAccountsKey_signsInAtOnce_noTakeover() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        val app = AppState()
        val m = vm(server, app)
        m.setPassphrase(passphrase)

        m.importBackup(keyfileFor("harry"))

        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
        assertNull("signing in with the account's own key never starts a takeover", server.lastRePairInitiate)
        assertTrue(app.isPaired.first())
        assertEquals("harry", app.currentUser.first())
        assertEquals("the device settle runs once, right after", 1, settled)
        assertNull(
            "a recovered device is NOT named locally: administrator status is a "
                + "capability in its signed grant",
            app.activeProfile?.deviceDisplayName,
        )
        Keystore.setActiveProfile("harry")
        assertArrayEquals(seed, Keystore.currentUmkSeed())
        assertEquals(1, Keystore.currentIrkVersion())
        assertNull("no rotation is staged", Keystore.pendingIrkRotationVersion())
    }

    @Test
    fun import_wrongPassphrase_mapsToApprovedCopy_andInstallsNothing() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val app = AppState()
        val m = vm(server, app)
        m.setPassphrase("not-the-passphrase")

        m.importBackup(keyfileFor("harry"))

        val phase = m.phase.first()
        assertTrue(phase is KeyfileImportPhase.Failed)
        assertEquals("That passphrase didn't open the file.", (phase as KeyfileImportPhase.Failed).message)
        assertNull("a failed unwrap must not initiate re-pair", server.lastRePairInitiate)
        assertFalse(app.isPaired.first())
    }

    @Test
    fun import_notAKeyfile_mapsToApprovedCopy() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val app = AppState()
        val m = vm(server, app)
        m.setPassphrase(passphrase)

        m.importBackup("{\"hello\":\"world\"}")

        val phase = m.phase.first()
        assertTrue(phase is KeyfileImportPhase.Failed)
        assertEquals("This isn't a Flagship key file.", (phase as KeyfileImportPhase.Failed).message)
        assertNull(server.lastRePairInitiate)
    }

    @Test
    fun export_thenImport_roundTripsThroughKeystore() = runTest {
        // Stand up an account, export it via the export VM, then import
        // it on a "fresh" device and confirm the UMK matches.
        Keystore.setActiveProfile("origin")
        Keystore.installUmk(seed)

        val exportVm = KeyfileExportViewModel(
            username = "origin",
            readUmkSeed = { Keystore.currentUmkSeed() },
            nowIso = { "2026-05-25T12:00:00.000Z" },
        )
        exportVm.setPassphrase("StrongPass123!")
        exportVm.setConfirmPassphrase("StrongPass123!")
        exportVm.setAckControl(true)
        assertTrue(exportVm.canCreate)
        exportVm.createBackupNow()
        val ready = exportVm.phase.first()
        assertTrue(ready is KeyfileExportPhase.Ready)
        val keyfileText = (ready as KeyfileExportPhase.Ready).text

        // Wipe to simulate a fresh device, then import.
        Keystore.wipeAllProfiles()
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "origin")
        val app = AppState()
        val importVm = vm(server, app)
        importVm.setPassphrase("StrongPass123!")
        importVm.importBackup(keyfileText)

        Keystore.setActiveProfile("origin")
        assertArrayEquals(seed, Keystore.currentUmkSeed())
    }

    // ── Failure 4 (Windows acceptance 2026-11-05): the key file of an account another client made ──

    @Test
    fun import_accountMadeOnTheWebapp_signsInWithItsRegisteredKey() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val webPub = registered(server, "harry", IrkLineage.Scheme.WEB, 1)
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)

        m.importBackup(keyfileFor("harry"))

        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
        assertNull(server.lastRePairInitiate)
        Keystore.setActiveProfile("harry")
        val pub = com.google.crypto.tink.subtle.Ed25519Sign.KeyPair.newKeyPairFromSeed(Keystore.requireIrkSeedForVersion(1)).publicKey
        assertEquals("this device signs with the key the account holds", webPub, HexUtil.encode(pub))
    }

    @Test
    fun import_aRotatedAccount_adoptsItsVersion() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val iosPub = registered(server, "harry", IrkLineage.Scheme.IOS, 3)
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)
        m.importBackup(keyfileFor("harry"))
        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
        Keystore.setActiveProfile("harry")
        assertEquals(3, Keystore.currentIrkVersion())
        val pub = com.google.crypto.tink.subtle.Ed25519Sign.KeyPair.newKeyPairFromSeed(Keystore.requireIrkSeedForVersion(3)).publicKey
        assertEquals(iosPub, HexUtil.encode(pub))
    }

    // ── A key file's admin root is installed only when it is the account's ──

    @Test
    fun import_keepsTheFilesAdminRoot_whenItIsTheAccounts() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        server.accountAdminRootPubByUser = mapOf("harry" to adminRootPub.uppercase())
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)

        m.importBackup(v2KeyfileFor("harry"))

        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
        Keystore.setActiveProfile("harry")
        assertTrue(Keystore.hasAdminRoot())
        assertEquals(adminRootPub, Keystore.adminRootPubHex())
        assertEquals(adminRootPub, Keystore.adminRootPin())
    }

    @Test
    fun import_dropsAnAdminRootThatIsntTheAccounts_andSaysSo() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        server.accountAdminRootPubByUser = mapOf("harry" to "ab".repeat(32))
        val app = AppState()
        val m = vm(server, app)
        m.setPassphrase(passphrase)

        m.importBackup(v2KeyfileFor("harry"))

        assertEquals(KeyfileImportPhase.AdminRootNotKept("harry"), m.phase.first())
        assertFalse("the app opens only once the notice was read", app.isPaired.first())
        Keystore.setActiveProfile("harry")
        assertFalse("never installed unchecked", Keystore.hasAdminRoot())
        m.continueAfterNotice()
        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
        assertTrue(app.isPaired.first())
    }

    @Test
    fun import_dropsTheAdminRoot_whenTheAccountServesNone() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)
        m.importBackup(v2KeyfileFor("harry"))
        assertEquals(KeyfileImportPhase.AdminRootNotKept("harry"), m.phase.first())
        Keystore.setActiveProfile("harry")
        assertFalse(Keystore.hasAdminRoot())
    }

    @Test
    fun import_dropsTheAdminRoot_whenThisDevicePinnedAnother() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        server.accountAdminRootPubByUser = mapOf("harry" to adminRootPub)
        Keystore.setActiveProfile("harry")
        Keystore.setAdminRootPin("cd".repeat(32))
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)
        m.importBackup(v2KeyfileFor("harry"))
        assertEquals(KeyfileImportPhase.AdminRootNotKept("harry"), m.phase.first())
        Keystore.setActiveProfile("harry")
        assertFalse(Keystore.hasAdminRoot())
    }

    @Test
    fun import_aV2FileWithoutAnAdminRoot_opensWithoutANotice() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry")
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)
        m.importBackup(v2KeyfileFor("harry", root = null))
        assertEquals(KeyfileImportPhase.Opened("harry"), m.phase.first())
    }

    @Test
    fun import_anotherAccountsKeyFile_isRefusedWithASentence_andChangesNothing() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        registered(server, "harry", umk = ByteArray(32) { 0x55 })
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)

        m.importBackup(keyfileFor("harry"))

        val phase = m.phase.first() as KeyfileImportPhase.Failed
        assertTrue(phase.message, phase.message.contains("harry") && !phase.message.contains("IRK"))
        assertNull("nothing is sent for a key that isn't the account's", server.lastRePairInitiate)
        Keystore.setActiveProfile("harry")
        assertFalse("nothing is installed", Keystore.hasUmkSeed())
    }

    @Test
    fun keystoreRegistersTheAndroidScheme() = runTest {
        // What OpenAccountViewModel registers at creation is Keystore's v1: the lineage's android key.
        Keystore.setActiveProfile("creator")
        Keystore.installUmk(seed)
        Keystore.deriveIRK("test", 1)
        for (v in 1..3) {
            val pub = com.google.crypto.tink.subtle.Ed25519Sign.KeyPair
                .newKeyPairFromSeed(Keystore.requireIrkSeedForVersion(v)).publicKey
            assertEquals(IrkLineage.key(seed, IrkLineage.Scheme.ANDROID, v).pubHex, HexUtil.encode(pub))
        }
    }

    @Test
    fun import_unknownAccount_isRefusedWithASentence() = runTest {
        val server = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val m = vm(server, AppState())
        m.setPassphrase(passphrase)
        m.importBackup(keyfileFor("nobody"))
        val phase = m.phase.first() as KeyfileImportPhase.Failed
        assertTrue(phase.message, phase.message.contains("nobody"))
        assertNull(server.lastRePairInitiate)
    }
}
