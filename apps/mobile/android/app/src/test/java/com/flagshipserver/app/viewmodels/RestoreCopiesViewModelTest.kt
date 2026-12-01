// Restore from backup → From my other servers / From Flagship Vault: the copies are found, the one picked is fetched
// into a file for the ordinary import. Mirrors the iOS RestoreCopiesModelTests.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.ClusterHeldCopy
import com.flagshipserver.app.api.MockScreensClient
import com.flagshipserver.app.core.vault.FlagshipVault
import com.flagshipserver.app.core.vault.FlagshipVaultTest
import com.flagshipserver.app.core.vault.VaultService
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File
import java.nio.file.Files

class RestoreCopiesViewModelTest {
    private val dir: File = Files.createTempDirectory("restore-copies").toFile()
    private val umk = ByteArray(32) { 9 }

    @After fun cleanUp() { dir.deleteRecursively() }

    @Test fun findsTheCopiesTheServersKeepAndFetchesOneInParts() = runBlocking {
        val home2 = MockScreensClient(simulatedLatencyMs = 0)
        val bytes = ByteArray(5 * 1024 * 1024) { (it % 251).toByte() }
        home2.clusterHeldCopies += ClusterHeldCopy("home.harry.flagship.services", "ab".repeat(16), createdAt = 10, bytes = bytes.size.toLong())
        home2.clusterHeldBytes["home.harry.flagship.services/${"ab".repeat(16)}"] = bytes
        val vm = RestoreCopiesViewModel(
            RestoreCopiesViewModel.Kind.CLUSTER,
            servers = { listOf("home2.harry.flagship.services" to home2, "home3.harry.flagship.services" to null) },
            vault = null,
            umk = { umk },
            fetchUrl = { _, _, _ -> error("not used") },
            dir = { dir },
        )
        vm.load()
        val c = vm.copies!!.single()
        assertEquals("home, kept on home2", vm.label(c))
        val f = vm.fetch(c)
        assertNotNull(f)
        assertArrayEquals(bytes, f!!.readBytes())
        assertNull(vm.fetching)
    }

    @Test fun listsTheVaultsCopiesByServerAndFetchesThePresignedOne() = runBlocking {
        val com = FlagshipVaultTest.FakeVaultCom()
        val slot = FlagshipVault.slot(umk, "home.harry.flagship.services")
        com.objects = listOf(JsonObject(mapOf("slot" to JsonPrimitive(slot), "object" to JsonPrimitive("cc".repeat(16)), "bytes" to JsonPrimitive(3), "createdAt" to JsonPrimitive(7))))
        val urls = mutableListOf<String>()
        val vm = RestoreCopiesViewModel(
            RestoreCopiesViewModel.Kind.VAULT,
            servers = { listOf("home.harry.flagship.services" to null) },
            vault = VaultService(com),
            umk = { umk },
            fetchUrl = { url, into, progress -> urls += url; into.writeBytes(byteArrayOf(1, 2, 3)); progress(3) },
            dir = { dir },
        )
        vm.load()
        val c = vm.copies!!.single()
        assertEquals("home", vm.label(c))
        assertArrayEquals(byteArrayOf(1, 2, 3), vm.fetch(c)!!.readBytes())
        assertEquals(listOf("https://bucket.example/x?sig=1"), urls)
        com.refuse = "vault-held"
        vm.load()
        assertEquals(VaultPlanViewModel.text("vault-held"), vm.error)
    }
}
