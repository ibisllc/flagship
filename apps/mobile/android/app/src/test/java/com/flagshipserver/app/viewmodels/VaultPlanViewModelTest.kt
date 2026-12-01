// Plan → Flagship Vault against a fake `.com` that answers like control-plane vault.ts (status, the included-space
// blind signatures with the vectors' test key) and a fake wallet. Mirrors the iOS VaultPlanModelTests.

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.api.PaymentsHttpError
import com.flagshipserver.app.core.payments.PaymentsConfig
import com.flagshipserver.app.core.payments.VoucherKey
import com.flagshipserver.app.core.payments.Vouchers
import com.flagshipserver.app.core.vault.FlagshipVault
import com.flagshipserver.app.core.vault.VaultError
import com.flagshipserver.app.core.vault.VaultService
import com.flagshipserver.app.core.vault.VaultTransport
import com.flagshipserver.app.core.voici.VoiciVectorsTest.Companion.vectorsFile
import com.flagshipserver.app.core.voici.WebEnvelopes
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.util.Base64

class VaultPlanViewModelTest {
    private val cfg = PaymentsConfig.DEFAULT
    private val umk = ByteArray(32) { 0x2a }

    private class FakeCom : VaultTransport {
        private val V = Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/vouchers/vectors.json").readText()).jsonObject
        private val jwk = Json.parseToJsonElement(vectorsFile("packages/protocol/test-vectors/vouchers/test-rsa-key.json").readText()).jsonObject["jwk"]!!.jsonObject
        private fun big(k: String) = BigInteger(1, Base64.getUrlDecoder().decode(jwk[k]!!.jsonPrimitive.content))
        val key = V["key"]!!.jsonObject.let { VoucherKey(it["keyId"]!!.jsonPrimitive.content, it["nHex"]!!.jsonPrimitive.content, it["eHex"]!!.jsonPrimitive.content) }
        var opened = true
        var includedUntil = 0L
        var includedBlocks = 0L
        val includedAsks = mutableListOf<String>()
        override suspend fun post(path: String, body: JsonObject): JsonObject {
            if (!opened) throw VaultError("vault-not-found", 404)
            return JsonObject(
                mapOf(
                    "state" to JsonPrimitive("active"),
                    "capacityBytes" to JsonPrimitive(includedBlocks * 50L * 1024 * 1024 * 1024),
                    "usedBytes" to JsonPrimitive(0),
                    "paidBlocks" to JsonPrimitive(0),
                    "paidUntil" to JsonPrimitive(0),
                    "includedBlocks" to JsonPrimitive(includedBlocks),
                    "includedUntil" to JsonPrimitive(includedUntil),
                ),
            )
        }
        override suspend fun included(username: String, body: JsonObject): JsonObject {
            includedAsks += username
            val n = big("n")
            val d = big("d")
            val sigs = body["blinded"]!!.jsonArray.map { b ->
                val m = BigInteger(1, WebEnvelopes.b64Decode(b.jsonPrimitive.content)!!)
                JsonPrimitive(WebEnvelopes.b64Encode(Vouchers.i2osp(m.modPow(d, n), (n.bitLength() + 7) / 8)))
            }
            return JsonObject(mapOf("k" to body["k"]!!, "sigs" to JsonArray(sigs)))
        }
    }

    private inner class Wallet(var balance: Int = 30) : VaultPayments {
        var confirms = 0
        val spends = mutableListOf<Triple<String, Long, Int>>()
        val redeemed = mutableListOf<JsonObject>()
        var refuse: String? = null
        var locked = false
        override fun umk() = if (locked) null else umk
        override fun username() = "plucky-avocet"
        override suspend fun confirm(reason: String) { confirms++ }
        override suspend fun spendForVault(vaultId: String, blocks: Long, units: Int): JsonObject? {
            refuse?.let { throw PaymentsHttpError(409, it, JsonObject(emptyMap())) }
            if (units > balance) return null
            balance -= units
            spends += Triple(vaultId, blocks, units)
            return JsonObject(mapOf("credited" to JsonPrimitive(units)))
        }
        override suspend fun redeemVaultIncluded(body: JsonObject): JsonObject {
            redeemed += body
            return JsonObject(mapOf("ok" to JsonPrimitive(true)))
        }
    }

    @Test fun readsTheVaultAndSaysWhenNoServerOpenedIt() = runBlocking {
        val com = FakeCom()
        val vm = VaultPlanViewModel(VaultService(com), Wallet())
        vm.load()
        assertEquals("active", vm.view!!.state)
        assertNull(vm.loadError)
        com.opened = false
        vm.load()
        assertNull(vm.view)
        assertEquals("vault-not-found", vm.loadError)
        val locked = VaultPlanViewModel(VaultService(com), Wallet().apply { this.locked = true })
        locked.load()
        assertEquals("locked", locked.loadError)
    }

    @Test fun buysBlocksForTheMonthsChosenAfterTheBiometric() = runBlocking {
        val w = Wallet()
        val vm = VaultPlanViewModel(VaultService(FakeCom()), w)
        vm.load()
        vm.blocks = 20
        vm.months = 2
        assertEquals(24, vm.units(cfg))
        vm.buy(cfg)
        assertEquals(1, w.confirms)
        assertEquals(Triple(FlagshipVault.keys(umk).vaultId, 20L, 24), w.spends.single())
        assertTrue(vm.noticeOk)
        vm.blocks = 40
        vm.months = 12
        vm.buy(cfg)
        assertFalse(vm.noticeOk)
        assertEquals(VaultPlanViewModel.text("not-enough-vouchers"), vm.notice)
        w.refuse = "plan-paid-ahead"
        vm.blocks = 1
        vm.months = 1
        vm.buy(cfg)
        assertEquals(VaultPlanViewModel.text("plan-paid-ahead"), vm.notice)
    }

    @Test fun claimsTheIncludedSpaceAsBlindTokensNamingOnlyTheVault() = runBlocking {
        val com = FakeCom()
        val w = Wallet()
        val vm = VaultPlanViewModel(VaultService(com), w)
        vm.claim(cfg, PaymentsConfig.PRO_MAX, listOf(com.key))
        assertEquals(listOf("plucky-avocet"), com.includedAsks)
        val body = w.redeemed.single()
        assertEquals(FlagshipVault.keys(umk).vaultId, body["vault"]!!.jsonPrimitive.content)
        assertEquals("vault-included", body["for"]!!.jsonPrimitive.content)
        assertEquals(cfg.vault.includedProMax.toInt(), body["vouchers"]!!.jsonArray.size)
        assertTrue(body["vouchers"]!!.jsonArray.all { Vouchers.verify(com.key, Vouchers.parse(it)!!) })
        assertFalse("the tokens never name the account", body.toString().contains("plucky-avocet"))
        assertTrue(vm.noticeOk)
        vm.claim(cfg, null, listOf(com.key))
        assertEquals(VaultPlanViewModel.text("no-included-space"), vm.notice)
        assertEquals(0L, VaultPlanViewModel.includedBlocks(cfg, null))
        assertEquals(cfg.vault.includedPro, VaultPlanViewModel.includedBlocks(cfg, PaymentsConfig.PRO))
    }
}
