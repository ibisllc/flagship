// Settings → Plan → Flagship Vault (docs/plans-and-backup-offer.md §10.4), the port of the webapp's Plan section: the
// vault's space and dates from `.com`, blocks bought from the prepaid balance through the private relay (naming only
// the vault), and the plan's monthly included space claimed as blind tokens. Shown only while `.com` has the vault
// open. MIRRORS the iOS VaultPlanModel.

package com.flagshipserver.app.viewmodels

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.flagshipserver.app.R
import com.flagshipserver.app.api.PaymentsHttpError
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.ohttp.RelayUnavailableException
import com.flagshipserver.app.core.payments.PaymentsConfig
import com.flagshipserver.app.core.payments.VoucherKey
import com.flagshipserver.app.core.vault.FlagshipVault
import com.flagshipserver.app.core.vault.VaultError
import com.flagshipserver.app.core.vault.VaultService
import com.flagshipserver.app.core.vault.VaultView
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonObject

/** What the Plan page's vault section needs from the payments side (PaymentsCenter in the app; fakes in tests). */
interface VaultPayments {
    /** The Vault root (`use:vault`, Q01 P15), or a profile's UMK before it has its own credential. */
    fun umk(): ByteArray?
    fun username(): String?
    suspend fun confirm(reason: String)
    /** Null when the wallet can't pay [units]. */
    suspend fun spendForVault(vaultId: String, blocks: Long, units: Int): JsonObject?
    suspend fun redeemVaultIncluded(body: JsonObject): JsonObject
}

class VaultPlanViewModel(private val service: VaultService, private val payments: VaultPayments) {
    var view by mutableStateOf<VaultView?>(null)
        private set
    /** `vault-not-found` (no server set the vault up yet), `locked`, or another code when it couldn't be read. */
    var loadError by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    /** The sentence after a purchase or a claim; [noticeOk] says how to show it. */
    var notice by mutableStateOf<String?>(null)
        private set
    var noticeOk by mutableStateOf(true)
        private set
    var blocks by mutableStateOf(1L)
    var months by mutableStateOf(1)

    suspend fun load() {
        val umk = payments.umk()
        if (umk == null) {
            view = null
            loadError = "locked"
            return
        }
        try {
            val v = service.status(umk)
            if (view == null && v.paidBlocks > 0) blocks = v.paidBlocks
            view = v
            loadError = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultError) {
            view = null
            loadError = e.code
        } catch (_: Throwable) {
            view = null
            loadError = "failed"
        }
    }

    fun units(cfg: PaymentsConfig): Int = (cfg.vault.unitsPerMonth(blocks) * months).toInt()

    /** Pay for [blocks] blocks over [months] months from the wallet (biometric first). */
    suspend fun buy(cfg: PaymentsConfig) {
        val umk = payments.umk() ?: return say(text("locked"), false)
        val units = units(cfg)
        busy = true
        notice = null
        try {
            payments.confirm(FSStrings.get(R.string.vault_buy_confirm_reason))
            val r = payments.spendForVault(FlagshipVault.keys(umk).vaultId, blocks, units)
            if (r == null) say(text("not-enough-vouchers"), false) else say(FSStrings.get(R.string.vault_space_added), true)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            say(text(code(t)), false)
        } finally {
            busy = false
        }
        load()
    }

    /** This month's included space for [plan] (Pro or Pro Max). */
    suspend fun claim(cfg: PaymentsConfig, plan: String?, includedKeys: List<VoucherKey>) {
        val umk = payments.umk() ?: return say(text("locked"), false)
        val username = payments.username() ?: return say(text("locked"), false)
        busy = true
        notice = null
        try {
            service.claimIncluded(umk, username, includedBlocks(cfg, plan).toInt(), includedKeys) { payments.redeemVaultIncluded(it) }
            say(FSStrings.get(R.string.vault_included_added), true)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            say(text(code(t)), false)
        } finally {
            busy = false
        }
        load()
    }

    private fun say(s: String, ok: Boolean) {
        notice = s
        noticeOk = ok
    }

    companion object {
        val BLOCK_CHOICES = listOf(1L, 2L, 4L, 10L, 20L, 40L)
        val MONTH_CHOICES = listOf(1, 3, 6, 12)

        fun includedBlocks(cfg: PaymentsConfig, plan: String?): Long = when (plan) {
            PaymentsConfig.PRO -> cfg.vault.includedPro
            PaymentsConfig.PRO_MAX -> cfg.vault.includedProMax
            else -> 0
        }

        fun code(t: Throwable): String = when (t) {
            is VaultError -> t.code
            is PaymentsHttpError -> t.code ?: "failed"
            is RelayUnavailableException -> "relay-waiting"
            else -> "failed"
        }

        /** The sentence for a vault refusal or a refused purchase. */
        fun text(code: String): String = when (code) {
            "locked" -> FSStrings.get(R.string.vault_locked)
            "not-enough-vouchers" -> FSStrings.get(R.string.vault_error_not_enough)
            "plan-paid-ahead" -> FSStrings.get(R.string.vault_error_paid_ahead)
            "vault-blocks" -> FSStrings.get(R.string.vault_error_too_many_blocks)
            "vault-not-found" -> FSStrings.get(R.string.vault_turn_on_first)
            "relay-waiting" -> FSStrings.get(R.string.vault_error_relay_waiting)
            "vault-off" -> FSStrings.get(R.string.vault_error_off)
            "vault-full" -> FSStrings.get(R.string.vault_error_full)
            "vault-read-only" -> FSStrings.get(R.string.vault_error_read_only)
            "vault-held" -> FSStrings.get(R.string.vault_error_held)
            "vault-taken" -> FSStrings.get(R.string.vault_error_taken)
            "no-included-space" -> FSStrings.get(R.string.vault_error_no_included)
            "already-issued" -> FSStrings.get(R.string.vault_error_already_issued)
            "voucher-key-exhausted" -> FSStrings.get(R.string.payments_error_key_exhausted)
            "rate-limited" -> FSStrings.get(R.string.vault_error_rate_limited)
            else -> FSStrings.get(R.string.vault_error_generic, code)
        }
    }
}
