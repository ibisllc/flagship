// The phone's wallet and its spending (docs/payments-privacy-and-rails.md "As built", owner decision 2026-11-17: the
// phones hold and spend the vouchers). Same rules as iOS PaymentsCenter and the webapp's lib/payments.js:
//
// - The wallet is sealed under a key from the UMK and synced like the call hours (VoucherWallets); a version conflict
//   opens the stored copy, merges and writes again.
// - Only an admin device with the UMK spends; another device shows the plan read only. Background work never prompts:
//   without the UMK a tick simply waits for the next unlock.
// - The trickle spends one voucher at a time at random moments ahead of need (VoucherWallets.trickleStep), and at once
//   when the plan is about to lapse; the overage rule buys one prepaid block when the month's bytes run low, within
//   the owner's cap. A spend carries no credential and no device id.
// - Choosing a paid plan that spends at once is a consent: the biometric prompt comes first.
// - Every spend goes through the private relays `.com` lists (OHTTP, docs/outbound-proxy.md "Failure handling"). Our
//   relay failing never lapses a plan: the spend the owner just asked for goes direct (marked), a trickle spend waits
//   and retries with a backoff until the plan would lapse within a day, and an overage block simply waits.

package com.flagshipserver.app.core.payments

import com.flagshipserver.app.api.PaymentsClient
import com.flagshipserver.app.api.PaymentsHttpError
import com.flagshipserver.app.api.VoiciDeviceSigner
import com.flagshipserver.app.core.ohttp.OhttpCommunity
import com.flagshipserver.app.core.ohttp.OhttpPrivacy
import com.flagshipserver.app.core.ohttp.OhttpPublicConfig
import com.flagshipserver.app.core.ohttp.PrivateSpendKind
import com.flagshipserver.app.core.ohttp.RelayUnavailableException
import com.flagshipserver.app.core.voici.VoiciJs
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.security.SecureRandom

/** What PaymentsCenter needs from the device. */
interface PaymentsKeyring {
    fun username(): String?
    fun umk(): ByteArray?
    fun device(): VoiciDeviceSigner?
    /** This device holds the account's admin root (only admin devices spend). */
    fun isAdmin(): Boolean
    /** The biometric before a spend the owner asked for. Throws when refused. */
    suspend fun confirm(reason: String)
}

/**
 * How the private relay has done for this account's spends: [failures] rounds in a row in which every relay failed
 * and a spend had to wait, when to try again, and whether the last spend went direct because the relay failed.
 */
data class RelayState(val failures: Int = 0, val retryAt: Long = 0, val lastSpendDirect: Boolean = false)

/** Device-local state: when the next unhurried spend is due, and the relay's record per account (never synced). */
interface PaymentsLocalStore {
    var nextSpendAt: Long
    fun relay(username: String): RelayState
    fun setRelay(username: String, state: RelayState)
    /** The voucher keys of the last payments config read (public data): a voucher link is checked against them offline. */
    fun voucherKeys(): List<VoucherKey> = emptyList()
    fun setVoucherKeys(keys: List<VoucherKey>) {}
    /** This device's sealed copy of the wallet (`{version, nonce, ct}` JSON), so a change made offline survives a restart. */
    fun sealedWallet(username: String): String? = null
    fun setSealedWallet(username: String, text: String?) {}
}

internal object VoucherKeysJson {
    fun encode(keys: List<VoucherKey>): String = JsonArray(keys.map { k ->
        JsonObject(linkedMapOf("keyId" to JsonPrimitive(k.keyId), "nHex" to JsonPrimitive(k.nHex), "eHex" to JsonPrimitive(k.eHex)))
    }).toString()

    fun decode(text: String?): List<VoucherKey> {
        if (text == null) return emptyList()
        return (VoiciJs.parseJson(text) as? JsonArray).orEmpty().mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            VoucherKey(VoiciJs.str(o["keyId"]) ?: return@mapNotNull null, VoiciJs.str(o["nHex"]) ?: return@mapNotNull null, VoiciJs.str(o["eHex"]) ?: return@mapNotNull null)
                .takeIf { Vouchers.rsa(it) != null }
        }
    }
}

class PrefsPaymentsLocalStore(context: android.content.Context) : PaymentsLocalStore {
    private val prefs = context.applicationContext.getSharedPreferences("flagship.payments", android.content.Context.MODE_PRIVATE)
    override var nextSpendAt: Long
        get() = prefs.getLong("nextSpendAt", 0)
        set(v) { prefs.edit().putLong("nextSpendAt", v).apply() }

    override fun relay(username: String) = RelayState(
        prefs.getInt("relayFailures.$username", 0),
        prefs.getLong("relayRetryAt.$username", 0),
        prefs.getBoolean("relayLastDirect.$username", false),
    )

    override fun setRelay(username: String, state: RelayState) {
        prefs.edit()
            .putInt("relayFailures.$username", state.failures)
            .putLong("relayRetryAt.$username", state.retryAt)
            .putBoolean("relayLastDirect.$username", state.lastSpendDirect)
            .apply()
    }

    override fun voucherKeys() = VoucherKeysJson.decode(prefs.getString("voucherKeys", null))
    override fun setVoucherKeys(keys: List<VoucherKey>) { prefs.edit().putString("voucherKeys", VoucherKeysJson.encode(keys)).apply() }
    override fun sealedWallet(username: String): String? = prefs.getString("wallet.$username", null)
    override fun setSealedWallet(username: String, text: String?) {
        prefs.edit().apply { if (text == null) remove("wallet.$username") else putString("wallet.$username", text) }.apply()
    }
}

class MemoryPaymentsLocalStore : PaymentsLocalStore {
    override var nextSpendAt: Long = 0
    private val relays = HashMap<String, RelayState>()
    override fun relay(username: String) = relays[username] ?: RelayState()
    override fun setRelay(username: String, state: RelayState) { relays[username] = state }
    private var keys: List<VoucherKey> = emptyList()
    private val wallets = HashMap<String, String>()
    override fun voucherKeys() = keys
    override fun setVoucherKeys(keys: List<VoucherKey>) { this.keys = keys }
    override fun sealedWallet(username: String) = wallets[username]
    override fun setSealedWallet(username: String, text: String?) { if (text == null) wallets.remove(username) else wallets[username] = text }
}

/** What opening a voucher link would do: ask before adding [plan]'s vouchers, or one refusal code. */
sealed interface VoucherLinkPreview {
    data class Ask(val plan: VoucherLinkPlan, val part: Int, val parts: Int) : VoucherLinkPreview
    /** damaged, newer, already, spent, invalid, unknown-key, full, not-admin, signed-out */
    data class Refused(val code: String) : VoucherLinkPreview
}

/** The privacy line under the plan, in the order the Plan screen picks it. */
sealed interface RelayPrivacyLine {
    /** The relay is failing and spends are waiting; the plan stays active meanwhile. */
    data object Waiting : RelayPrivacyLine
    /** The last spend went straight to `.com` because the relay failed (until the next relay success). */
    data object WentDirect : RelayPrivacyLine
    /** The first relay is a third party's. */
    data class ThirdParty(val operator: String) : RelayPrivacyLine
    /** The first relay is Flagship's own, for now. */
    data object Interim : RelayPrivacyLine
    /** No relay: `.com` sees the address. */
    data object None : RelayPrivacyLine

    companion object {
        fun of(s: PaymentsUi): RelayPrivacyLine {
            val first = s.ohttp.relays.firstOrNull()
            return when {
                first != null && s.relay.failures > 0 -> Waiting
                s.relay.lastSpendDirect -> WentDirect
                first == null -> None
                !first.interim -> ThirdParty(first.operator)
                else -> Interim
            }
        }
    }
}

data class PaymentsUi(
    val loaded: Boolean = false,
    val config: PaymentsConfig = PaymentsConfig.DEFAULT,
    val keys: List<VoucherKey> = emptyList(),
    val issuingKey: VoucherKey? = null,
    val testIssue: Boolean = false,
    /** The rails `.com` sells through, and the store product of each pack. */
    val rails: PaymentRails = PaymentRails(),
    val products: List<VoucherProduct> = emptyList(),
    /** The current plan at `.com` (null: Free) and when it is paid until. */
    val plan: String? = null,
    val paidUntil: Long = 0,
    val wallet: VoucherWallet? = null,
    val version: Long = 0,
    val isAdmin: Boolean = false,
    /** The wallet can be opened here (the UMK is available). */
    val canOpen: Boolean = false,
    /** The account's data this month (`.com` `/allowance`, read with the account read token: no server needed). */
    val usedBytes: Long? = null,
    val remainingBytes: Long? = null,
    val quotaBytes: Long? = null,
    val busy: Boolean = false,
    /** The last refusal code (PaymentsCopy turns it into a sentence). */
    val error: String? = null,
    /** The private relays spends go through (`ohttp` in the payments config). */
    val ohttp: OhttpPublicConfig = OhttpPublicConfig.EMPTY,
    val relay: RelayState = RelayState(),
    /** Flagship Vault's included-space keys while `.com` has the vault open; null while it is off (the apps hide it). */
    val vaultIncludedKeys: List<VoucherKey>? = null,
) {
    val vaultOpen: Boolean get() = vaultIncludedKeys != null
    val balance: Int get() = wallet?.balance ?: 0
    val chosenPlan: String? get() = wallet?.settings?.plan
    val canSpend: Boolean get() = isAdmin && canOpen && wallet != null
}

class PaymentsCenter(
    private val client: PaymentsClient,
    private val keyring: PaymentsKeyring,
    private val local: PaymentsLocalStore = MemoryPaymentsLocalStore(),
    private val now: () -> Long = System::currentTimeMillis,
    private val rand: () -> Double = { SecureRandom().nextDouble() },
    /** The control apex (no scheme, no port): relays on it or on Cloudflare are dropped. */
    private val controlApex: () -> String? = { runCatching { com.flagshipserver.app.core.Endpoints.controlHost.substringBefore(':') }.getOrNull() },
    /**
     * Community relays (docs/outbound-proxy.md "Community relays"): the CA keys this device checked against the
     * maintainer chain, and its pick seed. Null, or any failure: only the listed relays are used.
     */
    private val communityTrust: (suspend () -> Pair<List<String>, String?>)? = null,
) {
    private val mutex = Mutex()
    private val _state = MutableStateFlow(PaymentsUi())
    val state: StateFlow<PaymentsUi> = _state.asStateFlow()

    private fun user() = keyring.username()?.lowercase()?.takeIf { it.isNotEmpty() }
    /** Whose wallet `_state` holds (an account switch must not merge one account's vouchers into another's). */
    private var walletUser: String? = null

    /** Read the config, the plan, the month's bytes and the wallet. */
    suspend fun refresh() = mutex.withLock { refreshLocked() }

    private suspend fun withCommunity(c: OhttpPublicConfig): OhttpPublicConfig {
        val trust = communityTrust ?: return c
        if (c.community == null) return c
        val apex = controlApex() ?: return c
        val (caKeys, seed) = runCatching { trust() }.getOrNull() ?: return c
        return c.copy(communityRelays = OhttpCommunity.relayUrls(c, caKeys, seed, now(), apex))
    }

    private suspend fun refreshLocked() {
        val u = user() ?: return
        val cfgJson = runCatching { client.config() }.getOrNull()
        val cfg = PaymentsConfig.merge(cfgJson?.get("config"))
        val keys = (cfgJson?.get("keys") as? JsonArray).orEmpty().mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val k = VoucherKey(VoiciJs.str(o["keyId"]) ?: return@mapNotNull null, VoiciJs.str(o["nHex"]) ?: return@mapNotNull null, VoiciJs.str(o["eHex"]) ?: return@mapNotNull null)
            if (Vouchers.rsa(k) == null) null else k to ((o["issuing"] as? JsonPrimitive)?.contentOrNull != "false")
        }
        val ohttp = if (cfgJson != null) withCommunity(OhttpPrivacy.parsePublicConfig(cfgJson["ohttp"], controlApex())) else _state.value.ohttp
        // `.com` names the vault's included-space keys only while Flagship Vault is open (vaultRoutes.ts).
        val vaultKeys = if (cfgJson == null) _state.value.vaultIncludedKeys else (cfgJson["vault"] as? JsonObject)?.let { v ->
            (v["includedKeys"] as? JsonArray).orEmpty().mapNotNull { e ->
                val o = e as? JsonObject ?: return@mapNotNull null
                val k = VoucherKey(VoiciJs.str(o["keyId"]) ?: return@mapNotNull null, VoiciJs.str(o["nHex"]) ?: return@mapNotNull null, VoiciJs.str(o["eHex"]) ?: return@mapNotNull null)
                k.takeIf { Vouchers.rsa(it) != null }
            }
        }
        val plan = runCatching { client.plan(u) }.getOrNull()
        val allowance = client.allowance(u)
        val umk = keyring.umk()
        var wallet: VoucherWallet? = null
        var version = 0L
        if (keys.isNotEmpty()) local.setVoucherKeys(keys.map { it.first })
        val fetched = if (umk != null) runCatching { client.wallet(u) } else null
        // This device's copy: in memory, else the sealed one it kept (a change made offline before a restart).
        val (mine, mineVersion) = if (_state.value.wallet != null && walletUser == u) _state.value.wallet to _state.value.version
        else (umk?.let { localCopy(u, it) } ?: (null to 0L))
        var unsynced = false
        if (umk != null && fetched != null && fetched.isFailure) {
            // Offline: keep what this device has.
            wallet = mine
            version = mineVersion
        } else if (umk != null && fetched != null) {
            val blob = fetched.getOrNull()
            version = VoucherWallets.version(blob)
            // A stored wallet this device can't open is never replaced by an empty one (it would lose the vouchers).
            val remote = if (blob == null) VoucherWallets.empty(cfg.overage.defaultCapUnits) else VoucherWallets.open(VoucherWallets.deriveKey(umk), blob)
            wallet = remote
            // Merging is safe whatever the versions: vouchers are a set and a spent one stays spent.
            if (remote != null && mine != null) {
                wallet = VoucherWallets.merge(mine, remote)
                unsynced = wallet != VoucherWallets.normalize(remote)
            }
        }
        _state.update {
            it.copy(
                loaded = true,
                config = cfg,
                keys = keys.map { k -> k.first },
                issuingKey = keys.firstOrNull { k -> k.second }?.first,
                testIssue = (cfgJson?.get("testIssue") as? JsonPrimitive)?.contentOrNull == "true",
                rails = if (cfgJson == null) it.rails else PaymentRails.parse(cfgJson["rails"]),
                products = if (cfgJson == null && it.products.isNotEmpty()) it.products else VoucherProduct.parse(cfgJson?.get("products"), cfg),
                plan = if (plan != null) PaymentsConfig.planOfTier(plan.tier) else it.plan,
                paidUntil = plan?.paidUntil ?: it.paidUntil,
                wallet = wallet,
                version = maxOf(version, if (wallet != null) it.version else 0),
                isAdmin = keyring.isAdmin(),
                canOpen = umk != null,
                usedBytes = allowance?.usedBytes ?: it.usedBytes,
                remainingBytes = allowance?.remainingBytes ?: it.remainingBytes,
                quotaBytes = allowance?.quotaBytes ?: it.quotaBytes,
                ohttp = ohttp,
                relay = local.relay(u),
                vaultIncludedKeys = vaultKeys,
            )
        }
        walletUser = u
        persist()
        // Vouchers added here while offline (a voucher link) go up with the next write: make it now.
        if (unsynced && _state.value.canSpend) write { it }
    }

    private fun localCopy(u: String, umk: ByteArray): Pair<VoucherWallet, Long>? {
        val blob = VoiciJs.parseJson(local.sealedWallet(u) ?: return null) ?: return null
        val w = VoucherWallets.open(VoucherWallets.deriveKey(umk), blob) ?: return null
        return w to VoucherWallets.version(blob)
    }

    /** Keep this device's sealed copy of the wallet (only when the UMK is at hand). */
    private fun persist() {
        val u = user() ?: return
        val umk = keyring.umk() ?: return
        val w = _state.value.wallet ?: return
        val sealed = runCatching { VoucherWallets.seal(VoucherWallets.deriveKey(umk), maxOf(1, _state.value.version), w) }.getOrNull() ?: return
        local.setSealedWallet(u, sealed.toString())
    }

    /** Change the wallet and write it as the next version; on a conflict merge with the stored copy and try again. */
    private suspend fun write(change: (VoucherWallet) -> VoucherWallet): Boolean {
        val u = user() ?: return false
        val umk = keyring.umk() ?: return false
        val device = keyring.device() ?: return false
        val key = VoucherWallets.deriveKey(umk)
        var base = _state.value.wallet ?: return false
        var version = _state.value.version
        for (attempt in 0 until 3) {
            val next = change(base)
            try {
                client.putWallet(u, device, VoucherWallets.seal(key, version + 1, next))
                _state.update { it.copy(wallet = next, version = version + 1) }
                persist()
                return true
            } catch (e: PaymentsHttpError) {
                if (e.code != "version-conflict") return false
                val stored = e.body["wallet"]
                VoucherWallets.open(key, stored)?.let { remote -> base = VoucherWallets.merge(base, remote) }
                version = VoucherWallets.version(stored)
            } catch (_: Exception) {
                // Offline: keep the change here (and on disk); the next refresh or write carries it.
                _state.update { it.copy(wallet = next) }
                persist()
                return false
            }
        }
        return false
    }

    private fun settings() = _state.value.wallet?.settings

    /** The owner picks a plan (null: Free, which stops spending). A paid plan without the delay starts at once. */
    suspend fun choosePlan(plan: String?, delayStart: Boolean, reason: String): Boolean = mutex.withLock {
        val s = _state.value
        if (!s.canSpend || (plan != null && !PaymentsConfig.isPaidPlan(plan))) return false
        val t = now()
        val startAt = if (plan != null && delayStart) t + (rand() * s.config.activationDelayMaxHours * 3_600_000L).toLong() else 0L
        if (plan != null && !delayStart && wouldSpendNow(plan, t)) {
            try {
                keyring.confirm(reason)
            } catch (_: Exception) {
                return false
            }
        }
        val ok = write { w -> w.copy(settings = w.settings.copy(plan = plan, delayStart = delayStart, startAt = startAt, updatedAt = t)) }
        local.nextSpendAt = 0
        if (ok) tickLocked(interactive = plan != null && !delayStart)
        ok
    }

    private fun wouldSpendNow(plan: String, t: Long): Boolean {
        val s = _state.value
        val cfg = s.config
        val ahead = VoucherWallets.planAheadMs(cfg, plan, s.plan, s.paidUntil, t)
        return s.balance > 0 && ahead < cfg.lowWaterDays * PaymentsConfig.DAY_MS
    }

    suspend fun setAutoPay(on: Boolean): Boolean = mutex.withLock {
        if (!_state.value.canSpend) return false
        write { w -> w.copy(settings = w.settings.copy(autoPay = on, updatedAt = now())) }
    }

    suspend fun setOverageCap(units: Long): Boolean = mutex.withLock {
        val s = _state.value
        if (!s.canSpend || units < 0 || units > s.config.overage.maxCapUnits) return false
        write { w -> w.copy(settings = w.settings.copy(overageCapUnits = units, updatedAt = now())) }
    }

    /** One tick of the trickle and the overage rule (foreground, Plan screen open). Never prompts. */
    suspend fun tick() = mutex.withLock { tickLocked(interactive = false) }

    /** [interactive]: the owner just chose a plan that starts at once, so its spend may go direct if the relay fails. */
    private suspend fun tickLocked(interactive: Boolean) {
        val s = _state.value
        val w = s.wallet ?: return
        if (!s.canSpend) return
        val cfg = s.config
        val t = now()
        val plan = w.settings.plan
        if (plan != null) {
            val out = VoucherWallets.trickleStep(
                TrickleInput(
                    now = t,
                    enabled = w.settings.autoPay,
                    balance = w.balance.toLong(),
                    aheadMs = VoucherWallets.planAheadMs(cfg, plan, s.plan, s.paidUntil, t),
                    startAt = w.settings.startAt,
                    nextSpendAt = local.nextSpendAt,
                    unitMs = cfg.unitMs(plan),
                    lowWaterMs = cfg.lowWaterDays * PaymentsConfig.DAY_MS,
                    highWaterMs = cfg.highWaterDays * PaymentsConfig.DAY_MS,
                    maxPerRequest = cfg.maxPerRequest,
                ),
                rand(),
            )
            local.nextSpendAt = out.nextSpendAt
            if (out.spend > 0) spend(out.spend.toInt(), plan, retry = true, kind = if (interactive) PrivateSpendKind.INTERACTIVE else PrivateSpendKind.TRICKLE)
        }
        val after = _state.value
        val ww = after.wallet ?: return
        val period = VoucherWallets.overagePeriod(t)
        val active = after.plan != null && after.paidUntil + cfg.graceHours * 3_600_000L >= t
        val remaining = after.remainingBytes ?: return
        val buy = VoucherWallets.overageStep(
            OverageInput(
                paid = active,
                remainingBytes = remaining,
                buyBelowBytes = cfg.overage.buyBelowGb * GB,
                capUnits = ww.settings.overageCapUnits,
                spentUnits = if (ww.overagePeriod == period) ww.overageUnits else 0,
                blockUnits = cfg.overage.blockUnits,
                balance = ww.balance.toLong(),
            ),
        )
        if (buy) spend(cfg.overage.blockUnits.toInt(), OVERAGE, retry = true, kind = PrivateSpendKind.OVERAGE)
    }

    /** Spend [n] vouchers for [what] ("pro", "pro-max" or "overage"). */
    private suspend fun spend(n: Int, what: String, retry: Boolean, kind: PrivateSpendKind) {
        val u = user() ?: return
        val w = _state.value.wallet ?: return
        val t0 = now()
        val s0 = _state.value
        val lapseInMs = OhttpPrivacy.planLapseInMs(if (s0.plan != null) s0.paidUntil else 0, s0.config.graceHours * 3_600_000L, t0)
        val mayGoDirect = OhttpPrivacy.spendMayGoDirect(kind, lapseInMs)
        val relayState = local.relay(u)
        // Backing off after the relay failed: don't knock again before the retry time unless this spend may go direct.
        if (kind != PrivateSpendKind.INTERACTIVE && t0 < relayState.retryAt && !mayGoDirect) {
            if (kind == PrivateSpendKind.TRICKLE) local.nextSpendAt = relayState.retryAt
            return
        }
        val vouchers = VoucherWallets.take(w, n)
        if (vouchers.size < n && what == OVERAGE) return
        if (vouchers.isEmpty()) return
        val body = JsonObject(
            mapOf(
                "v" to JsonPrimitive(1),
                "username" to JsonPrimitive(u),
                "for" to JsonPrimitive(what),
                "vouchers" to JsonArray(vouchers.map { it.toJson() }),
            ),
        )
        _state.update { it.copy(busy = true, error = null) }
        try {
            val sent = client.redeemPrivately(body, s0.ohttp) { mayGoDirect }
            val r = sent.answer
            noteRelay(u) { cur ->
                when {
                    sent.path == "ohttp" -> RelayState()
                    sent.fallbackReason != null && sent.fallbackReason != "unconfigured" -> cur.copy(lastSpendDirect = true)
                    else -> cur.copy(lastSpendDirect = false)
                }
            }
            val t = now()
            val period = VoucherWallets.overagePeriod(t)
            write { cur ->
                val spent = VoucherWallets.markSpent(cur, vouchers.map { it.nullifier })
                if (what == OVERAGE) {
                    val units = (if (spent.overagePeriod == period) spent.overageUnits else 0) + vouchers.size
                    spent.copy(overagePeriod = period, overageUnits = units)
                } else spent
            }
            val paidUntil = (r["paidUntil"] as? JsonPrimitive)?.longOrNull
            val topUp = (r["topUpBytes"] as? JsonPrimitive)?.longOrNull
            _state.update {
                it.copy(
                    plan = if (what != OVERAGE && paidUntil != null) what else it.plan,
                    paidUntil = paidUntil ?: it.paidUntil,
                    remainingBytes = if (topUp != null) (it.remainingBytes ?: 0) + _state.value.config.overage.blockGb * GB else it.remainingBytes,
                )
            }
        } catch (e: PaymentsHttpError) {
            if (e.via == "ohttp") noteRelay(u) { RelayState() }
            when (e.code) {
                "voucher-spent" -> {
                    val listed = (e.body["spent"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                    write { VoucherWallets.markSpent(it, listed) }
                    if (retry && listed.isNotEmpty()) return spend(n, what, retry = false, kind = kind)
                }
                "bad-voucher" -> {
                    (e.body["nullifier"] as? JsonPrimitive)?.contentOrNull?.let { nf -> write { VoucherWallets.markSpent(it, listOf(nf)) } }
                }
                "plan-paid-ahead" -> Unit
                else -> _state.update { it.copy(error = e.code ?: "unavailable") }
            }
        } catch (e: RelayUnavailableException) {
            // Nothing was spent: the vouchers stay in the wallet and the plan stays as it is. With no relay set up
            // there is nothing to back off from; a failing relay is tried again after the backoff.
            if (e.reason != "unconfigured") {
                val next = noteRelay(u) { cur ->
                    val failures = cur.failures + 1
                    cur.copy(failures = failures, retryAt = now() + OhttpPrivacy.relayRetryAfterMs(failures))
                }
                if (kind == PrivateSpendKind.TRICKLE) local.nextSpendAt = next.retryAt
            }
        } catch (_: Exception) {
            _state.update { it.copy(error = "unavailable") }
        } finally {
            _state.update { it.copy(busy = false) }
        }
    }

    private fun noteRelay(username: String, change: (RelayState) -> RelayState): RelayState {
        val next = change(local.relay(username))
        local.setRelay(username, next)
        _state.update { it.copy(relay = next) }
        return next
    }

    /** The served key [keyId] (issuing or only accepting), or null. */
    fun key(keyId: String): VoucherKey? = _state.value.keys.firstOrNull { it.keyId == keyId }

    /**
     * Bought vouchers into the wallet through the normal save path (compare-and-set, a conflict merges). True only when
     * `.com` holds the new version: the caller finishes the store purchase only then. Adding the same vouchers twice is
     * harmless (the wallet is a set, and a spent one stays spent).
     */
    suspend fun addPaidVouchers(fresh: List<Voucher>): Boolean = mutex.withLock {
        if (!_state.value.canSpend) return false
        write { VoucherWallets.add(it, fresh) }
    }

    /**
     * Pay something `.com` sells outside the plan (a name change) with exactly [n] vouchers: [pay] gets them as wire
     * objects, and they are marked spent once it returns. A refusal is rethrown after the wallet learns from it
     * (`voucher-spent` drops the listed ones, `bad-voucher` the named one); any other failure leaves the wallet as it
     * was, since `.com` puts the vouchers back when the thing they paid for fails. Null when the wallet can't pay.
     */
    suspend fun <T> spendExactly(n: Int, pay: suspend (List<JsonObject>) -> T): T? = mutex.withLock {
        if (!_state.value.canSpend) return null
        val w = _state.value.wallet ?: return null
        val vouchers = VoucherWallets.take(w, n)
        if (n <= 0 || vouchers.size < n) return null
        val out = try {
            pay(vouchers.map { it.toJson() })
        } catch (e: PaymentsHttpError) {
            when (e.code) {
                "voucher-spent" -> {
                    val listed = (e.body["spent"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                    if (listed.isNotEmpty()) write { VoucherWallets.markSpent(it, listed) }
                }
                "bad-voucher" -> (e.body["nullifier"] as? JsonPrimitive)?.contentOrNull?.let { nf -> write { VoucherWallets.markSpent(it, listOf(nf)) } }
            }
            throw e
        }
        write { VoucherWallets.markSpent(it, vouchers.map { v -> v.nullifier }) }
        out
    }

    /** The account key (null when locked), for the vault's ids; and the account's name. */
    fun umk(): ByteArray? = keyring.umk()
    fun username(): String? = user()

    /** Asks for the biometric before a spend the owner starts (the vault's blocks). */
    suspend fun confirm(reason: String) = keyring.confirm(reason)

    /**
     * Flagship Vault space (docs/plans-and-backup-offer.md §10.4): [units] vouchers for [blocks] 50 GB blocks of the vault
     * [vaultId], through the private relay, naming only the vault. Null when the wallet can't pay that many; refusals
     * are [PaymentsHttpError] after the wallet learned from them.
     */
    suspend fun spendForVault(vaultId: String, blocks: Long, units: Int): JsonObject? = spendExactly(units) { vouchers ->
        val body = JsonObject(
            linkedMapOf(
                "v" to JsonPrimitive(1),
                "vault" to JsonPrimitive(vaultId),
                "for" to JsonPrimitive("vault"),
                "blocks" to JsonPrimitive(blocks),
                "vouchers" to JsonArray(vouchers),
            ),
        )
        client.redeemPrivately(body, _state.value.ohttp) { OhttpPrivacy.spendMayGoDirect(PrivateSpendKind.OVERAGE, null) }.answer
    }

    /** This month's included vault tokens, redeemed through the private relay like a spend (they never touch the wallet). */
    suspend fun redeemVaultIncluded(body: JsonObject): JsonObject =
        client.redeemPrivately(body, _state.value.ohttp) { OhttpPrivacy.spendMayGoDirect(PrivateSpendKind.OVERAGE, null) }.answer

    /**
     * A voucher link opened on this phone (docs/anonymous-vouchers.md "Voucher links"): parsed and checked here alone,
     * against the voucher keys this phone holds, with no network call. Only an admin device with the account key adds.
     */
    fun previewLink(raw: String): VoucherLinkPreview {
        val u = user() ?: return VoucherLinkPreview.Refused("signed-out")
        val parsed = VoucherLink.parse(raw)
        if (parsed is VoucherLinkParse.Failed) return VoucherLinkPreview.Refused(if (parsed.code == "not-a-link") "damaged" else parsed.code)
        parsed as VoucherLinkParse.Ok
        if (!keyring.isAdmin()) return VoucherLinkPreview.Refused("not-admin")
        val umk = keyring.umk() ?: return VoucherLinkPreview.Refused("signed-out")
        val s = _state.value
        val wallet = (if (walletUser == u) s.wallet else null) ?: localCopy(u, umk)?.first ?: VoucherWallets.empty(s.config.overage.defaultCapUnits)
        val keys = (s.keys + local.voucherKeys()).distinctBy { it.keyId }
        val plan = VoucherLink.plan(wallet, parsed.vouchers, keys)
        return if (plan.outcome == "add") VoucherLinkPreview.Ask(plan, parsed.part, parsed.parts) else VoucherLinkPreview.Refused(plan.outcome)
    }

    /**
     * Adds a previewed link's vouchers: kept on this phone at once (sealed), synced through `.com` now or, offline, with
     * the next refresh. True once they are in this phone's wallet. Adding the same link again adds nothing.
     */
    suspend fun addFromLink(plan: VoucherLinkPlan): Boolean = mutex.withLock {
        val u = user() ?: return false
        val umk = keyring.umk() ?: return false
        if (!keyring.isAdmin() || keyring.device() == null || plan.add.isEmpty()) return false
        if (_state.value.wallet == null || walletUser != u) {
            val (w, v) = localCopy(u, umk) ?: (VoucherWallets.empty(_state.value.config.overage.defaultCapUnits) to 0L)
            _state.update { it.copy(wallet = w, version = v, isAdmin = true, canOpen = true) }
            walletUser = u
        }
        write { VoucherWallets.add(it, plan.add) }
        val have = _state.value.wallet?.vouchers.orEmpty().mapTo(HashSet()) { it.nullifier }
        plan.add.all { it.nullifier in have }
    }

    /** The gym's free test vouchers (only when `.com` says testIssue): 30 blinded, signed, unblinded, synced. */
    suspend fun addTestVouchers(count: Int = 30): Boolean = mutex.withLock {
        val s = _state.value
        val key = s.issuingKey ?: return false
        if (!s.testIssue || !s.canSpend) return false
        _state.update { it.copy(busy = true, error = null) }
        try {
            val reqs = (0 until count).map { Vouchers.request(key) }
            val sigs = client.testIssue(key.keyId, reqs.map { it.second })
            if (sigs.size != reqs.size) return false
            val fresh = reqs.mapIndexed { i, r -> Vouchers.finalize(key, r.first, sigs[i]) }
            write { VoucherWallets.add(it, fresh) }
        } catch (e: PaymentsHttpError) {
            _state.update { it.copy(error = e.code ?: "unavailable") }
            false
        } catch (_: Exception) {
            _state.update { it.copy(error = "unavailable") }
            false
        } finally {
            _state.update { it.copy(busy = false) }
        }
    }

    companion object {
        const val OVERAGE = "overage"
        const val GB = 1024L * 1024 * 1024
        @Volatile var shared: PaymentsCenter? = null
    }
}
