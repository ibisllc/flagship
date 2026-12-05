// Settings → Plan and payments (docs/payments-privacy-and-rails.md §6 and "As built"), the Android port in spirit of
// iOS PlanScreen: the plan and time left, the account's data usage this month (from `.com`, so it shows with no
// server paired), the prepaid balance in round amounts, the plan choice with the optional
// random start, automatic paying, the monthly limit for extra traffic, and the Google Play shop (§11: packs at Play's
// price, admin devices only). Never a code field, a scan, a file import or a web-shop link for vouchers.

package com.flagshipserver.app.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Remove
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.AppListScope
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.core.payments.PaymentsCenter
import com.flagshipserver.app.core.payments.PaymentsConfig
import com.flagshipserver.app.core.payments.PaymentsUi
import com.flagshipserver.app.core.payments.PlanFormat
import com.flagshipserver.app.core.payments.RelayPrivacyLine
import com.flagshipserver.app.core.payments.ShopNotice
import com.flagshipserver.app.core.payments.ShopUi
import com.flagshipserver.app.core.payments.VoucherShop
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.Switch
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.SeparateListsWarningViewModel
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

/** The refusal sentence for a `.com` code (the codes are protocol, the sentences i18n). */
object PaymentsCopy {
    fun error(code: String): String = when (code) {
        "overage-needs-plan" -> FSStrings.get(R.string.payments_error_overage_needs_plan)
        "no-key", "issue-off", "rail-off" -> FSStrings.get(R.string.payments_error_not_available)
        "unavailable" -> FSStrings.get(R.string.payments_error_unavailable)
        "voucher-key-exhausted" -> FSStrings.get(R.string.payments_error_key_exhausted)
        "quote-changed" -> FSStrings.get(R.string.payments_error_quote_changed)
        "over-spending-cap" -> FSStrings.get(R.string.payments_error_over_cap)
        "conversion-needs-account" -> FSStrings.get(R.string.payments_error_conversion)
        "op-mismatch", "spend-busy" -> FSStrings.get(R.string.payments_error_busy)
        "rights-policy-unavailable", "rights-issuer-unavailable", "rights-unknown" -> FSStrings.get(R.string.rights_unknown)
        "rights-update" -> FSStrings.get(R.string.rights_update)
        else -> FSStrings.get(R.string.payments_error_generic)
    }

    /** The line under the plan saying who can see the phone's address when it pays. */
    fun privacy(line: RelayPrivacyLine): String = when (line) {
        RelayPrivacyLine.Waiting -> FSStrings.get(R.string.payments_privacy_relay_waiting)
        RelayPrivacyLine.WentDirect -> FSStrings.get(R.string.payments_privacy_relay_went_direct)
        is RelayPrivacyLine.ThirdParty -> FSStrings.get(R.string.payments_privacy_relay_third_party, line.operator)
        RelayPrivacyLine.Interim -> FSStrings.get(R.string.payments_privacy_relay_interim)
        RelayPrivacyLine.None -> FSStrings.get(R.string.payments_privacy_no_relay)
    }

    /** The sentence for the shop's last step. */
    fun shop(n: ShopNotice, cfg: PaymentsConfig): String = when (n.kind) {
        ShopNotice.Kind.ADDED -> FSStrings.get(R.string.payments_shop_added, PlanFormat.usd(n.units, cfg))
        ShopNotice.Kind.PENDING -> FSStrings.get(R.string.payments_shop_pending)
        ShopNotice.Kind.RETRY -> FSStrings.get(R.string.payments_shop_retry)
        ShopNotice.Kind.REFUNDED -> FSStrings.get(R.string.payments_shop_refunded)
        ShopNotice.Kind.CAP -> FSStrings.get(R.string.payments_shop_cap, PlanFormat.usd(VoucherShop.CAP_UNITS, cfg))
        ShopNotice.Kind.PLAY_FAILED -> FSStrings.get(R.string.payments_shop_play_failed)
        ShopNotice.Kind.REFUSED -> when (n.code) {
            "payment-used" -> FSStrings.get(R.string.payments_shop_used)
            "payment-invalid" -> FSStrings.get(R.string.payments_shop_invalid)
            "payment-unpaid", "rail-unreachable" -> FSStrings.get(R.string.payments_shop_retry)
            "payment-refunded" -> FSStrings.get(R.string.payments_shop_refunded)
            else -> this.error(n.code ?: "")
        }
    }

    /** "The price changed: … Pay this instead?" with the new price in the shop's words. */
    fun priceChanged(c: PaymentsCenter.PriceChange, cfg: PaymentsConfig): String {
        val price = if (c.what == PaymentsCenter.OVERAGE) FSStrings.get(R.string.payments_price_block, PlanFormat.usd(c.blockUnits ?: cfg.overage.blockUnits, cfg), c.blockGb ?: cfg.overage.blockGb)
        else FSStrings.get(R.string.payments_price_month, PlanFormat.usd(Math.round((cfg.monthDays * PaymentsConfig.DAY_MS).toDouble() / maxOf(1L, c.unitMs ?: 1L)), cfg))
        return FSStrings.get(R.string.payments_price_changed, price)
    }

    fun planName(plan: String?): String = when (plan) {
        PaymentsConfig.PRO -> FSStrings.get(R.string.payments_plan_pro)
        PaymentsConfig.PRO_MAX -> FSStrings.get(R.string.payments_plan_pro_max)
        else -> FSStrings.get(R.string.payments_plan_free)
    }
}

@Composable
fun PlanScreen(nav: NavController) {
    val client = LocalScreensClient.current
    val appState = LocalAppState.current
    val lists = remember {
        SeparateListsWarningViewModel(client, serverName = { fqdn ->
            appState.pods.value.firstOrNull { it.fqdn.equals(fqdn, ignoreCase = true) }?.name?.takeIf { it.isNotBlank() }
                ?: AppListScope.firstLabel(fqdn)
        })
    }
    val listsWarning by lists.warning.collectAsState()
    LaunchedEffect(Unit) { lists.load() }
    val center = PaymentsCenter.shared
    if (center == null) {
        FSScreen(title = stringResource(R.string.payments_title), onBack = { nav.popBackStack() }) {
            SeparateListsCard(listsWarning)
            Text(stringResource(R.string.payments_error_not_available), modifier = Modifier.testTag("plan-unavailable"))
        }
        return
    }
    val s by center.state.collectAsState()
    val shop = VoucherShop.shared
    val shopUi by (shop?.state ?: remember { kotlinx.coroutines.flow.MutableStateFlow(ShopUi()) }).collectAsState()
    LaunchedEffect(Unit) {
        center.refresh()
        center.tick()
        shop?.load()
    }
    FSScreen(
        title = stringResource(R.string.payments_title),
        titleTag = "plan-title",
        onBack = { nav.popBackStack() },
    ) {
        SeparateListsCard(listsWarning)
        PlanBody(center, s, shop, shopUi)
    }
}

/** Before Pro ends while apps keep a separate access list on each server (only a reachable server can say). */
@Composable
private fun SeparateListsCard(line: String?) {
    if (line == null) return
    FSCard(modifier = Modifier.testTag("plan-separate-lists-warning")) {
        Text(line, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The account's data this month, counted by `.com` for the whole account (0 MB when nothing was sent). */
@Composable
private fun DataUsageGroup(s: PaymentsUi) {
    val used = s.usedBytes
    val quota = s.quotaBytes
    if (!s.loaded && (used == null || quota == null)) return
    FSGroup(header = stringResource(R.string.payments_usage_title)) {
        if (used == null || quota == null) {
            FSRow(
                title = stringResource(R.string.payments_usage_unavailable),
                modifier = Modifier.testTag("plan-usage-unavailable"),
            )
        } else {
            FSRow(
                title = fsString(R.string.payments_usage_line, dataAmount(used), dataAmount(quota)),
                subtitle = stringResource(R.string.payments_usage_note),
                modifier = Modifier.testTag("plan-usage"),
            )
            LinearProgressIndicator(
                progress = { if (quota > 0) (used.toFloat() / quota).coerceIn(0f, 1f) else 0f },
                modifier = Modifier.fillMaxWidth().padding(horizontal = FS.space.s4, vertical = FS.space.s2),
            )
        }
    }
}

@Composable
private fun dataAmount(bytes: Long): String {
    val a = PlanFormat.dataAmount(bytes)
    return fsString(if (a.gb) R.string.payments_usage_gb else R.string.payments_usage_mb, a.number)
}

@Composable
private fun PlanBody(center: PaymentsCenter, s: PaymentsUi, shop: VoucherShop?, shopUi: ShopUi) {
    val scope = rememberCoroutineScope()
    val now = System.currentTimeMillis()
    val cfg = s.config
    var delay by remember(s.wallet?.settings?.delayStart) { mutableStateOf(s.wallet?.settings?.delayStart ?: false) }
    val editable = s.canSpend && !s.busy

    // Current plan and time left, from the signed rights when this phone reads them.
    val rightsStatus = s.rightsStatus(now)
    FSCard(modifier = Modifier.testTag("plan-current")) {
        val stateLine = rightsStatus?.let { RightsText.stateLine(it) }
        Text(if (stateLine != null) "—" else PaymentsCopy.planName(s.plan), style = MaterialTheme.typography.titleLarge)
        val line = when {
            stateLine != null -> stateLine
            rightsStatus?.inGrace(now) == true -> RightsText.paidLine(rightsStatus, now) ?: stringResource(R.string.payments_in_grace)
            s.plan == null -> stringResource(R.string.payments_current_free)
            PlanFormat.inGrace(s.paidUntil, now, cfg) -> stringResource(R.string.payments_in_grace)
            else -> {
                val days = PlanFormat.daysLeft(s.paidUntil, now)
                FSStrings.plural(R.plurals.payments_days_left, days, days, DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(s.paidUntil)))
            }
        }
        Text(line, style = MaterialTheme.typography.bodyMedium, color = FS.colors.textMuted, modifier = Modifier.testTag("plan-time-left"))
        rightsStatus?.document?.let { d ->
            Column(Modifier.padding(top = FS.space.s2).testTag("plan-rights")) {
                RightsText.ACCOUNT_ORDER.filter { it in d.rights }.forEach { id ->
                    Text(RightsText.line(id, d.rights[id], cfg.vault.blockGb), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        val privacy = RelayPrivacyLine.of(s)
        Text(
            PaymentsCopy.privacy(privacy),
            style = MaterialTheme.typography.bodySmall,
            color = if (privacy == RelayPrivacyLine.Waiting || privacy == RelayPrivacyLine.WentDirect) FS.colors.warning else FS.colors.textMuted,
            modifier = Modifier.padding(top = FS.space.s2).testTag("plan-privacy"),
        )
    }

    rightsStatus?.pendingChange(now)?.let { p ->
        val (title, lines) = RightsText.reduction(p, cfg.vault.blockGb)
        FSCard(modifier = Modifier.testTag("plan-rights-reduction")) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted) }
        }
    }

    s.priceChange?.let { c ->
        FSCard(modifier = Modifier.testTag("plan-price-changed")) {
            Text(PaymentsCopy.priceChanged(c, cfg), style = MaterialTheme.typography.bodyMedium)
            if (s.canSpend) {
                androidx.compose.material3.TextButton(
                    onClick = {
                        scope.launch {
                            if (runCatching { center.confirm(FSStrings.get(R.string.payments_accept_price_reason)) }.isSuccess) center.acceptPriceChange()
                        }
                    },
                    enabled = !s.busy,
                    modifier = Modifier.testTag("plan-accept-price"),
                ) { Text(stringResource(R.string.payments_accept_price)) }
            }
        }
    }

    DataUsageGroup(s)

    // Balance, as round amounts.
    FSGroup(header = stringResource(R.string.payments_balance_title)) {
        when {
            !s.canOpen -> FSRow(title = stringResource(R.string.payments_locked), modifier = Modifier.testTag("plan-balance-locked"))
            s.balance == 0 -> FSRow(title = stringResource(R.string.payments_balance_empty), modifier = Modifier.testTag("plan-balance"))
            else -> {
                val plan = s.chosenPlan ?: s.plan ?: PaymentsConfig.PRO
                val months = PlanFormat.months(s.balance, plan, cfg).toInt()
                FSRow(
                    title = PlanFormat.usd(s.balance.toLong(), cfg),
                    subtitle = FSStrings.plural(R.plurals.payments_balance_months, months, months, PaymentsCopy.planName(plan)),
                    modifier = Modifier.testTag("plan-balance"),
                )
            }
        }
    }

    // Choose the plan.
    FSGroup(header = stringResource(R.string.payments_choose_title)) {
        val chosen = s.chosenPlan
        val options = listOf<String?>(null, PaymentsConfig.PRO, PaymentsConfig.PRO_MAX)
        options.forEachIndexed { i, p ->
            if (i > 0) FSDivider(0.dp)
            // A plan card's rights from the public policy (never hard-coded): data, live sync, cluster backup, domains.
            val card = s.rightsPolicy?.get(p ?: "free")?.let { r ->
                listOf("egress.monthly-bytes", "sync.apps", "cluster-backup.servers", "custom-domains.count").filter { it in r }
                    .joinToString(" · ") { RightsText.line(it, r[it]) }
            }?.takeIf { it.isNotEmpty() }
            val price = p?.let { fsString(R.string.payments_price_month, PlanFormat.usd(cfg.plan(it).unitsPerMonth, cfg)) }
            val subtitle = when {
                card != null -> listOfNotNull(price, card).joinToString(" · ")
                p == null -> stringResource(R.string.payments_plan_free_note)
                else -> fsString(R.string.payments_plan_price, PlanFormat.usd(cfg.plan(p).unitsPerMonth, cfg), cfg.plan(p).includedGb)
            }
            FSRow(
                title = PaymentsCopy.planName(p),
                subtitle = subtitle,
                enabled = editable,
                modifier = Modifier
                    .selectable(selected = chosen == p, enabled = editable, onClick = {
                        scope.launch { center.choosePlan(p, delay, FSStrings.get(R.string.payments_confirm_reason)) }
                    })
                    .testTag("plan-choose-${p ?: "free"}"),
                trailing = { RadioButton(selected = chosen == p, onClick = null, enabled = editable) },
            )
        }
        FSDivider(0.dp)
        FSRow(
            title = fsString(R.string.payments_delay_start, cfg.activationDelayMaxHours),
            subtitle = stringResource(R.string.payments_delay_note),
            enabled = editable,
            trailing = { Switch(checked = delay, onCheckedChange = { delay = it }, enabled = editable, modifier = Modifier.testTag("plan-delay-start")) },
        )
        FSDivider(0.dp)
        FSRow(
            title = stringResource(R.string.payments_autopay),
            subtitle = stringResource(R.string.payments_autopay_note),
            enabled = editable,
            trailing = {
                Switch(
                    checked = s.wallet?.settings?.autoPay ?: true,
                    onCheckedChange = { on -> scope.launch { center.setAutoPay(on) } },
                    enabled = editable,
                    modifier = Modifier.testTag("plan-autopay"),
                )
            },
        )
    }

    // Extra traffic: prepaid blocks within a monthly limit, then slowed.
    FSGroup(header = stringResource(R.string.payments_overage_title)) {
        val cap = s.wallet?.settings?.overageCapUnits ?: cfg.overage.defaultCapUnits
        val opts = PlanFormat.capOptions(cfg)
        val idx = opts.indexOf(cap).coerceAtLeast(0)
        FSRow(
            title = stringResource(R.string.payments_overage_cap),
            subtitle = if (cap == 0L) stringResource(R.string.payments_overage_cap_off)
            else fsString(R.string.payments_overage_cap_value, PlanFormat.usd(cap, cfg), PlanFormat.capGb(cap, cfg)),
            enabled = editable,
            modifier = Modifier.testTag("plan-overage-cap"),
            trailing = {
                androidx.compose.foundation.layout.Row {
                    androidx.compose.material3.TextButton(
                        onClick = { scope.launch { center.setOverageCap(opts[idx - 1]) } },
                        enabled = editable && idx > 0,
                        modifier = Modifier.testTag("plan-overage-less"),
                    ) { androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Outlined.Remove, contentDescription = stringResource(R.string.payments_overage_less)) }
                    androidx.compose.material3.TextButton(
                        onClick = { scope.launch { center.setOverageCap(opts[idx + 1]) } },
                        enabled = editable && idx < opts.size - 1,
                        modifier = Modifier.testTag("plan-overage-more"),
                    ) { androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Outlined.Add, contentDescription = stringResource(R.string.payments_overage_more)) }
                }
            },
        )
        FSDivider(0.dp)
        FSRow(
            title = fsString(R.string.payments_overage_this_month, PlanFormat.usd(PlanFormat.overageThisMonth(s.wallet, now), cfg)),
            subtitle = fsString(R.string.payments_overage_note, cfg.overage.blockGb, PlanFormat.usd(cfg.overage.blockUnits, cfg)),
        )
    }

    if (s.vaultOpen) VaultPlanGroup(center, s)

    // The shop: Google Play packs, on an admin device only (like every spend control).
    if (s.canSpend) {
        FSGroup(header = stringResource(R.string.payments_buy_title)) {
            if (shop != null && shopUi.available) {
                shopUi.products.forEachIndexed { i, p ->
                    if (i > 0) FSDivider(0.dp)
                    FSRow(
                        title = fsString(R.string.payments_pack_add, PlanFormat.usd(p.units, cfg)),
                        subtitle = p.price,
                        enabled = !shopUi.working && !s.busy,
                        onClick = { scope.launch { shop.buy(p) } },
                        modifier = Modifier.testTag("plan-pack-${p.units}"),
                    )
                }
            } else {
                FSRow(title = stringResource(R.string.payments_shop_unavailable), enabled = false, modifier = Modifier.testTag("plan-shop-unavailable"))
            }
        }
        if (shopUi.working) {
            Text(stringResource(R.string.payments_shop_working), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted, modifier = Modifier.padding(horizontal = FS.space.s4).testTag("plan-shop-working"))
        }
        shopUi.notice?.let { n ->
            val ok = n.kind == ShopNotice.Kind.ADDED || n.kind == ShopNotice.Kind.PENDING
            Text(
                PaymentsCopy.shop(n, cfg),
                style = MaterialTheme.typography.bodyMedium,
                color = if (ok) FS.colors.textMuted else MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = FS.space.s4).testTag("plan-shop-notice"),
            )
        }
        if (shopUi.available) {
            Text(stringResource(R.string.payments_buy_note_play), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted, modifier = Modifier.padding(horizontal = FS.space.s4))
        }
    }

    if (s.testIssue && s.canSpend) {
        FSSecondaryButton(
            label = stringResource(R.string.payments_test_add),
            onClick = { scope.launch { center.addTestVouchers() } },
            enabled = !s.busy,
            modifier = Modifier.testTag("plan-test-add"),
        )
    }
    if (!s.isAdmin) {
        Text(stringResource(R.string.payments_read_only), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted, modifier = Modifier.testTag("plan-read-only"))
    }
    s.error?.let { Text(PaymentsCopy.error(it), color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("plan-error")) }
}

/** Flagship Vault on the Plan page (only while `.com` has it open): its space, the plan's included space, more blocks. */
@Composable
private fun VaultPlanGroup(center: PaymentsCenter, s: PaymentsUi) {
    val service = com.flagshipserver.app.core.vault.VaultService.shared ?: return
    val scope = rememberCoroutineScope()
    val vm = remember(center, service) {
        com.flagshipserver.app.viewmodels.VaultPlanViewModel(
            service,
            object : com.flagshipserver.app.viewmodels.VaultPayments {
                override fun umk() = center.vaultSeed()
                override fun username() = center.username()
                override suspend fun confirm(reason: String) = center.confirm(reason)
                override suspend fun spendForVault(vaultId: String, blocks: Long, units: Int) = center.spendForVault(vaultId, blocks, units)
                override suspend fun redeemVaultIncluded(body: kotlinx.serialization.json.JsonObject) = center.redeemVaultIncluded(body)
            },
        )
    }
    LaunchedEffect(vm, s.canOpen) { vm.load() }
    val cfg = s.config
    val now = System.currentTimeMillis()
    val editable = s.canSpend && !s.busy && !vm.busy
    FSGroup(header = stringResource(R.string.vault_title), modifier = Modifier.testTag("plan-vault")) {
        val v = vm.view
        when {
            vm.loadError == "vault-not-found" -> FSRow(title = stringResource(R.string.vault_turn_on_first), modifier = Modifier.testTag("plan-vault-none"))
            vm.loadError == "locked" -> FSRow(title = stringResource(R.string.vault_locked), modifier = Modifier.testTag("plan-vault-locked"))
            vm.loadError != null || v == null -> FSRow(title = stringResource(R.string.vault_unavailable), modifier = Modifier.testTag("plan-vault-unavailable"))
            else -> {
                val lines = com.flagshipserver.app.core.VaultText.planLines(v, cfg.vault.blockGb, now)
                FSRow(title = lines.first(), subtitle = lines.drop(1).joinToString("\n").ifEmpty { null }, modifier = Modifier.testTag("plan-vault-status"))
                val included = com.flagshipserver.app.viewmodels.VaultPlanViewModel.includedBlocks(cfg, s.plan)
                if (included > 0) {
                    FSDivider(0.dp)
                    if (v.includedUntil > now) {
                        FSRow(title = stringResource(R.string.vault_included_in_place), modifier = Modifier.testTag("plan-vault-included"))
                    } else {
                        FSRow(
                            title = fsString(R.string.vault_claim_included, included * cfg.vault.blockGb),
                            subtitle = fsString(R.string.vault_claim_included_note, PaymentsCopy.planName(s.plan), included * cfg.vault.blockGb),
                            enabled = editable,
                            onClick = { scope.launch { vm.claim(cfg, s.plan, s.vaultIncludedKeys.orEmpty()) } },
                            modifier = Modifier.testTag("plan-vault-claim"),
                        )
                    }
                }
                FSDivider(0.dp)
                val bi = com.flagshipserver.app.viewmodels.VaultPlanViewModel.BLOCK_CHOICES.indexOf(vm.blocks).let { if (it < 0) 0 else it }
                val mi = com.flagshipserver.app.viewmodels.VaultPlanViewModel.MONTH_CHOICES.indexOf(vm.months).let { if (it < 0) 0 else it }
                FSRow(
                    title = stringResource(R.string.vault_space),
                    subtitle = fsString(R.string.gb, (vm.blocks * cfg.vault.blockGb).toString()),
                    enabled = editable,
                    modifier = Modifier.testTag("plan-vault-blocks"),
                    trailing = { Stepper(editable, bi, com.flagshipserver.app.viewmodels.VaultPlanViewModel.BLOCK_CHOICES.size, "plan-vault-blocks") { vm.blocks = com.flagshipserver.app.viewmodels.VaultPlanViewModel.BLOCK_CHOICES[it] } },
                )
                FSDivider(0.dp)
                FSRow(
                    title = stringResource(R.string.vault_for),
                    subtitle = FSStrings.plural(R.plurals.vault_months, vm.months, vm.months),
                    enabled = editable,
                    modifier = Modifier.testTag("plan-vault-months"),
                    trailing = { Stepper(editable, mi, com.flagshipserver.app.viewmodels.VaultPlanViewModel.MONTH_CHOICES.size, "plan-vault-months") { vm.months = com.flagshipserver.app.viewmodels.VaultPlanViewModel.MONTH_CHOICES[it] } },
                )
                FSDivider(0.dp)
                FSRow(
                    title = stringResource(R.string.vault_add_space),
                    subtitle = fsString(R.string.vault_price_from_balance, PlanFormat.usd(vm.units(cfg).toLong(), cfg)),
                    enabled = editable,
                    onClick = { scope.launch { vm.buy(cfg) } },
                    modifier = Modifier.testTag("plan-vault-pay"),
                )
            }
        }
    }
    Text(stringResource(R.string.vault_pay_privacy), style = MaterialTheme.typography.bodySmall, color = FS.colors.textMuted, modifier = Modifier.padding(horizontal = FS.space.s4))
    vm.notice?.let {
        Text(it, style = MaterialTheme.typography.bodyMedium, color = if (vm.noticeOk) FS.colors.textMuted else MaterialTheme.colorScheme.error, modifier = Modifier.padding(horizontal = FS.space.s4).testTag("plan-vault-notice"))
    }
}

@Composable
private fun Stepper(enabled: Boolean, index: Int, count: Int, tag: String, onIndex: (Int) -> Unit) {
    androidx.compose.foundation.layout.Row {
        androidx.compose.material3.TextButton(onClick = { onIndex(index - 1) }, enabled = enabled && index > 0, modifier = Modifier.testTag("$tag-less")) {
            androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Outlined.Remove, contentDescription = stringResource(R.string.less))
        }
        androidx.compose.material3.TextButton(onClick = { onIndex(index + 1) }, enabled = enabled && index < count - 1, modifier = Modifier.testTag("$tag-more")) {
            androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Outlined.Add, contentDescription = stringResource(R.string.more))
        }
    }
}
