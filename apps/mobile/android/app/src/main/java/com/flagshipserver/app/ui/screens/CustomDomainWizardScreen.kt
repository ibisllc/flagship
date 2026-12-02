package com.flagshipserver.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.DnsPlan
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.OkHttpDnsHttp
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.CustomDomainCooldownStore
import com.flagshipserver.app.viewmodels.CustomDomainWizardViewModel
import com.flagshipserver.app.viewmodels.CustomDomainWizardViewModel.Auto
import com.flagshipserver.app.viewmodels.RenameServiceViewModel
import kotlinx.coroutines.launch

/**
 * The custom-domain wizard (docs/app-sync-and-failover.md §6, §6a): pick the
 * domain and how its bare name reaches the app, see the records for any DNS
 * host, or let this phone set them at Cloudflare with a token that never
 * leaves it except to Cloudflare; then record the domain with `.com`.
 */
@Composable
fun CustomDomainWizardScreen(nav: NavController, serviceId: String, appTarget: String) {
    val appState = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val uri = LocalUriHandler.current

    val vm: CustomDomainWizardViewModel = viewModel(
        key = "custom-domain-wizard-$serviceId",
        factory = viewModelFactory {
            initializer {
                CustomDomainWizardViewModel(
                    appTarget = appTarget,
                    relayAddresses = { fetchRelayAddresses() },
                    http = OkHttpDnsHttp(),
                )
            }
        },
    )
    val renameVm: RenameServiceViewModel = viewModel(
        key = "rename-service-wizard-$serviceId",
        factory = viewModelFactory {
            initializer {
                RenameServiceViewModel(
                    server = server,
                    serviceId = serviceId,
                    username = { appState.currentUser.value },
                    cooldownStore = CustomDomainCooldownStore.fromContext(ctx),
                )
            }
        },
    )
    LaunchedEffect(renameVm) { renameVm.loadLinks() }

    val domain by vm.domain.collectAsState()
    val apexMode by vm.apexMode.collectAsState()
    val planResult by vm.plan.collectAsState()
    val auto by vm.auto.collectAsState()
    val relayFailed by vm.relayFailed.collectAsState()
    val links by renameVm.links.collectAsState()
    val prompt by renameVm.customDomainPrompt.collectAsState()
    var token by remember { mutableStateOf("") }
    val plan = (planResult as? DnsPlan.Result.Ok)?.plan
    val adminDevice = remember { com.flagshipserver.app.core.AdminOrderGate.allows(appState) }
    // `.com` takes one custom-domain change per 300 s; the VM ignores a tap inside it, so say how long is left.
    val cooldownUntil by renameVm.customDomainCooldownUntilMs.collectAsState()
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(cooldownUntil) {
        while ((cooldownUntil ?: 0L) > System.currentTimeMillis()) {
            nowMs = System.currentTimeMillis()
            kotlinx.coroutines.delay(1000)
        }
        nowMs = System.currentTimeMillis()
    }
    val coolingSeconds = (((cooldownUntil ?: 0L) - nowMs + 999) / 1000).coerceAtLeast(0)

    FSScreen(title = stringResource(R.string.dns_title), onBack = { nav.popBackStack() }) {
        Text(
            fsString(R.string.dns_intro, appTarget),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium,
        )
        FSField(
            value = domain,
            onValueChange = { vm.setDomain(it) },
            label = stringResource(R.string.dns_domain_label),
            placeholder = stringResource(R.string.dns_domain_placeholder),
            keyboardType = KeyboardType.Uri,
            error = (planResult as? DnsPlan.Result.Refused)?.let { CustomDomainWizardViewModel.problemText(it.problem) },
            fieldTag = "dns-domain",
        )

        FSGroup(header = stringResource(R.string.dns_apex_header)) {
            ApexChoice(
                selected = apexMode == DnsPlan.APEX_FORWARD,
                title = stringResource(R.string.dns_apex_forward),
                subtitle = stringResource(R.string.dns_apex_forward_note),
                onClick = { scope.launch { vm.setApexMode(DnsPlan.APEX_FORWARD) } },
                tag = "dns-apex-forward",
            )
            FSDivider(inset = 16.dp)
            ApexChoice(
                selected = apexMode == DnsPlan.APEX_RELAY,
                title = stringResource(R.string.dns_apex_relay),
                subtitle = stringResource(R.string.dns_apex_relay_note),
                onClick = { scope.launch { vm.setApexMode(DnsPlan.APEX_RELAY) } },
                tag = "dns-apex-relay",
            )
        }
        if (relayFailed && apexMode == DnsPlan.APEX_RELAY) {
            Text(stringResource(R.string.dns_problem_relay), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
        }

        if (plan != null) {
            FSGroup(header = stringResource(R.string.dns_records_header)) {
                plan.records.forEachIndexed { i, r ->
                    if (i > 0) FSDivider(inset = 16.dp)
                    RecordRow(r, onCopy = { copy(ctx, it) })
                }
            }
            if (plan.apexMode == DnsPlan.APEX_FORWARD) {
                Text(
                    fsString(R.string.dns_forward_instruction, plan.domain, plan.www),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }

            FSGroup(header = stringResource(R.string.dns_auto_header)) {
                Column(Modifier.padding(FS.space.s4), verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    Text(stringResource(R.string.dns_auto_body), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                    FSField(
                        value = token,
                        onValueChange = { token = it; vm.setToken(it) },
                        label = stringResource(R.string.dns_token_label),
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardType = KeyboardType.Password,
                        fieldTag = "dns-token",
                    )
                    FSSecondaryButton(
                        label = stringResource(R.string.dns_check),
                        enabled = token.isNotBlank() && auto !is Auto.Working,
                        onClick = { scope.launch { vm.check() } },
                        modifier = Modifier.semantics { testTag = "dns-check" },
                    )
                    AutoState(auto, onApply = { scope.launch { vm.apply() } })
                }
            }

            FSCard {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    val saved = links?.customDomain?.equals(plan.www, ignoreCase = true) == true
                    Text(
                        stringResource(if (saved) R.string.dns_saved else R.string.dns_save_note),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (!saved) {
                        FSPrimaryButton(
                            label = fsString(R.string.dns_save, plan.domain),
                            enabled = adminDevice && coolingSeconds == 0L,
                            onClick = { scope.launch { renameVm.submitCustomDomain(plan.www) } },
                            modifier = Modifier.semantics { testTag = "dns-save" },
                        )
                        if (coolingSeconds > 0) {
                            Text(
                                fsString(R.string.dns_wait, "%d:%02d".format(coolingSeconds / 60, coolingSeconds % 60)),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (!adminDevice) {
                            Text(stringResource(R.string.dns_admin_only), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        FSGroup(header = stringResource(R.string.dns_buy_header)) {
            Text(
                stringResource(R.string.dns_buy_body),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(horizontal = FS.space.s4, vertical = FS.space.s2),
            )
            CustomDomainWizardViewModel.REGISTRARS.forEach { (name, url) ->
                FSRow(
                    title = name,
                    icon = Icons.Outlined.OpenInNew,
                    onClick = { runCatching { uri.openUri(url) } },
                )
            }
        }
    }

    prompt?.let { p ->
        AlertDialog(
            onDismissRequest = { renameVm.dismissCustomDomainPrompt() },
            title = { Text(p.title) },
            text = { Text(p.message) },
            confirmButton = {
                if (p.confirmLabel != null) {
                    TextButton(onClick = { scope.launch { renameVm.dismissCustomDomainPrompt(); p.onConfirm?.invoke() } }) {
                        Text(p.confirmLabel, color = if (p.destructive) FS.colors.danger else FS.colors.text)
                    }
                } else {
                    TextButton(onClick = { renameVm.dismissCustomDomainPrompt() }) { Text(stringResource(R.string.dns_ok)) }
                }
            },
            dismissButton = {
                if (p.confirmLabel != null) TextButton(onClick = { renameVm.dismissCustomDomainPrompt() }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }
}

@Composable
private fun ApexChoice(selected: Boolean, title: String, subtitle: String, onClick: () -> Unit, tag: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = FS.space.s2, vertical = FS.space.s2)
            .semantics { testTag = tag },
    ) {
        RadioButton(selected = selected, onClick = onClick)
        Column(Modifier.weight(1f).padding(start = FS.space.s2)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun RecordRow(r: DnsPlan.Record, onCopy: (String) -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(start = FS.space.s4, end = FS.space.s1, top = FS.space.s2, bottom = FS.space.s2),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(r.type, color = FS.colors.accentText, style = MaterialTheme.typography.labelLarge)
            Text(r.name, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
            Text(r.content, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
        IconButton(onClick = { onCopy(r.content) }) {
            Icon(Icons.Outlined.ContentCopy, contentDescription = stringResource(R.string.copy))
        }
    }
}

@Composable
private fun AutoState(auto: Auto, onApply: () -> Unit) {
    when (auto) {
        Auto.Idle -> Unit
        Auto.Working -> CircularProgressIndicator(modifier = Modifier.padding(FS.space.s2))
        is Auto.Failed -> Text(auto.reason, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.semantics { testTag = "dns-auto-error" })
        is Auto.Done -> Text(stringResource(R.string.dns_auto_done), color = FS.colors.success, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.semantics { testTag = "dns-auto-done" })
        is Auto.Ready -> Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2), modifier = Modifier.semantics { testTag = "dns-auto-diff" }) {
            auto.diff.create.forEach { Text(fsString(R.string.dns_diff_add, CustomDomainWizardViewModel.line(it)), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium) }
            auto.diff.update.forEach { u ->
                Text(
                    fsString(R.string.dns_diff_change, CustomDomainWizardViewModel.line(u.to), u.from.content),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            if (auto.diff.conflict.isNotEmpty()) {
                Text(stringResource(R.string.dns_conflicts_header), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.titleSmall)
                auto.diff.conflict.forEach { Text(CustomDomainWizardViewModel.conflictText(it), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }
            FSPrimaryButton(
                label = stringResource(R.string.dns_apply),
                enabled = auto.diff.conflict.isEmpty(),
                onClick = onApply,
                modifier = Modifier.semantics { testTag = "dns-apply" },
            )
        }
    }
}

private fun copy(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("dns", text))
}

/** The relay's published addresses, from `.com`'s anonymous `/api/services/endpoints`. */
private suspend fun fetchRelayAddresses(): Pair<List<String>, List<String>> =
    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        val req = okhttp3.Request.Builder().url("${Endpoints.controlBaseUrl}/api/services/endpoints").get().build()
        okhttp3.OkHttpClient().newCall(req).execute().use { res ->
            if (!res.isSuccessful) throw java.io.IOException("endpoints ${res.code}")
            val o = kotlinx.serialization.json.Json.parseToJsonElement(res.body?.string().orEmpty()) as kotlinx.serialization.json.JsonObject
            fun one(k: String) = (o[k] as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content
                ?.takeIf { it.isNotEmpty() }?.let { listOf(it) }.orEmpty()
            one("passthroughIPv4") to one("passthroughIPv6")
        }
    }
