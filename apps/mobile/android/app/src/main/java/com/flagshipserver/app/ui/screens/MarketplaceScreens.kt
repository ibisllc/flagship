package com.flagshipserver.app.ui.screens

import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.compose.runtime.collectAsState
import androidx.navigation.NavController
import com.flagshipserver.app.api.DeviceScope
import com.flagshipserver.app.api.MARKETPLACE_REPORT_REASONS
import com.flagshipserver.app.api.MarketplaceInstallGate
import com.flagshipserver.app.api.MarketplaceListing
import com.flagshipserver.app.api.MarketplaceLlmKey
import com.flagshipserver.app.api.ScanGradeBucket
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.viewmodels.LoadingState
import com.flagshipserver.app.viewmodels.MarketplaceViewModel
import android.widget.Toast
import java.net.URLEncoder
import kotlinx.coroutines.launch

/**
 * Marketplace list — the catalog of public apps, loaded from the pod's BFF.
 * Tap a card to open MarketplaceDetailScreen which has the install flow.
 * Mirror of iOS MarketplaceContainer.
 */
@Composable
fun MarketplaceListScreen(nav: NavController) {
    val client = LocalScreensClient.current
    val app = LocalAppState.current
    val scope = rememberCoroutineScope()
    val pods by app.pods.collectAsState()
    val vm = remember { MarketplaceViewModel(client) }
    val state by vm.state.collectAsState()
    val query by vm.searchQuery.collectAsState()

    // The marketplace runs services on your own box, so there's nothing to
    // install onto until a server exists; load only once paired.
    LaunchedEffect(pods.isNotEmpty()) {
        if (pods.isNotEmpty() && state is LoadingState.Idle) vm.load()
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = FS.space.s6),
    ) {
        Spacer(Modifier.height(FS.space.s10))
        Text(
            text = stringResource(R.string.marketplace),
            color = FS.colors.text,
            style = TextStyle(fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Medium),
        )
        Text(
            text = stringResource(R.string.apps_your_neighbours_built_one_tap),
            color = FS.colors.textMuted,
            style = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
        )

        Spacer(Modifier.height(FS.space.s4))

        if (pods.isEmpty()) {
            // Browsable-before-you-own-a-server is a future capability; until a
            // central catalog ships, guide the user to add a box first.
            FSCard(padding = PaddingValues(FS.space.s5)) {
                Text(
                    text = stringResource(R.string.add_a_server_first_marketplace_apps),
                    color = FS.colors.textMuted,
                    style = TextStyle(fontSize = 15.sp, lineHeight = 22.sp),
                )
            }
            Spacer(Modifier.height(FS.space.s12))
            return@Column
        }

        FSField(
            value = query,
            onValueChange = { vm.setSearchQuery(it) },
            label = "",
            placeholder = stringResource(R.string.search_apps),
        )

        Spacer(Modifier.height(FS.space.s4))
        when (val s = state) {
            is LoadingState.Failed -> ErrorCard(s.message, onRetry = { scope.launch { vm.load() } })
            is LoadingState.Loaded -> {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    vm.filtered.forEach { l ->
                        ListingRow(l, onClick = { nav.navigate("marketplace-detail/${l.creator}/${l.slug}") })
                    }
                }
            }
            else -> {
                Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                    ServerCardSkeleton(); ServerCardSkeleton(); ServerCardSkeleton()
                }
            }
        }
        Spacer(Modifier.height(FS.space.s12))
    }
}

@Composable
private fun ListingRow(l: MarketplaceListing, onClick: () -> Unit) {
    FSCard(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        padding = PaddingValues(FS.space.s4),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.fillMaxWidth().padding(end = FS.space.s2)) {
                Text(text = l.title, color = FS.colors.text, style = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold))
                Spacer(Modifier.height(FS.space.s1))
                Text(text = fsString(R.string.by, l.creator), color = FS.colors.textMuted, style = TextStyle(fontSize = 13.sp))
                Spacer(Modifier.height(FS.space.s1))
                Text(text = l.summary, color = FS.colors.textMuted, style = TextStyle(fontSize = 14.sp, lineHeight = 20.sp))
                Spacer(Modifier.height(FS.space.s2))
                Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                    FSPill(label = fsString(R.string.deploys, l.installCount), kind = if (l.installCount > 0) FSPillKind.Online else FSPillKind.Idle)
                    ScanGradePill(l.scanGrade)
                    if (l.requiresLlmKey) FSPill(label = stringResource(R.string.needs_llm_key), kind = FSPillKind.Provisioning)
                    if (l.alreadyInstalled) FSPill(label = stringResource(R.string.deployed), kind = FSPillKind.Idle)
                }
            }
        }
    }
}

/**
 * Marketplace scanner-grade pill. Mirrors the webapp's `scanGradePill` +
 * iOS `ScanGradePill`: A/B → online (green), C/D → renewing (amber),
 * F → offline (red), and null (not yet scanned — `scan_grade` is NULL today)
 * → idle "ungraded". Buckets are identical across surfaces (ScanGradeBucket).
 */
@Composable
private fun ScanGradePill(grade: String?) {
    val kind = when (ScanGradeBucket.from(grade)) {
        ScanGradeBucket.OK -> FSPillKind.Online
        ScanGradeBucket.WARN -> FSPillKind.Renewing
        ScanGradeBucket.ERR -> FSPillKind.Offline
        ScanGradeBucket.UNGRADED -> FSPillKind.Idle
    }
    FSPill(label = ScanGradeBucket.pillLabel(grade), kind = kind)
}

/**
 * Marketplace detail — the install destination. The owner picks one of their
 * servers; the phone signs `flagship/marketplace-install/v1` for the listing's
 * bundle with the owner IRK and POSTs it to that server, which builds exactly
 * that bundle. A listing can be reported to `.com` from here.
 */
@Composable
fun MarketplaceDetailScreen(nav: NavController, creator: String, slug: String) {
    val client = LocalScreensClient.current
    val app = LocalAppState.current
    val scope = rememberCoroutineScope()
    val vm = remember { MarketplaceViewModel(client) }
    val pods by app.pods.collectAsState()
    val installState by vm.installState.collectAsState()
    val reportState by vm.reportState.collectAsState()
    val context = LocalContext.current

    // Resolve the listing from the catalog: it carries the bundle SHA-256 the
    // owner's install order names and `.com`'s install gate.
    var listing by remember { mutableStateOf<MarketplaceListing?>(null) }
    LaunchedEffect(creator, slug) {
        listing = vm.let {
            it.load()
            (it.state.value as? LoadingState.Loaded)?.value?.firstOrNull { l -> l.creator == creator && l.slug == slug }
        }
    }

    var selectedPod by remember { mutableStateOf<String?>(null) }
    // Pre-install confirmation (parity with the webapp's `inlineConfirm`).
    var confirmingInstall by remember { mutableStateOf(false) }
    // The report dialog (parity with the webapp's `runReport`).
    var reporting by remember { mutableStateOf(false) }
    LaunchedEffect(reportState) {
        when (reportState) {
            MarketplaceViewModel.ReportState.Sent -> {
                Toast.makeText(context, FSStrings.get(R.string.marketplace_report_sent), Toast.LENGTH_LONG).show()
                vm.resetReport()
            }
            MarketplaceViewModel.ReportState.Failed -> {
                Toast.makeText(context, FSStrings.get(R.string.marketplace_report_failed), Toast.LENGTH_LONG).show()
                vm.resetReport()
            }
            else -> Unit
        }
    }
    // v2 device-addressing — a restricted sub-identity without `install-service`
    // can't install; the CTA is disabled with an explanation. A null capability
    // (legacy single-IRK) implicitly holds every scope.
    val cap = app.deviceCapability.collectAsState().value
    val canInstall = cap == null || DeviceScope.INSTALL_SERVICE in cap.scopeSet

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = FS.space.s6),
    ) {
        Spacer(Modifier.height(FS.space.s10))
        Text(
            text = listing?.title ?: slug.replaceFirstChar { it.uppercase() },
            color = FS.colors.text,
            style = TextStyle(fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Medium),
        )
        Text(
            text = fsString(R.string.by, creator),
            color = FS.colors.textMuted,
            style = TextStyle(fontSize = 17.sp, lineHeight = 24.sp),
        )

        Spacer(Modifier.height(FS.space.s6))
        FSCard(padding = PaddingValues(FS.space.s5)) {
            Text(
                text = listing?.summary ?: stringResource(R.string.an_app_from_the_marketplace_the),
                color = FS.colors.text,
                style = TextStyle(fontSize = 15.sp, lineHeight = 22.sp),
            )
        }
        listing?.let { l ->
            Spacer(Modifier.height(FS.space.s2))
            Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                FSPill(label = fsString(R.string.deploys, l.installCount), kind = FSPillKind.Online)
                ScanGradePill(l.scanGrade)
                if (l.requiresLlmKey) FSPill(label = stringResource(R.string.needs_llm_key), kind = FSPillKind.Provisioning)
            }
        }

        Spacer(Modifier.height(FS.space.s8))
        Text(
            text = stringResource(R.string.install_on),
            color = FS.colors.textMuted,
            style = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.sp),
            modifier = Modifier.padding(bottom = FS.space.s3),
        )
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            pods.forEach { pod ->
                FSCard(
                    modifier = Modifier.fillMaxWidth().clickable { selectedPod = pod.podId },
                    padding = PaddingValues(FS.space.s4),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.fillMaxWidth().padding(end = FS.space.s2)) {
                            Text(text = pod.name, color = FS.colors.text, style = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold))
                            Text(text = pod.fqdn, color = FS.colors.textMuted, style = TextStyle(fontSize = 13.sp))
                        }
                        if (selectedPod == pod.podId) FSPill(label = stringResource(R.string.selected), kind = FSPillKind.Online)
                    }
                }
            }
        }

        Spacer(Modifier.height(FS.space.s8))
        if (!canInstall) {
            Text(
                text = stringResource(R.string.this_device_cannot_install_services_use),
                color = FS.colors.textMuted,
                style = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
                modifier = Modifier.padding(bottom = FS.space.s2),
            )
        }

        when (val st = installState) {
            is MarketplaceViewModel.InstallState.Succeeded -> {
                FSCard(padding = PaddingValues(FS.space.s4)) {
                    Column {
                        Text(
                            text = fsString(R.string.installed_as, st.serviceId),
                            color = FS.colors.text,
                            style = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold),
                        )
                        // An app that needs an LLM key would be broken with no
                        // next step — hand the owner straight to Configure
                        // environment with the expected name prefilled. The
                        // value is set on the box (sealed env store);
                        // flagshipserver.com never sees it.
                        val l = listing
                        if (l?.requiresLlmKey == true) {
                            val envVar = MarketplaceLlmKey.envVar(l)
                            Spacer(Modifier.height(FS.space.s2))
                            Text(
                                text = fsString(R.string.this_app_needs_an_ai_key, envVar),
                                color = FS.colors.textMuted,
                                style = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
                            )
                            Spacer(Modifier.height(FS.space.s2))
                            FSPrimaryButton(
                                label = stringResource(R.string.add_ai_key),
                                onClick = {
                                    val p = URLEncoder.encode(envVar, "UTF-8")
                                    // The server names the installed app; it
                                    // is the owner's own, `<owner>--<slug>`.
                                    val owner = st.serviceId.substringBefore("--")
                                    val appSlug = st.serviceId.substringAfter("--", "").ifEmpty { l.slug }
                                    nav.navigate(
                                        "service-env/${st.serviceId}/$owner/$appSlug?prefill=$p",
                                    )
                                },
                                block = true,
                                modifier = Modifier.semantics { testTag = "marketplace-add-llm-key" },
                            )
                        }
                    }
                }
            }
            is MarketplaceViewModel.InstallState.Failed -> {
                ErrorCard(fsString(R.string.install_failed, st.message), onRetry = { vm.resetInstall() })
            }
            else -> {
                val installing = st is MarketplaceViewModel.InstallState.Installing
                val selectedFqdn = pods.firstOrNull { it.podId == selectedPod }?.fqdn
                val l = listing
                if (l != null && MarketplaceInstallGate.of(l) == MarketplaceInstallGate.BLOCK) {
                    // Servers refuse a listing that failed its scan, so the app
                    // only explains why: there is no way to install it anyway.
                    ScanBlockedNotice(creator, slug)
                } else {
                    FSPrimaryButton(
                        label = if (installing) stringResource(R.string.installing) else stringResource(R.string.install),
                        onClick = {
                            if (selectedFqdn != null) confirmingInstall = true
                        },
                        block = true,
                        enabled = l != null && selectedPod != null && canInstall && !installing,
                    )
                }
            }
        }
        Spacer(Modifier.height(FS.space.s3))
        FSGhostButton(
            label = stringResource(R.string.view_source),
            // Marketplace listings don't carry a repo URL in the browse/detail
            // wire shape today; leave this as a no-op until the catalog exposes
            // one (matches the iOS "View source" stub).
            onClick = { },
            block = true,
        )
        Spacer(Modifier.height(FS.space.s2))
        FSGhostButton(
            label = stringResource(R.string.marketplace_report),
            onClick = { reporting = true },
            block = true,
            enabled = reportState !is MarketplaceViewModel.ReportState.Sending,
            modifier = Modifier.semantics { testTag = "marketplace-report" },
        )
        Spacer(Modifier.height(FS.space.s12))
    }

    // The webapp's install confirm: the server checks the code against the
    // listing and builds it from source; an unscanned listing says so first.
    if (confirmingInstall) {
        val selectedFqdn = pods.firstOrNull { it.podId == selectedPod }?.fqdn
        val l = listing
        val builtNote = stringResource(R.string.marketplace_built_from_source)
        val message = if (l != null && MarketplaceInstallGate.of(l) == MarketplaceInstallGate.CAUTION) {
            fsString(R.string.marketplace_not_scanned_yet, builtNote)
        } else {
            builtNote
        }
        AlertDialog(
            onDismissRequest = { confirmingInstall = false },
            title = { Text(fsString(R.string.install_2, creator, slug)) },
            text = {
                Text(
                    text = message,
                    color = FS.colors.textMuted,
                    style = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingInstall = false
                        val fqdn = selectedFqdn ?: return@TextButton
                        val target = l ?: return@TextButton
                        scope.launch { vm.install(target, fqdn) }
                    },
                    modifier = Modifier.semantics { testTag = "marketplace-install-confirm" },
                ) { Text(stringResource(R.string.install)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingInstall = false }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }

    // A failed scan: the server would refuse it, so only explain and dismiss.
    if (installState is MarketplaceViewModel.InstallState.BlockedByScan) {
        AlertDialog(
            onDismissRequest = { vm.resetInstall() },
            title = { Text(fsString(R.string.marketplace_cant_be_installed, creator, slug)) },
            text = {
                Text(
                    text = stringResource(R.string.marketplace_scan_failed_refused),
                    color = FS.colors.textMuted,
                    style = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = { vm.resetInstall() },
                    modifier = Modifier.semantics { testTag = "marketplace-blocked-ok" },
                ) { Text(stringResource(R.string.marketplace_ok)) }
            },
        )
    }

    if (reporting) {
        AlertDialog(
            onDismissRequest = { reporting = false },
            title = { Text(fsString(R.string.marketplace_report_title, creator, slug)) },
            text = {
                Column {
                    Text(
                        text = stringResource(R.string.marketplace_report_message),
                        color = FS.colors.textMuted,
                        style = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
                    )
                    Spacer(Modifier.height(FS.space.s2))
                    MARKETPLACE_REPORT_REASONS.forEach { reason ->
                        TextButton(
                            onClick = {
                                reporting = false
                                scope.launch { vm.report(creator, slug, reason) }
                            },
                            modifier = Modifier.fillMaxWidth().semantics { testTag = "marketplace-report-$reason" },
                        ) { Text(reportReasonLabel(reason)) }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { reporting = false }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }
}

/** The label for a report reason, worded as the webapp's `reportReasonLabel`. */
@Composable
private fun reportReasonLabel(reason: String): String = when (reason) {
    "malware" -> stringResource(R.string.marketplace_reason_malware)
    "scam" -> stringResource(R.string.marketplace_reason_scam)
    "illegal" -> stringResource(R.string.marketplace_reason_illegal)
    "abuse" -> stringResource(R.string.marketplace_reason_abuse)
    "copyright" -> stringResource(R.string.marketplace_reason_copyright)
    else -> stringResource(R.string.marketplace_reason_other)
}

/** Shown in place of Install when a listing failed its security scan. */
@Composable
private fun ScanBlockedNotice(creator: String, slug: String) {
    FSCard(padding = PaddingValues(FS.space.s4)) {
        Column {
            Text(
                text = fsString(R.string.marketplace_cant_be_installed, creator, slug),
                color = FS.colors.danger,
                style = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.SemiBold),
            )
            Spacer(Modifier.height(FS.space.s1))
            Text(
                text = stringResource(R.string.marketplace_scan_failed_refused),
                color = FS.colors.textMuted,
                style = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
            )
        }
    }
}
