// Browser-sessions list — Settings → Browser sessions. Lists every
// browser docked through Remote on the current server; tap to revoke.

package com.flagshipserver.app.ui.screens

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.PhoneAndroid
import com.flagshipserver.app.ui.components.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import com.flagshipserver.app.ui.components.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.flagshipserver.app.api.PairedSessionSummary
import com.flagshipserver.app.core.LocalScreensClient
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.core.FlagshipDateFormat
import com.flagshipserver.app.ui.components.FSDangerButton
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSEmptyState
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.launch

@Composable
fun PairedSessionsScreen(nav: NavController) {
    val client = LocalScreensClient.current
    val toasts = LocalToastCenter.current
    val scope = rememberCoroutineScope()
    val sessions = remember { mutableStateListOf<PairedSessionSummary>() }
    var error by remember { mutableStateOf<String?>(null) }
    var loaded by remember { mutableStateOf(false) }
    // Revoking a browser session is destructive (the remote computer loses
    // access), so it gates behind a grey Cancel / red Revoke confirm dialog
    // like every other destructive action (spec S3).
    var revokeTarget by remember { mutableStateOf<PairedSessionSummary?>(null) }

    var attempt by remember { mutableStateOf(0) }
    LaunchedEffect(attempt) {
        error = null
        loaded = false
        try {
            sessions.clear()
            // The box also lists the session this phone (and every other device of
            // the account) paired itself with: those are Trusted devices.
            sessions.addAll(client.pairedSessionsList().sessions.filter { it.isBrowserSession })
        } catch (t: Throwable) {
            error = t.message
        } finally {
            loaded = true
        }
    }

    FSScreen(title = stringResource(R.string.browser_sessions), onBack = { nav.popBackStack() }) {
        when {
            error != null -> ErrorCard(message = error!!, onRetry = { attempt++ })
            !loaded -> ServerCardSkeleton()
            sessions.isEmpty() -> FSEmptyState(
                title = stringResource(R.string.no_browser_sessions),
                message = stringResource(R.string.connect_a_remote_browser_to_manage),
                icon = Icons.Outlined.Laptop,
            )
            else -> Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Text(
                    stringResource(R.string.computers_youve_docked_a_browser_from),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = FS.space.s1),
                )
                FSGroup {
                    sessions.forEachIndexed { idx, session ->
                        FSRow(
                            title = fsString(R.string.session, session.tokenPrefix),
                            subtitle = fsString(R.string.paired, FlagshipDateFormat.format(session.addedAt)),
                            icon = if (session.current) Icons.Outlined.PhoneAndroid else Icons.Outlined.Laptop,
                            iconTint = if (session.current) FS.colors.success else null,
                            trailing = {
                                if (session.current) {
                                    FSPill(stringResource(R.string.this_device), kind = FSPillKind.Online)
                                } else {
                                    FSDangerButton(
                                        label = stringResource(R.string.revoke_2),
                                        onClick = { revokeTarget = session },
                                        modifier = Modifier.testTag("revoke-session-${session.tokenPrefix}"),
                                    )
                                }
                            },
                        )
                        if (!session.current) CompanionDelegationRowSection(sessionId = session.tokenPrefix, canSign = com.flagshipserver.app.keystore.Keystore.isAdminDevice())
                        if (idx < sessions.size - 1) FSDivider()
                    }
                }
            }
        }
    }

    revokeTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { revokeTarget = null },
            confirmButton = {
                TextButton(onClick = {
                    revokeTarget = null
                    scope.launch {
                        try {
                            client.revokePairedSession(target.tokenPrefix)
                            sessions.removeAll { it.tokenPrefix == target.tokenPrefix }
                            toasts.success(FSStrings.get(R.string.session_revoked))
                        } catch (t: Throwable) {
                            toasts.error(UserErrorText.of(t, FSStrings.get(R.string.couldnt_revoke)))
                        }
                    }
                }) {
                    Text(stringResource(R.string.revoke_2), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { revokeTarget = null }) { Text(stringResource(R.string.cancel)) }
            },
            title = { Text(stringResource(R.string.revoke_this_session)) },
            text = { Text(fsString(R.string.session_loses_access_to_this_account, target.tokenPrefix)) },
        )
    }
}
