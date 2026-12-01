// "Connect to an existing account" — one field, both ways back in. Mirror of
// iOS FlagshipUI/Screens/ConnectAccountScreen.swift.
//
//   An account name: the username-first Join. On submit we call
//   `resolveAccount` (GET /api/account/resolve/<u>, 200 ALWAYS) and branch on
//   `kind`:
//     demo            → attach a fresh device + activate the sandbox via
//                       DemoAccount.activate(demoServer). The username IS
//                       the capability.
//     unknown         → an inline "No Flagship account by that name" state.
//     single | multi  → the single/multi recovery state machine.
//
//   A pairing link or code the other device shows opens the incoming join;
//   Scan a code (below the "or") opens the in-app scanner.
//
// See docs/login-and-account-redesign.md.

package com.flagshipserver.app.ui.onboarding

import com.flagshipserver.app.core.FSStrings
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.flagshipserver.app.api.AccountResolution
import com.flagshipserver.app.api.DemoSessionRecord
import com.flagshipserver.app.core.ConnectInput
import com.flagshipserver.app.core.DemoAccount
import com.flagshipserver.app.core.DemoSessionPairer
import com.flagshipserver.app.core.JoinLink
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.LocalSessionStore
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.theme.FS
import com.flagshipserver.app.ui.theme.FSLayout
import kotlinx.coroutines.launch

/**
 * @param onRecover   a real (single/multi) account resolved: run the login state machine.
 * @param onDemoOpened the demo sandbox is open: finish onboarding.
 * @param onJoin      open the incoming join: a parsed link, or null for the scanner.
 */
@Composable
fun ConnectAccountScreen(
    onRecover: (AccountResolution) -> Unit,
    onDemoOpened: () -> Unit,
    onJoin: (JoinLink?) -> Unit,
    onBack: () -> Unit,
) {
    val app = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val sessionStore = LocalSessionStore.current
    val scope = rememberCoroutineScope()

    var username by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var unknownName by remember { mutableStateOf<String?>(null) }
    var nameError by remember { mutableStateOf<String?>(null) }

    fun resolve(handle: String) {
        if (working) return
        scope.launch {
            working = true
            unknownName = null
            nameError = null
            try {
                val resolution = server.resolveAccount(handle)
                when (resolution.accountKind) {
                    AccountResolution.AccountKind.Demo -> {
                        resolution.demoServer?.let { demo ->
                            if (demo.lifecycle == com.flagshipserver.app.api.DemoServerBlock.Lifecycle.Up) {
                                try {
                                    DemoSessionPairer.ensurePaired(
                                        username = resolution.username,
                                        server = demo,
                                        client = server,
                                        store = sessionStore,
                                    )
                                } catch (_: Throwable) {
                                    throw IllegalStateException(
                                        FSStrings.get(R.string.the_demo_server_is_online_but),
                                    )
                                }
                            } else {
                                sessionStore.setDemoSession(DemoSessionRecord(resolution.username, demo))
                            }
                        }
                        DemoAccount.activate(app, resolution.username, demoServer = resolution.demoServer)
                        onDemoOpened()
                    }
                    AccountResolution.AccountKind.Unknown -> unknownName = resolution.username
                    AccountResolution.AccountKind.Single,
                    AccountResolution.AccountKind.Multi -> onRecover(resolution)
                }
            } catch (t: Throwable) {
                nameError = UserErrorText.of(t, FSStrings.get(R.string.couldnt_reach_flagship_try_again))
            } finally {
                working = false
            }
        }
    }

    ConnectAccountContent(
        username = username,
        onUsernameChange = {
            username = it
            nameError = null
            unknownName = null
        },
        working = working,
        unknownName = unknownName,
        nameError = nameError,
        onSubmitName = {
            when (val r = ConnectInput.readField(username)) {
                ConnectInput.Field.None -> Unit
                is ConnectInput.Field.Error -> nameError = r.message
                is ConnectInput.Field.Join -> {
                    nameError = null
                    onJoin(r.link)
                }
                is ConnectInput.Field.SignIn -> {
                    username = r.name
                    resolve(r.name)
                }
            }
        },
        onScan = { onJoin(null) },
        onBack = onBack,
    )
}

/** The page itself, stateless so a compose test can drive it. */
@Composable
fun ConnectAccountContent(
    username: String,
    onUsernameChange: (String) -> Unit,
    working: Boolean,
    unknownName: String?,
    nameError: String?,
    onSubmitName: () -> Unit,
    onScan: () -> Unit,
    onBack: () -> Unit,
) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .widthIn(max = FSLayout.readingMaxWidth)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = FS.space.s6, vertical = FS.space.s8)
                .testTag("connect-account"),
            verticalArrangement = Arrangement.spacedBy(FS.space.s6),
        ) {
            Text(
                text = stringResource(R.string.connect_to_an_existing_account),
                color = FS.colors.text,
                style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Medium),
                modifier = Modifier.semantics { heading() },
            )

            // ── Account name or pairing link ──
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                FSField(
                    value = username,
                    onValueChange = onUsernameChange,
                    label = stringResource(R.string.account_name_or_pairing_link),
                    placeholder = "account-name",
                    error = nameError,
                    fieldTag = "connect-name-field",
                )
                if (unknownName != null) NoAccountCard(unknownName)
                FSPrimaryButton(
                    label = if (working) stringResource(R.string.checking) else stringResource(R.string.continue_label),
                    onClick = onSubmitName,
                    block = true,
                    large = true,
                    enabled = username.isNotBlank() && !working,
                    modifier = Modifier
                        .testTag("connect-name-continue")
                        .semantics { contentDescription = FSStrings.get(R.string.continue_signs_in_or_joins_with_this_link) },
                )
            }

            OrDivider()

            // ── Scan a code ──
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(
                    stringResource(R.string.settings_trusted_devices_add_a_device),
                    color = FS.colors.textMuted,
                    style = MaterialTheme.typography.bodyMedium,
                )
                FSSecondaryButton(
                    label = stringResource(R.string.scan_a_code),
                    onClick = onScan,
                    block = true,
                    large = true,
                    modifier = Modifier
                        .testTag("connect-scan")
                        .semantics { contentDescription = FSStrings.get(R.string.scan_a_code_with_the_camera) },
                )
            }

            FSGhostButton(
                label = stringResource(R.string.back),
                onClick = onBack,
                block = true,
                modifier = Modifier.testTag("connect-back"),
            )
        }
    }
}

@Composable
private fun OrDivider() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("connect-or")
            .clearAndSetSemantics { contentDescription = "or" },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(FS.space.s3),
    ) {
        Box(Modifier.weight(1f).height(1.dp).background(FS.colors.border))
        Text("or", color = FS.colors.textMuted, style = MaterialTheme.typography.bodySmall)
        Box(Modifier.weight(1f).height(1.dp).background(FS.colors.border))
    }
}

@Composable
private fun NoAccountCard(name: String) {
    FSCard(modifier = Modifier.fillMaxWidth().testTag("join-unknown")) {
        Text(
            stringResource(R.string.no_flagship_account_by_that_name),
            color = FS.colors.text,
            style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
        )
        Spacer(Modifier.height(4.dp))
        Text(
            fsString(R.string.we_couldnt_find_an_account_called, name),
            color = FS.colors.textMuted,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
