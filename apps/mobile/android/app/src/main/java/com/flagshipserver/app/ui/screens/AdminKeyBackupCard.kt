package com.flagshipserver.app.ui.screens

import android.app.Activity
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.AdminKeyBackupController
import com.flagshipserver.app.core.AdminKeyBackupNotice
import com.flagshipserver.app.core.AdminKeyBackupState
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.keystore.AdminKeyRestore
import com.flagshipserver.app.keystore.CloudRecoveryEnrollment
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.KeystoreIrkAccess
import com.flagshipserver.app.keystore.PasskeyCeremonyAdapter
import com.flagshipserver.app.keystore.PasskeyRecoveryManager
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The live controller: restore through cloud recovery's gated fetch, back up through the existing passkey. */
@Composable
fun rememberAdminKeyBackupController(server: FlagshipServerClient, username: String?): AdminKeyBackupController {
    val ctx = LocalContext.current
    val activity = ctx as? Activity
    val passkeys = remember(ctx) { PasskeyRecoveryManager(ctx.applicationContext) }
    return remember(username) {
        fun ceremony() = PasskeyCeremonyAdapter(passkeys, activity ?: error(FSStrings.get(R.string.open_this_screen_from_the_foreground)))
        AdminKeyBackupController(
            username = { username },
            holdsAdminKey = { Keystore.hasAdminRoot() },
            restore = { u, p -> withContext(Dispatchers.Default) { AdminKeyRestore.run(server, ceremony(), u, p) } },
            backUp = { u, p ->
                val irk = KeystoreIrkAccess().resolve(FSStrings.get(R.string.update_your_recovery_backup))
                val seed = Keystore.adminRootSeed() ?: error(FSStrings.get(R.string.admin_key_not_backed_up))
                try {
                    withContext(Dispatchers.Default) {
                        CloudRecoveryEnrollment.reEscrowAdminRoot(server, ceremony(), irk.signer, irk.pubHex, u, p, seed, System.currentTimeMillis())
                    }
                } finally {
                    seed.fill(0)
                }
            },
        )
    }
}

/** What happened to the admin key's copy in cloud recovery, and the one action that fixes it. Nothing when in step. */
@Composable
fun AdminKeyBackupCard(controller: AdminKeyBackupController) {
    val notice by controller.notice.collectAsState()
    val phase by controller.phase.collectAsState()
    val n = notice ?: return
    var passphrase by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    FSCard {
        Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                Icon(Icons.Outlined.Warning, contentDescription = null, tint = FS.colors.warning, modifier = Modifier.size(22.dp))
                Text(stringResource(n.titleRes), style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("admin-key-backup-title"))
            }
            Text(stringResource(n.detailRes), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                label = { Text(stringResource(R.string.recovery_passphrase)) },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.testTag("admin-key-backup-passphrase"),
            )
            (phase as? AdminKeyBackupController.Phase.Failed)?.let {
                Text(it.message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.testTag("admin-key-backup-error"))
            }
            if (phase == AdminKeyBackupController.Phase.Working) {
                CircularProgressIndicator()
            } else {
                FSPrimaryButton(
                    label = stringResource(n.actionRes),
                    onClick = { val p = passphrase; scope.launch { controller.run(p); if (controller.phase.value == AdminKeyBackupController.Phase.Done) passphrase = "" } },
                    enabled = passphrase.length >= CloudRecoveryEnrollment.MIN_PASSPHRASE,
                    block = true,
                    modifier = Modifier.testTag("admin-key-backup-action"),
                )
            }
        }
    }
}

/** Home's banner when the admin key and cloud recovery are out of step; it opens Account security. */
@Composable
fun AdminKeyNoticeHomeBanner() {
    val app = com.flagshipserver.app.core.LocalAppState.current
    val linker = com.flagshipserver.app.core.LocalDeepLinker.current
    val username by app.currentUser.collectAsState()
    val u = username
    if (u.isNullOrEmpty() || app.isDemoAccountNow()) return
    val n: AdminKeyBackupNotice = AdminKeyBackupState.shared.notice(u, Keystore.hasAdminRoot()) ?: return
    FSCard(modifier = Modifier.clickable { linker.enqueue(com.flagshipserver.app.core.DeepLink.AccountSecurity) }.testTag("home-admin-key-notice")) {
        Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Icon(Icons.Outlined.Warning, contentDescription = null, tint = FS.colors.warning, modifier = Modifier.size(22.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(n.titleRes), style = MaterialTheme.typography.titleMedium)
                Text(stringResource(n.actionRes), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}
