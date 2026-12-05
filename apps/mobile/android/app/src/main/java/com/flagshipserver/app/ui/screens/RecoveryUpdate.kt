// Cloud recovery set-up shared by Settings → Cloud recovery and "Set up cloud recovery again": one
// passkey sheet makes a new recovery passkey whose attestation `.com` keeps, so it checks that
// passkey before it releases the recovery copy. A record made before the passkey check can never be
// downloaded (`passkeyMissing`): this device offers once to set it up again; declining changes
// nothing. Also the authenticator-code prompt the recovery flow asks through (RecoveryCodePrompt).

package com.flagshipserver.app.ui.screens

import android.app.Activity
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.ErrorLog
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.LocalFlagshipServerClient
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.NetworkErrorHumanizer
import com.flagshipserver.app.core.PasskeyCheckError
import com.flagshipserver.app.core.RecoveryCodePrompt
import com.flagshipserver.app.core.RecoveryUpdateOffer
import com.flagshipserver.app.core.RecoveryUpdatePromptStore
import com.flagshipserver.app.keystore.BlockStoreUmkStore
import com.flagshipserver.app.keystore.CloudRecoveryEnrollment
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.keystore.KeystoreIrkAccess
import com.flagshipserver.app.keystore.PasskeyCeremonyAdapter
import com.flagshipserver.app.keystore.PasskeyRecoveryManager
import com.flagshipserver.app.keystore.WrappedUmk
import com.flagshipserver.app.ui.components.AlertDialog
import com.flagshipserver.app.ui.components.FSField
import com.flagshipserver.app.ui.components.TextButton
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

object CloudRecoverySetup {
    /** The passkey app the new passkey went to, when known. */
    class Done(val provider: String?)

    /**
     * Make a recovery passkey on this device and send `.com` the signed record with the passkey's
     * attestation. The IRK prompt comes first so the Argon2id and passkey work follow consent.
     */
    suspend fun enroll(
        activity: Activity,
        server: FlagshipServerClient,
        app: AppState,
        passphrase: String,
        passphraseConfirm: String,
        onSecondPrompt: () -> Unit = {},
    ): Done {
        val ctx = activity.applicationContext
        val username = app.currentUser.value ?: "you"
        val irkMaterial = KeystoreIrkAccess().resolve(FSStrings.get(R.string.set_up_cloud_recovery))
        val umk = Keystore.loadOrCreateUmkSeed()
        val acmeScalar = try {
            Keystore.loadOrCreateAcmeAccountKeyScalar()
        } catch (_: Throwable) {
            null
        }
        val ceremony = PasskeyCeremonyAdapter(PasskeyRecoveryManager(ctx), activity, onSecondPrompt)
        val result = withContext(Dispatchers.Default) {
            CloudRecoveryEnrollment.enroll(
                server = server,
                passkeys = ceremony,
                irk = irkMaterial.signer,
                irkPubHex = irkMaterial.pubHex,
                username = username,
                umkSeed = umk,
                passphrase = passphrase,
                passphraseConfirm = passphraseConfirm,
                acmeScalar = acmeScalar,
                now = System.currentTimeMillis(),
                adminRootSeed = Keystore.adminRootSeed(),
            )
        }
        // Block Store lets a new device on the same Google account restore on its own; the escrow on
        // `.com` is done, so a failure here doesn't fail the set-up.
        runCatching {
            BlockStoreUmkStore(ctx).save(WrappedUmk(credentialId = result.credentialId, wrappedUmkBase64 = result.wrappedUmk))
        }.onFailure { ErrorLog.caught("cloud-recovery-blockstore", it, NetworkErrorHumanizer.errorCode(it)) }
        app.setHasCloudRecovery(true)
        // Never silent: an admin key this device holds but the record doesn't is shown with "Back up admin key".
        com.flagshipserver.app.core.AdminKeyBackupState.shared.setBackupMissing(username, Keystore.hasAdminRoot() && !result.adminRootEscrowed)
        RecoveryProviderStore.write(ctx, ceremony.lastProvider)
        return Done(ceremony.lastProvider)
    }

    fun errorText(t: Throwable): String = when (t) {
        is CloudRecoveryEnrollment.ValidationError -> t.message ?: FSStrings.get(R.string.recovery_passphrase_min)
        is PasskeyCheckError -> t.message ?: FSStrings.get(R.string.recovery_passkey_invalid)
        else -> NetworkErrorHumanizer.humanize(t, "cloud-recovery-update")
    }
}

/** The helper line under a recovery passphrase field: the hint, or the minimum once typing. */
fun recoveryPassphraseHelper(passphrase: String): String =
    if (passphrase.isNotEmpty() && passphrase.length < CloudRecoveryEnrollment.MIN_PASSPHRASE) {
        FSStrings.get(R.string.recovery_passphrase_min)
    } else {
        FSStrings.get(R.string.recovery_passphrase_hint)
    }

/**
 * "Set up cloud recovery again": the old record can't be downloaded, so this is a fresh set-up with
 * a new passphrase (typed twice) and a new passkey. Nothing changes until it succeeds.
 */
@Composable
fun RecoveryUpdateDialog(
    onDecline: () -> Unit,
    onUpdated: () -> Unit,
) {
    val app = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val activity = LocalContext.current as? Activity
    val scope = rememberCoroutineScope()
    var passphrase by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val ready = passphrase.length >= CloudRecoveryEnrollment.MIN_PASSPHRASE && passphrase == confirm
    AlertDialog(
        onDismissRequest = { if (!working) onDecline() },
        title = { Text(stringResource(R.string.recovery_set_up_again_title), modifier = Modifier.testTag("recovery-update-title")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(
                    stringResource(R.string.recovery_set_up_again_body),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.testTag("recovery-update-body"),
                )
                FSField(
                    value = passphrase,
                    onValueChange = { passphrase = it; error = null },
                    label = stringResource(R.string.recovery_passphrase),
                    helper = recoveryPassphraseHelper(passphrase),
                    visualTransformation = PasswordVisualTransformation(),
                    enabled = !working,
                    modifier = Modifier.testTag("recovery-update-passphrase"),
                )
                FSField(
                    value = confirm,
                    onValueChange = { confirm = it; error = null },
                    label = stringResource(R.string.confirm_passphrase),
                    visualTransformation = PasswordVisualTransformation(),
                    enabled = !working,
                    modifier = Modifier.testTag("recovery-update-confirm-passphrase"),
                )
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("recovery-update-error"))
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = ready && !working && activity != null,
                onClick = {
                    val act = activity ?: return@TextButton
                    scope.launch {
                        working = true
                        error = null
                        try {
                            CloudRecoverySetup.enroll(act, server, app, passphrase, confirm)
                            onUpdated()
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (t: Throwable) {
                            error = CloudRecoverySetup.errorText(t)
                        } finally {
                            working = false
                        }
                    }
                },
                modifier = Modifier.testTag("recovery-update-confirm"),
            ) { Text(if (working) stringResource(R.string.recovery_update_working) else stringResource(R.string.recovery_set_up_again_button)) }
        },
        dismissButton = {
            TextButton(enabled = !working, onClick = onDecline, modifier = Modifier.testTag("recovery-update-not-now")) {
                Text(stringResource(R.string.not_now))
            }
        },
        modifier = Modifier.testTag("recovery-update"),
    )
}

/**
 * Raises "Set up cloud recovery again" once per account on this device when the account's record
 * predates the passkey check (`passkeyMissing`): `.com` will never release it.
 */
@Composable
fun RecoveryUpdateHost() {
    val app = LocalAppState.current
    val server = LocalFlagshipServerClient.current
    val toasts = LocalToastCenter.current
    val ctx: Context = LocalContext.current
    val user by app.currentUser.collectAsState()
    val checks by RecoveryUpdateOffer.checks.collectAsState()
    val store = remember(ctx) { RecoveryUpdatePromptStore.fromContext(ctx.applicationContext) }
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(user, checks) {
        val u = user?.takeIf { it.isNotEmpty() } ?: return@LaunchedEffect
        if (app.isRestrictedDevice() || app.isDemoAccountNow() || store.asked(u)) return@LaunchedEffect
        val meta = try {
            com.flagshipserver.app.core.RecoveryStatusCache.state(u, server)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Throwable) {
            null
        }
        if (RecoveryUpdatePromptStore.shouldAsk(meta != null, meta?.passkeyMissing == true, store.asked(u))) shown = true
    }
    if (!shown) return
    val u = user ?: return
    RecoveryUpdateDialog(
        onDecline = {
            store.markAsked(u)
            shown = false
        },
        onUpdated = {
            store.markAsked(u)
            shown = false
            toasts.success(FSStrings.get(R.string.cloud_recovery_configured))
        },
    )
}

/**
 * Answers [RecoveryCodePrompt] while it is on screen: the 6-digit authenticator code a recovery
 * download needs when the admin turned the code check on. Asked before the passkey sheet; a code
 * `.com` refused is asked for again with its sentence.
 */
@Composable
fun RecoveryCodePromptHost() {
    DisposableEffect(Unit) {
        RecoveryCodePrompt.attachHost()
        onDispose { RecoveryCodePrompt.detachHost() }
    }
    val ask by RecoveryCodePrompt.ask.collectAsState()
    val current = ask ?: return
    var code by remember(current) { mutableStateOf("") }
    val ready = Regex("^[0-9]{6}$").matches(code.filterNot { it.isWhitespace() })
    AlertDialog(
        onDismissRequest = { RecoveryCodePrompt.answer(null) },
        title = { Text(stringResource(R.string.recovery_totp_prompt_title), modifier = Modifier.testTag("recovery-code-title")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
                Text(
                    current.error ?: stringResource(R.string.enter_the_6_digit_code_from),
                    color = if (current.error != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.testTag(if (current.error != null) "recovery-code-error" else "recovery-code-body"),
                )
                FSField(
                    value = code,
                    onValueChange = { v -> code = v.filter { it.isDigit() }.take(6) },
                    label = stringResource(R.string.n_6_digit_code),
                    keyboardType = KeyboardType.NumberPassword,
                    modifier = Modifier.testTag("recovery-code-field"),
                )
            }
        },
        confirmButton = {
            TextButton(enabled = ready, onClick = { RecoveryCodePrompt.answer(code) }, modifier = Modifier.testTag("recovery-code-continue")) {
                Text(stringResource(R.string.continue_label))
            }
        },
        dismissButton = {
            TextButton(onClick = { RecoveryCodePrompt.answer(null) }, modifier = Modifier.testTag("recovery-code-cancel")) {
                Text(stringResource(R.string.cancel))
            }
        },
        modifier = Modifier.testTag("recovery-code"),
    )
}
