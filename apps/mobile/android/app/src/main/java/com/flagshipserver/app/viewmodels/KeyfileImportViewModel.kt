// "Import backup file": sign this device in to an account with its
// `.flagshipkey` backup (webapp views/recovery.js runKeyfileImport):
//
//   1. The host hands us the picked file's text + the user's passphrase.
//   2. Keyfile.unwrapAccount decrypts the UMK seed (argon2id + AES-256-GCM)
//      and, in a v2 file, the admin root.
//   3. Find the key the account holds now (IrkLineage: any client's
//      derivation, any version). A file that holds it signs this device in
//      at once, as one more device of the account: no re-pair, no wait,
//      nothing changes for the other devices (docs/multi-device.md "A
//      recovered device"). A file that doesn't is refused; nothing is
//      stored or sent.
//   4. The file's admin root is kept only when it is the account's (the one
//      `.com` serves, and this device's pin if it has one).
//
// A takeover an older build started from a key file is finished or
// cancelled from Trusted devices (KeyfileTakeoverViewModel).

package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.core.UserErrorText
import androidx.lifecycle.ViewModel
import com.flagshipserver.app.api.AccountKeyStateRecord
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.AppState
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.KeyfileSignIn
import com.flagshipserver.app.core.RateLimitedException
import com.flagshipserver.app.keystore.IrkLineage
import com.flagshipserver.app.keystore.Keyfile
import com.flagshipserver.app.keystore.Keystore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface KeyfileImportPhase {
    data object Idle : KeyfileImportPhase
    data object Working : KeyfileImportPhase
    /** Signed in, but the file's admin root isn't the account's, so it was not kept: said before the app opens. */
    data class AdminRootNotKept(val username: String) : KeyfileImportPhase
    /** Signed in: the account is open on this device. */
    data class Opened(val username: String) : KeyfileImportPhase
    data class Failed(val message: String) : KeyfileImportPhase
}

class KeyfileImportViewModel(
    private val server: FlagshipServerClient,
    private val app: AppState,
    /** Wall-clock injectable for deterministic canonical-bytes tests. */
    private val now: () -> Long = { System.currentTimeMillis() },
    private val settleDevice: () -> Unit = { com.flagshipserver.app.keystore.AccountKeyService.request() },
) : ViewModel() {

    private val _phase = MutableStateFlow<KeyfileImportPhase>(KeyfileImportPhase.Idle)
    val phase: StateFlow<KeyfileImportPhase> = _phase.asStateFlow()

    private val _passphrase = MutableStateFlow("")
    val passphrase: StateFlow<String> = _passphrase.asStateFlow()
    fun setPassphrase(v: String) { _passphrase.value = v }

    val canImport: Boolean
        get() = _passphrase.value.isNotEmpty()

    /**
     * Unwrap the keyfile and, when it holds the account's current key, sign this device in. [fileText] is the
     * raw `.flagshipkey` contents the host read from the picked file.
     */
    suspend fun importBackup(fileText: String) {
        if (!canImport) {
            _phase.value = KeyfileImportPhase.Failed(FSStrings.get(R.string.enter_the_passphrase_for_this_backup))
            return
        }
        _phase.value = KeyfileImportPhase.Working

        // 1 — Decrypt the keyfile.
        val opened: Keyfile.Account
        try {
            opened = Keyfile.unwrapAccount(fileText, _passphrase.value)
        } catch (e: Keyfile.KeyfileException) {
            _phase.value = KeyfileImportPhase.Failed(humanizedKeyfileError(e))
            return
        } catch (_: Throwable) {
            _phase.value = KeyfileImportPhase.Failed(FSStrings.get(R.string.this_isnt_a_flagship_key_file))
            return
        }
        val seed = opened.umkSeed
        val username = opened.meta.username

        // 2 — Which key does the account hold now? Only keys derived from the
        //     file's own seed are tried; no match means the file isn't this
        //     account's current key, and nothing is sent or installed.
        // The unlock prompt first: the key is sealed under the session it
        // opens when it is installed below.
        try {
            Keystore.ensureUnlocked(FSStrings.get(R.string.bring_this_device_into_your_flagship))
        } catch (t: Throwable) {
            _phase.value = KeyfileImportPhase.Failed(FSStrings.get(R.string.couldnt_start_bringing_this_device_in, UserErrorText.of(t)))
            return
        }
        val account: AccountKeyStateRecord
        val registered: IrkLineage.Key
        try {
            account = server.accountKeyState(username)
            registered = IrkLineage.findRegistered(seed, account.irkPubHex) ?: run {
                _phase.value = KeyfileImportPhase.Failed(FSStrings.get(R.string.keyfile_import_key_mismatch, username))
                return
            }
        } catch (t: Throwable) {
            _phase.value = KeyfileImportPhase.Failed(
                if (t is HttpException && t.status == 404) FSStrings.get(R.string.keyfile_import_no_such_account, username)
                else RateLimitedException.messageOf(t) ?: FSStrings.get(R.string.keyfile_import_unreachable),
            )
            return
        }

        // 3 — Install into the account's per-profile slot (an imported second
        //     account never clobbers another profile) and sign with the key
        //     the account holds, whichever client made it.
        try {
            Keystore.setActiveProfile(username)
            val adminRoot = KeyfileSignIn.matchingAdminRoot(opened.adminRootSeed, account.adminRootPubHex, Keystore.adminRootPin())
            Keystore.installUmk(seed)
            Keystore.adoptRegisteredIrk(registered)
            if (adminRoot != null) {
                Keystore.importAdminRoot(adminRoot.seed)
                Keystore.setAdminRootPin(adminRoot.pubHex)
            }
            if (opened.adminRootSeed != null && adminRoot == null) {
                _phase.value = KeyfileImportPhase.AdminRootNotKept(username)
                return
            }
        } catch (t: Throwable) {
            _phase.value = KeyfileImportPhase.Failed(FSStrings.get(R.string.couldnt_start_bringing_this_device_in, UserErrorText.of(t)))
            return
        }
        open(username)
    }

    /** After [KeyfileImportPhase.AdminRootNotKept] was read: open the account. */
    fun continueAfterNotice() {
        val p = _phase.value as? KeyfileImportPhase.AdminRootNotKept ?: return
        open(p.username)
    }

    private fun open(username: String) {
        // Left unnamed: administrator status is a capability in the device's
        // signed grant, never a locally invented display name.
        app.completeOnboarding(username = username, pods = emptyList())
        // Which device of the account this phone is now (its own former entry, or registered once).
        settleDevice()
        _phase.value = KeyfileImportPhase.Opened(username)
    }

    fun reset() {
        _phase.value = KeyfileImportPhase.Idle
    }

    private fun humanizedKeyfileError(e: Keyfile.KeyfileException): String = when (e.code) {
        Keyfile.KeyfileException.Code.BAD_PASSPHRASE -> FSStrings.get(R.string.that_passphrase_didnt_open_the_file)
        Keyfile.KeyfileException.Code.MALFORMED -> FSStrings.get(R.string.this_isnt_a_flagship_key_file)
        Keyfile.KeyfileException.Code.VERSION ->
            FSStrings.get(R.string.this_backup_was_made_by_a)
    }
}
