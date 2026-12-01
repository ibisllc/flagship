package com.flagshipserver.app.core

import com.flagshipserver.app.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The admin key and cloud recovery out of step (docs/account-key-rotation.md "Admin key in cloud recovery"). */
enum class AdminKeyBackupNotice(val titleRes: Int, val detailRes: Int, val actionRes: Int) {
    /** Cloud recovery holds the admin key but this device doesn't. */
    RESTORE(R.string.admin_key_not_restored, R.string.admin_key_not_restored_detail, R.string.restore_admin_key_from_cloud_recovery),
    /** This device holds the admin key but cloud recovery doesn't. */
    BACK_UP(R.string.admin_key_not_backed_up, R.string.admin_key_not_backed_up_detail, R.string.back_up_admin_key),
}

/**
 * What this device knows about the admin key's copy in cloud recovery: a recovery whose record holds the admin key
 * but couldn't put it here (`restoreNeeded`), and a setup that backed up the account key but not the admin key
 * (`backupMissing`). Per account, on this device; both clear once fixed. Mirror of iOS `AdminKeyBackupState`.
 */
class AdminKeyBackupState(
    private val read: (String) -> Boolean,
    private val write: (String, Boolean) -> Unit,
) {
    private fun key(kind: String, username: String) = "admin-key-$kind.${username.lowercase()}"

    fun restoreNeeded(username: String) = read(key("restore", username))
    fun setRestoreNeeded(username: String, on: Boolean) = write(key("restore", username), on)
    fun backupMissing(username: String) = read(key("backup", username))
    fun setBackupMissing(username: String, on: Boolean) = write(key("backup", username), on)

    fun notice(username: String, holdsAdminKey: Boolean): AdminKeyBackupNotice? = when {
        !holdsAdminKey && restoreNeeded(username) -> AdminKeyBackupNotice.RESTORE
        holdsAdminKey && backupMissing(username) -> AdminKeyBackupNotice.BACK_UP
        else -> null
    }

    companion object {
        /** Set by MainActivity to the device's preferences; in memory until then (tests). */
        @Volatile var shared: AdminKeyBackupState = inMemory()

        fun inMemory(): AdminKeyBackupState {
            val m = java.util.concurrent.ConcurrentHashMap<String, Boolean>()
            return AdminKeyBackupState({ m[it] == true }, { k, v -> m[k] = v })
        }
    }
}

/** Account security's card: restore the admin key here, or back it up, with the recovery passphrase and the existing
 *  passkey. Never registers a new passkey. */
class AdminKeyBackupController(
    private val username: () -> String?,
    private val holdsAdminKey: () -> Boolean,
    private val state: AdminKeyBackupState = AdminKeyBackupState.shared,
    private val restore: suspend (username: String, passphrase: String) -> Unit,
    private val backUp: suspend (username: String, passphrase: String) -> Unit,
) {
    sealed interface Phase {
        data object Idle : Phase
        data object Working : Phase
        data object Done : Phase
        data class Failed(val message: String) : Phase
    }

    private val _phase = MutableStateFlow<Phase>(Phase.Idle)
    val phase: StateFlow<Phase> = _phase.asStateFlow()
    private val _notice = MutableStateFlow<AdminKeyBackupNotice?>(null)
    val notice: StateFlow<AdminKeyBackupNotice?> = _notice.asStateFlow()

    init { refresh() }

    fun refresh() {
        val u = username()
        _notice.value = if (u.isNullOrEmpty()) null else state.notice(u, holdsAdminKey())
    }

    suspend fun run(passphrase: String) {
        val u = username()?.takeIf { it.isNotEmpty() } ?: return
        val n = _notice.value ?: return
        _phase.value = Phase.Working
        try {
            when (n) {
                AdminKeyBackupNotice.RESTORE -> { restore(u, passphrase); state.setRestoreNeeded(u, false) }
                AdminKeyBackupNotice.BACK_UP -> { backUp(u, passphrase); state.setBackupMissing(u, false) }
            }
            _phase.value = Phase.Done
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (t: Throwable) {
            _phase.value = Phase.Failed(UserErrorText.of(t))
        }
        refresh()
    }
}
