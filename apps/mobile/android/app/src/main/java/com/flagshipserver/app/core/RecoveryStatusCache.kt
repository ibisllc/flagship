package com.flagshipserver.app.core

import com.flagshipserver.app.api.FlagshipServerClient
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * One read of `GET /api/recovery/by-username/<u>` per session (iOS `RecoveryStatusCache`). Home asks when
 * it appears and again when a server comes online, the recovery-update prompt and the gated fetch reuse
 * the answer. `.com` meters that read, so asking once matters on a shared network. A record this device
 * writes, signing out and a failed read forget it.
 */
object RecoveryStatusCache {
    private val lock = Mutex()
    private val values = HashMap<String, RecoveryRecordState?>()

    /** The record's state (null = no cloud recovery), read at most once per session; callers wait for one read. */
    suspend fun state(username: String, server: FlagshipServerClient): RecoveryRecordState? {
        val key = username.lowercase()
        return lock.withLock {
            synchronized(values) { if (values.containsKey(key)) return@withLock values[key] }
            val read = server.recoveryRecordState(username)
            synchronized(values) { values[key] = read }
            read
        }
    }

    /** The state already read this session, if a record was found. */
    fun known(username: String): RecoveryRecordState? = synchronized(values) { values[username.lowercase()] }

    /** Whether this session has read the account's record (found or not). */
    fun hasRead(username: String): Boolean = synchronized(values) { values.containsKey(username.lowercase()) }

    fun invalidate(username: String) {
        synchronized(values) { values.remove(username.lowercase()) }
    }

    fun clear() {
        synchronized(values) { values.clear() }
    }
}
