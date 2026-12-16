// "Backup/clone server" (docs/server-backup-and-clone.md): the names of a backup's files and the wording
// around them. The format is ServerBackupFormat.
// MIRRORS: apps/mobile/shared/Sources/FlagshipCore/ServerArchive.swift

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object ServerArchive {
    const val UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024

    val EXCLUDES_NOTE get() =
        FSStrings.get(R.string.holds_your_apps_source_data_and)
    val PASSCODE_NOTE get() =
        FSStrings.get(R.string.anyone_with_the_backup_file_and)
    val IMPORT_INTRO get() =
        FSStrings.get(R.string.pick_the_backups_flagship_file_from)

    private val ID_RE = Regex("^[0-9a-f]{32}$")

    fun isArchiveId(s: String): Boolean = ID_RE.matches(s)

    fun newArchiveId(): String = HexUtil.encode(ServerBackupFormat.randomBytes(16))

    /** `<server label>-<yyyy-MM-dd>`: the backup file is this plus `.flagship`. */
    fun fileStem(sourceServer: String, createdAtMs: Long): String {
        val label = sourceServer.substringBefore('.').filter { it.isLetterOrDigit() || it == '-' }
        val f = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return "${label.ifEmpty { "server" }}-${f.format(Date(createdAtMs))}"
    }

    fun formatBytes(n: Long): String = when {
        n < 0 -> ""
        n < 1024 * 1024 -> FSStrings.get(R.string.kb, maxOf(1L, Math.round(n / 1024.0)))
        n < 1024L * 1024 * 1024 ->
            if (n < 10L * 1024 * 1024) ByteSize.mb(n, 1) else FSStrings.get(R.string.mb, Math.round(n / (1024.0 * 1024)))
        else -> ByteSize.gb(n, 1)
    }
}
