package com.flagshipserver.app.ui.components

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.R
import com.flagshipserver.app.core.PassphraseStrength
import com.flagshipserver.app.ui.theme.FS

/** Shown under a "choose a passphrase" field while the passphrase is easy to guess. Advice only: it never blocks
 *  anything, and the check runs on this device (PassphraseStrength). */
@Composable
fun PassphraseStrengthNote(passphrase: String, modifier: Modifier = Modifier) {
    val weak = remember(passphrase) { PassphraseStrength.assess(passphrase).weak }
    if (weak) {
        Text(
            stringResource(R.string.passphrase_easy_to_guess),
            color = FS.colors.warning,
            style = MaterialTheme.typography.bodySmall,
            modifier = modifier.testTag("passphrase-strength-note"),
        )
    }
}
