// W3 — list of clouds (profiles) this phone is a member of. Tapping
// a row switches the active profile; the rest of the UI re-renders
// against the new cloud's session state. "Add a profile" (always shown)
// opens the onboarding flow over this screen; the current profile stays.
//
// Phase F demo case is one profile per phone, so the typical user
// sees a single row. Multi-profile is the v2 capability that lets
// corporate / family setups co-exist on one phone.

package com.flagshipserver.app.ui.screens

import androidx.compose.ui.res.stringResource
import com.flagshipserver.app.core.fsString
import com.flagshipserver.app.R
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.flagshipserver.app.keystore.Keystore
import com.flagshipserver.app.ui.onboarding.OnboardingFlow
import androidx.navigation.NavController
import com.flagshipserver.app.core.LocalAppState
import com.flagshipserver.app.core.Profile
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSPill
import com.flagshipserver.app.ui.components.FSPillKind
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.theme.FS

@Composable
fun ProfilesScreen(nav: NavController) {
    val app = LocalAppState.current
    val profiles by app.profiles.collectAsState()
    val activeName by app.activeCloudName.collectAsState()
    var adding by remember { mutableStateOf(false) }
    // The key slot before the flow opened: a sign-in left part-way may already point the keystore elsewhere.
    var slotBefore by remember { mutableStateOf<String?>(null) }
    FSScreen(
        title = stringResource(R.string.profiles),
        onBack = { nav.popBackStack() },
        subtitle = stringResource(R.string.switch_the_cloud_this_phone_is),
    ) {
        FSGroup {
            profiles.forEach { p ->
                ProfileRow(p, isActive = p.cloudName == activeName) {
                    app.setActiveProfile(p.cloudName)
                }
                FSDivider()
            }
            FSRow(
                title = stringResource(R.string.add_a_profile),
                subtitle = stringResource(R.string.add_a_profile_detail),
                icon = Icons.Outlined.Add,
                onClick = {
                    slotBefore = Keystore.currentProfileSlot
                    adding = true
                },
                modifier = Modifier.semantics { contentDescription = "profiles-add" },
            )
        }
    }
    if (adding) {
        val cancel = {
            if (Keystore.currentProfileSlot != slotBefore) Keystore.setActiveProfile(slotBefore)
            adding = false
        }
        Dialog(
            onDismissRequest = cancel,
            properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
        ) {
            Surface(Modifier.fillMaxSize(), color = FS.colors.bg) {
                // Ends with the new profile added and active (completeOnboarding / addProfile), never a sign-out.
                OnboardingFlow(onFinished = { adding = false }, onCancel = cancel)
            }
        }
    }
}

@Composable
private fun ProfileRow(profile: Profile, isActive: Boolean, onClick: () -> Unit) {
    val lines = buildList {
        if (profile.accountDisplayName != null) add("@${profile.cloudName}")
        profile.deviceDisplayName?.let { add(fsString(R.string.this_device_2, it)) }
    }
    FSRow(
        title = profile.accountDisplayName ?: "@${profile.cloudName}",
        subtitle = lines.joinToString("\n").ifEmpty { null },
        icon = Icons.Outlined.Cloud,
        iconTint = if (isActive) FS.colors.primary else null,
        onClick = onClick,
        trailing = if (isActive) ({ FSPill(stringResource(R.string.active_2), FSPillKind.Provisioning) }) else null,
    )
}
