// The Social tab (docs/social-tab.md, docs/social-tabs.md): the account's voi.ci page, drawn as visitors see it and
// edited in place, and the conversations people started from it. Title row: "Your page", the Public switch, Page
// options. Under it, Profile / Inbox / Requests, each with its red count; a round call button floats in the corner
// and opens Calls. Changes wait in one bar that shows only while something is unpublished. Mirrors iOS
// SocialTab.swift and PageEditorScreen.swift.

package com.flagshipserver.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.automirrored.outlined.Reply
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Call
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.MoreHoriz
import androidx.compose.material.icons.outlined.NorthEast
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.layout.boundsInRoot
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.voici.StoredVoiciConversation
import com.flagshipserver.app.core.voici.VoiciCard
import com.flagshipserver.app.core.voici.VoiciCenter
import com.flagshipserver.app.core.voici.VoiciCopy
import com.flagshipserver.app.core.voici.VoiciJpeg
import com.flagshipserver.app.core.voici.VoiciImageException
import com.flagshipserver.app.core.voici.VoiciOutcome
import com.flagshipserver.app.core.voici.VoiciPage
import com.flagshipserver.app.core.voici.VoiciPageUi
import com.flagshipserver.app.core.voici.VoiciPost
import com.flagshipserver.app.core.voici.VoiciPostLink
import com.flagshipserver.app.core.voici.VoiciProfile
import com.flagshipserver.app.core.voici.VoiciProfileLink
import com.flagshipserver.app.core.voici.VoiciText
import com.flagshipserver.app.core.voici.VoiciTextField
import com.flagshipserver.app.ui.components.FSEmptyState
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSGroup
import com.flagshipserver.app.ui.components.FSNote
import com.flagshipserver.app.ui.components.FSRow
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSDivider
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.Switch
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** Which side of the Social tab shows; deep links set it (`messages` → Inbox or Requests, `page-editor` → Profile). */
object SocialSection {
    const val PROFILE = "profile"
    const val INBOX = "inbox"
    const val REQUESTS = "requests"
    val current = MutableStateFlow(PROFILE)
    /** The voi.ci intro's "Turn on": the Profile starts the Public switch's go-public steps once it can publish. */
    val goPublic = MutableStateFlow(false)
}

/** The Social page's counts, read again whenever what they come from moves. */
@Composable
fun rememberSocialCounts(center: VoiciCenter): com.flagshipserver.app.core.voici.SocialCounts {
    val ui by center.messages.collectAsState()
    val calls by center.callHistoryVersion.collectAsState()
    val seen by center.seenVersion.collectAsState()
    val replies by center.replyNotices.collectAsState()
    return remember(ui, calls, seen, replies) { center.socialCounts() }
}

/** The calls and social entries for Activity (docs/activity-social.md), read again as the messages, the page or the calls move. */
@Composable
fun rememberSocialActivity(center: VoiciCenter): List<com.flagshipserver.app.core.voici.SocialActivityEntry> {
    val ui by center.messages.collectAsState()
    val page by center.page.collectAsState()
    val calls by center.callHistoryVersion.collectAsState()
    return remember(ui, page, calls) { center.socialActivity() }
}

/** A red count circle (docs/social-tabs.md): nothing at 0, "99+" past 99. */
@Composable
fun CountBadge(count: Int, modifier: Modifier = Modifier) {
    if (count <= 0) return
    Badge(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError, modifier = modifier) {
        Text(if (count > 99) "99+" else count.toString())
    }
}

private enum class PageField { Name, Bio }

private fun cps(s: String) = s.codePointCount(0, s.length)

/**
 * Social on a wide window (a tablet): the list beside the open conversation or Calls, as on the iPad. Calls shows
 * until a conversation is picked, and counts as seen only once the call button opens it. Narrower windows and sample
 * accounts get the one-column [SocialScreen].
 */
@Composable
fun SocialHome(nav: NavController) {
    val wide = com.flagshipserver.app.ui.shell.LocalWindowWidthClass.current == com.flagshipserver.app.ui.shell.WindowWidthSizeClass.EXPANDED
    val app = com.flagshipserver.app.core.LocalAppState.current
    val profiles by app.profiles.collectAsState()
    val activeCloud by app.activeCloudName.collectAsState()
    val pods by app.pods.collectAsState()
    val demo = com.flagshipserver.app.core.AppState.isDemoAccount(profiles.firstOrNull { it.cloudName == activeCloud }, pods)
    if (!wide || demo || LocalVoiciCenter.current == null) return SocialScreen(nav)
    // "calls", or "thread/<conv>"; null = Calls, not yet opened.
    var pane by rememberSaveable { mutableStateOf<String?>(null) }
    Row(Modifier.fillMaxSize()) {
        Box(Modifier.width(400.dp).fillMaxHeight()) { SocialScreen(nav, openInPane = { pane = it }) }
        androidx.compose.material3.VerticalDivider()
        Box(Modifier.weight(1f).fillMaxHeight().testTag("social-detail-pane")) {
            val route = pane
            if (route != null && route.startsWith("thread/")) {
                androidx.compose.runtime.key(route) { ThreadScreen(nav, route.removePrefix("thread/"), onBack = null) }
            } else {
                VoiciCallHistoryScreen(nav, onBack = null, markSeen = route == "calls", openThread = { pane = "thread/$it" })
            }
        }
    }
}

@Composable
fun SocialScreen(nav: NavController, openInPane: ((String) -> Unit)? = null) {
    val center = LocalVoiciCenter.current ?: return FSScreen(title = stringResource(R.string.voici_your_page), titleTag = "social-title") {
        FSNote(stringResource(R.string.voici_messages_paused))
    }
    val app = com.flagshipserver.app.core.LocalAppState.current
    val profiles by app.profiles.collectAsState()
    val activeCloud by app.activeCloudName.collectAsState()
    val pods by app.pods.collectAsState()
    if (com.flagshipserver.app.core.AppState.isDemoAccount(profiles.firstOrNull { it.cloudName == activeCloud }, pods)) {
        return DemoSocialScreen(center, app.currentUser.collectAsState().value.orEmpty())
    }
    val page by center.page.collectAsState()
    val ui by center.messages.collectAsState()
    val section by SocialSection.current.collectAsState()
    val scope = rememberCoroutineScope()
    val toasts = LocalToastCenter.current
    LaunchedEffect(center) { center.start() }
    val flow = rememberPagePublicFlow(center)
    val editor = remember(center) { PageEditState(center) }
    var showOptions by rememberSaveable { mutableStateOf(false) }
    PagePublicDialogs(flow)
    val goPublic by SocialSection.goPublic.collectAsState()
    LaunchedEffect(goPublic, page.canPublish) {
        if (goPublic && page.canPublish) {
            SocialSection.goPublic.value = false
            if (!page.isPublic) flow.setPublic(true)
        }
    }

    val profileSide = section == SocialSection.PROFILE
    val counts = rememberSocialCounts(center)
    // The profile box's bottom and the switch's bottom, on screen: once the box has scrolled under the switch, the
    // compact header shows.
    var boxBottom by remember { mutableStateOf(Float.MAX_VALUE) }
    var switchBottom by remember { mutableStateOf(0f) }
    val collapsed = profileSide && boxBottom < switchBottom
    LaunchedEffect(profileSide) { if (profileSide) center.profileSeen() }
    FSScreen(
        title = stringResource(
            when (section) {
                SocialSection.INBOX -> R.string.social_inbox
                SocialSection.REQUESTS -> R.string.voici_segment_requests_none
                else -> R.string.voici_your_page
            },
        ),
        titleTag = "social-title",
        subtitle = "voi.ci/${page.username}",
        subtitleTag = "social-address",
        onRefresh = { scope.launch { center.refresh() } },
        refreshing = ui.loading,
        actions = {
            Text(
                stringResource(if (page.isPublic) R.string.voici_public else R.string.voici_not_public),
                style = MaterialTheme.typography.labelLarge,
                color = if (page.isPublic) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                modifier = Modifier.padding(end = FS.space.s2).testTag("messages-page-status"),
            )
            PagePublicSwitch(page, flow)
            IconButton(onClick = { showOptions = true }, modifier = Modifier.testTag("page-options")) {
                Icon(Icons.Outlined.MoreHoriz, contentDescription = stringResource(R.string.voici_page_options))
            }
        },
        topPinned = {
            Column {
                Box(Modifier.onGloballyPositioned { switchBottom = it.boundsInRoot().bottom }) { SectionSwitch(section, counts) }
                if (collapsed) CompactHeader(center, page)
            }
        },
        floatingActionButton = { CallButton(counts.missedCalls) { openInPane?.invoke("calls") ?: nav.navigate("calls") } },
        bottomBar = {
            PagePublishBar(page, editor.unpublished(page)) {
                scope.launch { if (editor.commit()) flow.publishAll() }
            }
        },
    ) {
        if (!page.canPublish) {
            Text(stringResource(R.string.voici_admin_only_publish), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("page-admin-only"))
        }
        if (page.takenDown) FSNote(VoiciCopy.publishError("taken-down"), Modifier.testTag("page-taken-down"))
        page.error?.let { Text(VoiciCopy.publishError(it), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("page-publish-error")) }
        when (section) {
            SocialSection.INBOX -> SocialConversations(center, ui, nav, requests = false, openInPane)
            SocialSection.REQUESTS -> SocialConversations(center, ui, nav, requests = true, openInPane)
            else -> {
                CompanyPages(nav)
                PageProfile(center, page, editor, nav) { boxBottom = it }
            }
        }
        // Room under the last row for the call button.
        Spacer(Modifier.size(72.dp))
    }
    if (showOptions) PageOptionsSheet(center, page, flow, editor, nav, onDismiss = { showOptions = false }, onError = { toasts.error(it) })
}

/** One row per company this phone holds an admin key for: that company's voi.ci page. */
@Composable
private fun CompanyPages(nav: NavController) {
    val seats = com.flagshipserver.app.viewmodels.LocalOrgs.current?.keys?.seats()?.filter { !it.memberOnly }.orEmpty()
    val enterprise = com.flagshipserver.app.ui.screens.desk.rememberCallsOrgs(seats.map { it.orgId }.distinct())
    seats.filter { it.orgId in enterprise }.forEach { seat ->
        com.flagshipserver.app.ui.components.FSGroup {
            Column(
                Modifier.fillMaxWidth().clickable { nav.navigate("company-page/${seat.orgId}/${seat.seatId}") }
                    .padding(FS.space.s4).testTag("company-page-${seat.orgName}"),
            ) {
                Text(stringResource(R.string.desk_company_page, seat.orgName), style = MaterialTheme.typography.titleMedium)
                Text("voi.ci/${seat.orgName}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** Profile / Inbox / Requests under the title row, each with its red count. */
@Composable
private fun SectionSwitch(section: String, counts: com.flagshipserver.app.core.voici.SocialCounts) {
    val sides = listOf(
        Triple(SocialSection.PROFILE, R.string.voici_profile, counts.profile),
        Triple(SocialSection.INBOX, R.string.social_inbox, counts.inbox),
        Triple(SocialSection.REQUESTS, R.string.voici_segment_requests_none, counts.requests),
    )
    Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxWidth()) {
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = FS.space.s4, vertical = FS.space.s2)) {
            sides.forEachIndexed { i, (id, label, count) ->
                val spoken = if (count > 0) pluralStringResource(R.plurals.social_count_new, count, count) else null
                SegmentedButton(
                    selected = section == id,
                    onClick = { SocialSection.current.value = id },
                    shape = SegmentedButtonDefaults.itemShape(i, sides.size),
                    icon = {},
                    modifier = Modifier.testTag("social-tab-$id").semantics { spoken?.let { stateDescription = it } },
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(stringResource(label), maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                        CountBadge(count, Modifier.clearAndSetSemantics {})
                    }
                }
            }
        }
    }
}

/** The page photo and name, pinned under the switch once the profile box has scrolled away. */
@Composable
private fun CompactHeader(center: VoiciCenter, page: VoiciPageUi) {
    val profile = page.working?.profile
    Surface(color = MaterialTheme.colorScheme.surface, tonalElevation = 2.dp, modifier = Modifier.fillMaxWidth().testTag("social-compact-header")) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = FS.space.s4),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(FS.space.s3),
        ) {
            PageAvatar(center.image(profile?.avatar), 30.dp)
            Text(
                profile?.displayName?.ifEmpty { null } ?: page.username,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.semantics { heading() },
            )
        }
    }
}

/** Round, in the bottom corner over the page; opens Calls. Its count is the missed calls not seen yet. */
@Composable
private fun CallButton(missed: Int, onClick: () -> Unit) {
    val label = stringResource(R.string.voici_calls_header)
    val spoken = if (missed > 0) pluralStringResource(R.plurals.social_count_new, missed, missed) else null
    BadgedBox(badge = { CountBadge(missed, Modifier.clearAndSetSemantics {}) }) {
        FloatingActionButton(
            onClick = onClick,
            shape = CircleShape,
            containerColor = FS.colors.fill,
            contentColor = FS.colors.onAccent,
            modifier = Modifier.testTag("social-call-button").semantics {
                contentDescription = label
                spoken?.let { stateDescription = it }
            },
        ) { Icon(Icons.Filled.Call, contentDescription = null) }
    }
}

/**
 * The profile fields while one is edited. Every change is a draft op until Publish on an admin device signs a new
 * index; the page, Page options (theme) and the publish bar count and record the same fields.
 */
private class PageEditState(private val center: VoiciCenter) {
    var editing by mutableStateOf<PageField?>(null)
    var name by mutableStateOf("")
    var bio by mutableStateOf("")
    var note by mutableStateOf<String?>(null)

    private fun base(): VoiciProfile? = center.page.value.working?.profile

    /** The profile as shown: the field being edited applied to the working profile. */
    fun current(): VoiciProfile? {
        val b = base() ?: return null
        return when (editing) {
            PageField.Name -> b.copy(displayName = name.trim())
            PageField.Bio -> b.copy(bio = bio.trim())
            null -> b
        }
    }

    fun changed(): Boolean = editing != null && current() != base()

    fun unpublished(p: VoiciPageUi): Int = p.pendingCount + if (changed() && !p.pendingProfile) 1 else 0

    fun begin(f: PageField) {
        val b = base() ?: return
        name = b.displayName
        bio = b.bio
        note = null
        editing = f
    }

    /** Records the open field (and [patch]) as one profile draft. False when a field is refused; the field stays open. */
    suspend fun commit(patch: (VoiciProfile) -> VoiciProfile = { it }): Boolean {
        val b = base() ?: return true
        val p = patch(current() ?: return true)
        val n = VoiciText.prepareVoiciText(VoiciTextField.displayName, p.displayName)
        if (n !is VoiciOutcome.Ok) {
            note = if (p.displayName.isEmpty()) FSStrings.get(R.string.voici_add_display_name) else VoiciCopy.sendError(n.code)
            return false
        }
        val bi = VoiciText.prepareVoiciText(VoiciTextField.bio, p.bio)
        if (bi !is VoiciOutcome.Ok) {
            note = VoiciCopy.sendError(bi.code)
            return false
        }
        note = null
        val q = p.copy(displayName = n.value, bio = bi.value)
        if (q != b) center.edit("profile", profile = q)
        editing = null
        return true
    }
}

// ── Profile ───────────────────────────────────────────────────────────────

/** The page drawn as voi.ci draws it, in its theme, minus voi.ci's footer; photo, name and bio edit behind a pencil. */
@Composable
private fun PageProfile(center: VoiciCenter, page: VoiciPageUi, editor: PageEditState, nav: NavController, onBoxBottom: (Float) -> Unit) {
    val working = page.working ?: return
    val t = VoiciPageTheme.of(working.profile.theme, appIsDark())
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var photoMenu by remember { mutableStateOf(false) }
    var editingLinks by remember { mutableStateOf(false) }
    var editingPhoto by remember { mutableStateOf<Bitmap?>(null) }
    // A picked photo: read, decoded upright (VoiciJpeg.decode), then shown in the crop editor.
    fun openPhoto(read: () -> ByteArray?) {
        scope.launch {
            val bytes = withContext(Dispatchers.IO) { runCatching(read).getOrNull() }
            if (bytes == null) {
                editor.note = FSStrings.get(R.string.voici_photo_load_failed)
                return@launch
            }
            val decoded = withContext(Dispatchers.Default) { VoiciJpeg.decode(bytes) }
            decoded.onSuccess { editor.note = null; editingPhoto = it }
                .onFailure { editor.note = VoiciCopy.photoProblem((it as? VoiciImageException)?.failure) }
        }
    }
    val readUri = { uri: Uri -> openPhoto { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } } }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri -> uri?.let(readUri) }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> uri?.let(readUri) }
    val cameraFile = remember { java.io.File(context.cacheDir, "camera/page-photo.jpg") }
    val takePicture = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        if (ok) openPhoto { cameraFile.readBytes().also { cameraFile.delete() } } else cameraFile.delete()
    }
    fun launchCamera() {
        cameraFile.parentFile?.mkdirs()
        runCatching { takePicture.launch(androidx.core.content.FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", cameraFile)) }
            .onFailure { editor.note = FSStrings.get(R.string.voici_photo_camera_denied) }
    }
    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else editor.note = FSStrings.get(R.string.voici_photo_camera_denied)
    }
    val hasCamera = remember { context.packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_CAMERA_ANY) }
    editingPhoto?.let { bmp ->
        PhotoCropEditor(bmp, onUse = { edit ->
            editingPhoto = null
            scope.launch {
                val out = withContext(Dispatchers.Default) { VoiciJpeg.avatar(bmp, edit) }
                val sha = out.getOrNull()?.let { bytes -> withContext(Dispatchers.IO) { center.putImage(bytes) } }
                if (sha == null) editor.note = VoiciCopy.photoProblem((out.exceptionOrNull() as? VoiciImageException)?.failure)
                else editor.commit { it.copy(avatar = sha) }
            }
        }, onCancel = { editingPhoto = null })
    }
    val pending = if (page.canPublish) stringResource(R.string.voici_not_published_yet) else stringResource(R.string.voici_waiting_for_admin)
    CompositionLocalProvider(LocalContentColor provides t.ink) {
        Column(Modifier.fillMaxWidth().testTag("social-profile"), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .onGloballyPositioned { onBoxBottom(it.boundsInRoot().bottom) }
                    .clip(RoundedCornerShape(16.dp))
                    .background(t.canvas)
                    .border(1.dp, t.rule, RoundedCornerShape(16.dp))
                    .testTag("social-profile-box")
                    .padding(horizontal = 20.dp, vertical = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(FS.space.s3),
            ) {
                // Photo with its round pencil.
                Box {
                    Box(Modifier.clip(CircleShape).background(t.surface).border(1.dp, t.rule, CircleShape).padding(4.dp)) {
                        PageAvatar(center.image(working.profile.avatar), 96.dp)
                    }
                    val photoLabel = stringResource(if (working.profile.avatar == null) R.string.voici_add_photo else R.string.voici_change_photo)
                    Box(Modifier.align(Alignment.BottomEnd).offset(x = 6.dp, y = 4.dp)) {
                        IconButton(onClick = { photoMenu = true }, modifier = Modifier.testTag("page-edit-photo").semantics { contentDescription = photoLabel }) {
                            PencilCircle(t.ink, t.surface, 32.dp)
                        }
                        DropdownMenu(expanded = photoMenu, onDismissRequest = { photoMenu = false }) {
                            if (hasCamera) DropdownMenuItem(
                                text = { Text(stringResource(R.string.voici_photo_take)) },
                                onClick = {
                                    photoMenu = false
                                    if (androidx.core.content.ContextCompat.checkSelfPermission(context, android.Manifest.permission.CAMERA) == android.content.pm.PackageManager.PERMISSION_GRANTED) launchCamera()
                                    else cameraPermission.launch(android.Manifest.permission.CAMERA)
                                },
                                modifier = Modifier.testTag("page-photo-camera"),
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.voici_photo_library)) },
                                onClick = { photoMenu = false; picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
                                modifier = Modifier.testTag("page-photo"),
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.voici_photo_file)) },
                                onClick = { photoMenu = false; filePicker.launch(arrayOf("image/*")) },
                                modifier = Modifier.testTag("page-photo-file"),
                            )
                            if (working.profile.avatar != null) DropdownMenuItem(
                                text = { Text(stringResource(R.string.voici_remove_photo), color = MaterialTheme.colorScheme.error) },
                                onClick = { photoMenu = false; scope.launch { editor.commit { it.copy(avatar = null) } } },
                                modifier = Modifier.testTag("page-remove-photo"),
                            )
                        }
                    }
                }
                NameRow(page, editor, t)
                BioRow(page, editor, t)
                editor.note?.let { Text(it, color = t.err, style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center, modifier = Modifier.testTag("page-profile-note")) }
                if (page.pendingProfile || (editor.changed() && editor.editing == null)) {
                    Text(pending, color = t.muted, style = MaterialTheme.typography.labelMedium, modifier = Modifier.testTag("page-pending-note"))
                }
                // Links as the page shows them, then Edit links.
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    working.profile.links.forEach { l -> LinkRow(l, t) }
                }
                Row(
                    Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(8.dp)).clickable { editingLinks = true }.padding(horizontal = FS.space.s3).testTag("page-edit-links"),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(FS.space.s2),
                ) {
                    PencilCircle(t.muted, null, 22.dp)
                    Text(stringResource(if (working.profile.links.isEmpty()) R.string.voici_add_link else R.string.voici_edit_links), color = t.muted, style = MaterialTheme.typography.labelLarge)
                }
            }
            // The posts: their own box below the profile box.
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(t.canvas).border(1.dp, t.rule, RoundedCornerShape(16.dp))
                    .testTag("social-posts"),
            ) { PostsBlock(center, page, t, nav) }
        }
    }
    if (editingLinks) EditLinksSheet(working.profile.links, onDismiss = { links ->
        editingLinks = false
        scope.launch { editor.commit { it.copy(links = links) } }
    })
}

@Composable
private fun pencil(t: VoiciPageTheme, label: String, tag: String, onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.testTag(tag).semantics { contentDescription = label }) {
        PencilCircle(t.muted, null, 26.dp)
    }
}

/** The standard pencil inside a circle outline (docs/social-tabs.md), on [fill] when it sits over a photo. */
@Composable
private fun PencilCircle(tint: androidx.compose.ui.graphics.Color, fill: androidx.compose.ui.graphics.Color?, size: androidx.compose.ui.unit.Dp) {
    Box(
        Modifier.size(size).clip(CircleShape).then(if (fill != null) Modifier.background(fill) else Modifier).border(1.5.dp, tint, CircleShape),
        contentAlignment = Alignment.Center,
    ) { Icon(Icons.Outlined.Edit, contentDescription = null, tint = tint, modifier = Modifier.size(size * 0.55f)) }
}

@Composable
private fun themedFieldColors(t: VoiciPageTheme) = OutlinedTextFieldDefaults.colors(
    focusedTextColor = t.ink, unfocusedTextColor = t.ink, cursorColor = t.link,
    focusedBorderColor = t.link, unfocusedBorderColor = t.ruleStrong,
    focusedContainerColor = t.surface, unfocusedContainerColor = t.surface,
    focusedLabelColor = t.muted, unfocusedLabelColor = t.muted,
    focusedSupportingTextColor = t.muted, unfocusedSupportingTextColor = t.muted,
)

@Composable
private fun DoneButton(t: VoiciPageTheme, editor: PageEditState) {
    val scope = rememberCoroutineScope()
    Box(
        Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(10.dp)).background(t.fill)
            .clickable { scope.launch { editor.commit() } }.padding(horizontal = 16.dp).testTag("page-edit-done"),
        contentAlignment = Alignment.Center,
    ) { Text(stringResource(R.string.voici_done), color = t.onFill, fontWeight = FontWeight.SemiBold) }
}

@Composable
private fun NameRow(page: VoiciPageUi, editor: PageEditState, t: VoiciPageTheme) {
    val scope = rememberCoroutineScope()
    val shown = page.working?.profile?.displayName?.ifEmpty { null } ?: page.username
    if (editor.editing == PageField.Name) {
        val focus = remember { FocusRequester() }
        LaunchedEffect(Unit) { focus.requestFocus() }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            OutlinedTextField(
                value = editor.name,
                onValueChange = { if (cps(it) <= 64) editor.name = it },
                label = { Text(stringResource(R.string.voici_display_name)) },
                placeholder = { Text(page.username) },
                singleLine = true,
                textStyle = MaterialTheme.typography.titleMedium,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { scope.launch { editor.commit() } }),
                colors = themedFieldColors(t),
                modifier = Modifier.weight(1f).focusRequester(focus).testTag("page-display-name"),
            )
            DoneButton(t, editor)
        }
    } else {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                shown,
                style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Medium),
                textAlign = TextAlign.Center,
                modifier = Modifier.weight(1f, fill = false).testTag("page-name-text"),
            )
            if (editor.editing == null) pencil(t, stringResource(R.string.voici_edit_name), "page-edit-name") { editor.begin(PageField.Name) }
        }
    }
}

@Composable
private fun BioRow(page: VoiciPageUi, editor: PageEditState, t: VoiciPageTheme) {
    val bio = page.working?.profile?.bio.orEmpty()
    if (editor.editing == PageField.Bio) {
        val focus = remember { FocusRequester() }
        LaunchedEffect(Unit) { focus.requestFocus() }
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            OutlinedTextField(
                value = editor.bio,
                onValueChange = { if (cps(it) <= 280) editor.bio = it },
                label = { Text(stringResource(R.string.voici_bio)) },
                minLines = 2,
                maxLines = 6,
                supportingText = { Text(stringResource(R.string.voici_counter, cps(editor.bio), 280)) },
                colors = themedFieldColors(t),
                modifier = Modifier.fillMaxWidth().focusRequester(focus).testTag("page-bio"),
            )
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) { DoneButton(t, editor) }
        }
    } else {
        Row(Modifier.widthIn(max = 420.dp), verticalAlignment = Alignment.CenterVertically) {
            if (bio.isEmpty()) {
                Text(stringResource(R.string.voici_add_bio), color = t.muted, modifier = Modifier.weight(1f, fill = false))
            } else {
                Text(bio, color = t.inkSoft, textAlign = TextAlign.Center, modifier = Modifier.weight(1f, fill = false).testTag("page-bio-text"))
            }
            if (editor.editing == null) pencil(t, stringResource(R.string.voici_edit_bio), "page-edit-bio") { editor.begin(PageField.Bio) }
        }
    }
}

@Composable
private fun LinkRow(l: VoiciProfileLink, t: VoiciPageTheme) {
    val mail = l.url.startsWith("mailto:")
    Row(
        Modifier.fillMaxWidth().heightIn(min = 64.dp).clip(RoundedCornerShape(6.dp)).background(t.surface)
            .border(1.dp, t.rule, RoundedCornerShape(6.dp)).padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Box(Modifier.size(40.dp).clip(CircleShape).background(t.canvas).border(1.dp, t.rule, CircleShape), contentAlignment = Alignment.Center) {
            Icon(if (mail) Icons.Outlined.Email else Icons.Outlined.Link, contentDescription = null, tint = t.ink, modifier = Modifier.size(18.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(l.label, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(VoiciText.voiciUrlHost(l.url) ?: l.url.removePrefix("mailto:"), color = t.muted, fontFamily = FontFamily.Monospace, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Icon(Icons.Outlined.NorthEast, contentDescription = null, tint = t.muted, modifier = Modifier.size(16.dp))
    }
}

@Composable
private fun PostsBlock(center: VoiciCenter, page: VoiciPageUi, t: VoiciPageTheme, nav: NavController) {
    val posts = page.working?.chunks?.flatten()?.sortedByDescending { it.createdAt }.orEmpty()
    Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(
            stringResource(R.string.voici_posts).uppercase(),
            color = t.muted,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            letterSpacing = 1.5.sp,
            modifier = Modifier.weight(1f).semantics { heading() },
        )
        Row(
            Modifier.heightIn(min = 48.dp).padding(vertical = 6.dp).clip(RoundedCornerShape(50)).background(t.fill)
                .clickable { nav.navigate("post/new") }.padding(horizontal = 14.dp).testTag("page-new-post-open"),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Icon(Icons.Outlined.Add, contentDescription = null, tint = t.onFill, modifier = Modifier.size(18.dp))
            Text(stringResource(R.string.voici_new_post), color = t.onFill, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.labelLarge)
        }
    }
    if (posts.isEmpty()) {
        HorizontalDivider(thickness = 1.dp, color = t.rule)
        Text(stringResource(R.string.voici_no_posts), color = t.muted, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 16.dp))
    }
    posts.forEach { p -> PostRow(center, page, p, t, nav) }
    Spacer(Modifier.size(6.dp))
}

@Composable
private fun PostRow(center: VoiciCenter, page: VoiciPageUi, post: VoiciPost, t: VoiciPageTheme, nav: NavController) {
    val pending = post.id in page.pendingPostIds
    val scope = rememberCoroutineScope()
    var menu by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    HorizontalDivider(thickness = 1.dp, color = t.rule)
    Column(
        Modifier.fillMaxWidth().alpha(if (pending) 0.55f else 1f).padding(start = 18.dp, end = 6.dp, top = 8.dp, bottom = 14.dp)
            .testTag(if (pending) "page-post-pending" else "page-post"),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Text(DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(post.createdAt)), color = t.muted, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            if (pending) {
                Text(
                    stringResource(if (page.canPublish) R.string.voici_not_published_yet else R.string.voici_waiting_for_admin),
                    color = t.muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f).testTag("page-pending-note"),
                )
            } else {
                Spacer(Modifier.weight(1f))
            }
            Box {
                IconButton(onClick = { menu = true }, modifier = Modifier.testTag("page-post-menu")) {
                    Icon(Icons.Outlined.MoreHoriz, contentDescription = stringResource(R.string.voici_post_options), tint = t.muted)
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.voici_edit)) },
                        leadingIcon = { Icon(Icons.Outlined.Edit, contentDescription = null) },
                        onClick = { menu = false; nav.navigate("post/${post.id}") },
                        modifier = Modifier.testTag("page-post-edit"),
                    )
                    if (post.links.any { it.card != null }) DropdownMenuItem(
                        text = { Text(stringResource(R.string.voici_remove_link_cards)) },
                        leadingIcon = { Icon(Icons.Outlined.LinkOff, contentDescription = null) },
                        onClick = {
                            menu = false
                            scope.launch { center.edit("post-edit", post = post.copy(links = post.links.map { VoiciPostLink(it.url, null) }, editedAt = System.currentTimeMillis())) }
                        },
                        modifier = Modifier.testTag("page-post-remove-cards"),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.voici_delete), color = MaterialTheme.colorScheme.error) },
                        leadingIcon = { Icon(Icons.Outlined.Delete, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
                        onClick = { menu = false; deleting = true },
                        modifier = Modifier.testTag("page-post-delete"),
                    )
                }
            }
        }
        // Reposts and quotes name their original by its page's current name (a pageId survives a rename, §15.1).
        val meta by center.pageMeta.collectAsState()
        post.repost?.let { Text(stringResource(R.string.voici_reposted_from, meta.refName(it)), color = t.muted, style = MaterialTheme.typography.labelSmall) }
        Text(post.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(end = 12.dp))
        post.quote?.let { Text(stringResource(R.string.voici_quoting, meta.refName(it)), color = t.muted, style = MaterialTheme.typography.labelSmall) }
        post.links.forEach { l -> l.card?.let { LinkCard(center, it, l.url, t) } }
        val quoted = if (com.flagshipserver.app.BuildConfig.VOICI_COMMENTS && !pending) meta.quotedBy[post.id] ?: 0L else 0L
        if (quoted > 0) Text(stringResource(R.string.voici_quoted_by, quoted.toInt()), color = t.muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.testTag("page-post-quoted-by"))
    }
    if (deleting) AlertDialog(
        onDismissRequest = { deleting = false },
        title = { Text(stringResource(R.string.voici_delete_post_title)) },
        confirmButton = {
            FSGhostButton(stringResource(R.string.voici_delete), {
                deleting = false
                scope.launch { center.edit("post-delete", postId = post.id) }
            }, modifier = Modifier.testTag("post-delete-confirm"))
        },
        dismissButton = { FSGhostButton(stringResource(R.string.voici_cancel), { deleting = false }) },
    )
}

@Composable
private fun LinkCard(center: VoiciCenter, card: VoiciCard, url: String, t: VoiciPageTheme) {
    Row(
        Modifier.fillMaxWidth().padding(end = 12.dp).clip(RoundedCornerShape(6.dp)).background(t.surface).border(1.dp, t.rule, RoundedCornerShape(6.dp)).padding(8.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        center.image(card.image)?.let { b ->
            val bmp = remember(b) { runCatching { BitmapFactory.decodeByteArray(b, 0, b.size)?.asImageBitmap() }.getOrNull() }
            if (bmp != null) Image(bmp, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.size(width = 72.dp, height = 54.dp).clip(RoundedCornerShape(4.dp)))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(card.title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (card.description.isNotEmpty()) Text(card.description, color = t.muted, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(card.site.ifEmpty { VoiciText.voiciUrlHost(url) ?: "" }, color = t.muted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
        }
    }
}

/** The page's links: reorder, remove, add (at most VOICI_PROFILE_MAX_LINKS). Recorded as a draft when it closes. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EditLinksSheet(initial: List<VoiciProfileLink>, onDismiss: (List<VoiciProfileLink>) -> Unit) {
    val links = remember { mutableStateListOf(*initial.toTypedArray()) }
    var adding by remember { mutableStateOf(false) }
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = { onDismiss(links.toList()) }, sheetState = state, modifier = Modifier.testTag("page-links-sheet")) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = FS.space.s4).navigationBarsPadding(), verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.voici_links), style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f).semantics { heading() })
                FSGhostButton(stringResource(R.string.voici_done), { onDismiss(links.toList()) }, modifier = Modifier.testTag("page-links-done"))
            }
            links.forEachIndexed { i, l ->
                Row(Modifier.fillMaxWidth().testTag("page-link-$i"), verticalAlignment = Alignment.CenterVertically) {
                    Icon(if (l.url.startsWith("mailto:")) Icons.Outlined.Email else Icons.Outlined.Link, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Column(Modifier.weight(1f).padding(start = FS.space.s3)) {
                        Text(l.label, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(VoiciText.voiciUrlHost(l.url) ?: l.url.removePrefix("mailto:"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    IconButton(onClick = { links.add(i - 1, links.removeAt(i)) }, enabled = i > 0) { Icon(Icons.Outlined.ArrowUpward, contentDescription = stringResource(R.string.voici_move_up)) }
                    IconButton(onClick = { links.add(i + 1, links.removeAt(i)) }, enabled = i < links.size - 1) { Icon(Icons.Outlined.ArrowDownward, contentDescription = stringResource(R.string.voici_move_down)) }
                    IconButton(onClick = { links.removeAt(i) }, modifier = Modifier.testTag("page-link-remove-$i")) { Icon(Icons.Outlined.Close, contentDescription = stringResource(R.string.voici_remove)) }
                }
            }
            if (links.size < VoiciPage.VOICI_PROFILE_MAX_LINKS) {
                FSRow(title = stringResource(R.string.voici_add_link), icon = Icons.Outlined.Add, iconTint = FS.colors.accentText, titleColor = FS.colors.accentText, onClick = { adding = true }, modifier = Modifier.testTag("page-add-link"))
            }
            Spacer(Modifier.size(FS.space.s4))
        }
    }
    if (adding) AddLinkDialog(links, onDismiss = { adding = false }) { links.add(it); adding = false }
}

@Composable
private fun AddLinkDialog(existing: List<VoiciProfileLink>, onDismiss: () -> Unit, onAdd: (VoiciProfileLink) -> Unit) {
    var label by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("https://") }
    var problem by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.voici_add_link)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                OutlinedTextField(value = label, onValueChange = { if (cps(it) <= 40) label = it }, label = { Text(stringResource(R.string.voici_link_label)) }, singleLine = true, modifier = Modifier.fillMaxWidth().testTag("link-label"))
                OutlinedTextField(
                    value = url, onValueChange = { if (it.length <= 512) url = it }, label = { Text(stringResource(R.string.voici_link_url)) }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Uri),
                    supportingText = { VoiciText.voiciUrlHost(url.trim())?.let { Text(it) } },
                    modifier = Modifier.fillMaxWidth().testTag("link-url"),
                )
                problem?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("link-problem")) }
            }
        },
        confirmButton = {
            FSGhostButton(stringResource(R.string.voici_add), {
                val u = url.trim()
                val mailto = u.startsWith("mailto:")
                val l = VoiciText.prepareVoiciText(VoiciTextField.linkLabel, label.trim().ifEmpty { VoiciText.voiciUrlHost(u) ?: "" }.take(40))
                problem = when {
                    VoiciText.checkVoiciLinkUrl(u, true) != null -> FSStrings.get(R.string.voici_link_invalid)
                    mailto && existing.any { it.url.startsWith("mailto:") } -> FSStrings.get(R.string.voici_one_email_link)
                    l !is VoiciOutcome.Ok -> FSStrings.get(R.string.voici_link_label_problem)
                    else -> null
                }
                if (problem == null && l is VoiciOutcome.Ok) onAdd(VoiciProfileLink(u, l.value, if (mailto) null else VoiciText.voiciLinkSite(u)))
            }, modifier = Modifier.testTag("link-add"))
        },
        dismissButton = { FSGhostButton(stringResource(R.string.voici_cancel), onDismiss) },
    )
}

// ── Social options ──────────────────────────────────────────────────────────

/** Social options, behind the title row's ⋯: the theme, the link, Accept messages, the visitor-side settings and Turn off social features. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PageOptionsSheet(
    center: VoiciCenter,
    page: VoiciPageUi,
    flow: PagePublicFlow,
    editor: PageEditState,
    nav: NavController,
    onDismiss: () -> Unit,
    onError: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val toasts = LocalToastCenter.current
    var confirmRotate by remember { mutableStateOf(false) }
    var rules by remember { mutableStateOf(false) }
    val url = "https://voi.ci/${page.username}"
    val working = page.working
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = state, modifier = Modifier.testTag("page-options-sheet")) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = FS.space.s4).navigationBarsPadding(), verticalArrangement = Arrangement.spacedBy(FS.space.s3)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.voici_page_options), style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f).semantics { heading() })
                FSGhostButton(stringResource(R.string.voici_done), onDismiss, modifier = Modifier.testTag("page-options-done"))
            }
            FSGroup(header = stringResource(R.string.voici_theme)) {
                Row(Modifier.fillMaxWidth().padding(FS.space.s3).testTag("page-theme"), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    VoiciPageTheme.ids.forEach { id ->
                        val t = VoiciPageTheme.of(id, appIsDark())
                        val on = working?.profile?.theme == id
                        Box(
                            Modifier.weight(1f).heightIn(min = 60.dp).clip(RoundedCornerShape(12.dp)).background(t.canvas)
                                .border(if (on) 2.5.dp else 1.dp, if (on) MaterialTheme.colorScheme.onSurface else t.ruleStrong, RoundedCornerShape(12.dp))
                                .clickable { scope.launch { editor.commit { it.copy(theme = id) } } }
                                .semantics { selected = on }
                                .testTag("page-theme-$id"),
                            contentAlignment = Alignment.Center,
                        ) { Text(VoiciPageTheme.label(id), color = t.ink, fontWeight = FontWeight.SemiBold) }
                    }
                }
            }
            if (page.isPublic) {
                FSGroup {
                    FSRow(title = stringResource(R.string.voici_copy_link), onClick = {
                        (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("voi.ci", url))
                        toasts.success(FSStrings.get(R.string.voici_link_copied))
                    }, modifier = Modifier.testTag("page-copy-link"))
                    FSDivider(0.dp)
                    FSRow(title = stringResource(R.string.voici_share), onClick = {
                        context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, url), null))
                    }, modifier = Modifier.testTag("page-share"))
                }
                Text(url, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = FS.space.s4))
            }
            FSGroup {
                FSRow(
                    title = stringResource(R.string.voici_accept_messages),
                    subtitle = if (page.pendingAccepts) stringResource(if (page.canPublish) R.string.voici_not_published_yet else R.string.voici_waiting_for_admin) else null,
                    trailing = {
                        Switch(
                            checked = working?.acceptsMessages == 1,
                            onCheckedChange = { on -> scope.launch { center.edit("accept-messages", accepts = if (on) 1 else 0) } },
                            modifier = Modifier.testTag("page-accept-messages"),
                        )
                    },
                )
            }
            Text(stringResource(R.string.voici_accept_messages_body), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = FS.space.s4))
            if (page.isPublic) {
                // Owner decision 2026-11-17: hidden from search engines unless this is on (a publish of its own).
                FSGroup {
                    FSRow(
                        title = stringResource(R.string.voici_search_engines),
                        subtitle = if (page.canPublish) null else stringResource(R.string.voici_calls_admin_only),
                        trailing = {
                            Switch(
                                checked = page.showInSearch,
                                enabled = page.canPublish && !page.publishing,
                                onCheckedChange = { on ->
                                    scope.launch {
                                        if (!center.setShowInSearch(on, FSStrings.get(R.string.voici_publish_reason))) {
                                            center.page.value.error?.let { onError(VoiciCopy.publishError(it)) }
                                        }
                                    }
                                },
                                modifier = Modifier.testTag("page-search"),
                            )
                        },
                    )
                }
                Text(stringResource(R.string.voici_search_engines_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = FS.space.s4).testTag("page-search-note"))
            }
            VoiciCallsSettings(center, page, onError)
            val canRotate = page.canPublish && page.publishedSeq > 0
            FSGroup {
                FSRow(title = stringResource(R.string.voici_sites), onClick = { onDismiss(); nav.navigate("signed-in-sites") }, modifier = Modifier.testTag("messages-settings-sites"))
                if (canRotate) {
                    FSDivider(0.dp)
                    FSRow(title = stringResource(R.string.voici_rotate), onClick = { confirmRotate = true }, modifier = Modifier.testTag("messages-settings-rotate"))
                }
                FSDivider(0.dp)
                FSRow(title = stringResource(R.string.voici_rules_open), onClick = { rules = true }, modifier = Modifier.testTag("messages-settings-rules"))
            }
            if (canRotate) Text(stringResource(R.string.voici_rotate_footer), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = FS.space.s4))
            if (page.canPublish && page.isPublic) {
                FSGroup {
                    FSRow(
                        title = stringResource(R.string.voici_remove_page),
                        titleColor = MaterialTheme.colorScheme.error,
                        onClick = { onDismiss(); flow.turnOff = true; flow.confirmRemove = true },
                        modifier = Modifier.testTag("page-remove"),
                    )
                }
            }
            Spacer(Modifier.size(FS.space.s4))
        }
    }
    if (confirmRotate) AlertDialog(
        onDismissRequest = { confirmRotate = false },
        title = { Text(stringResource(R.string.voici_rotate_confirm_title)) },
        text = { Text(stringResource(R.string.voici_rotate_confirm_body)) },
        confirmButton = {
            FSGhostButton(stringResource(R.string.voici_rotate_short), {
                confirmRotate = false
                scope.launch {
                    if (center.rotateInbox(FSStrings.get(R.string.voici_publish_reason))) toasts.success(FSStrings.get(R.string.voici_rotate_done))
                    else center.page.value.error?.let { onError(VoiciCopy.publishError(it)) }
                }
            }, modifier = Modifier.testTag("messages-rotate-confirm"))
        },
        dismissButton = { FSGhostButton(stringResource(R.string.voici_cancel), { confirmRotate = false }) },
    )
    if (rules) VoiciRulesDialog(onAgree = { rules = false; scope.launch { center.acceptRules() } }, onDismiss = { rules = false })
}

// ── the publish bar ───────────────────────────────────────────────────────

/**
 * Only while something is unpublished: "N changes not published · Publish", spinning while it publishes; on a
 * device that can't sign the page, "Waiting for an admin device to publish" and no button.
 */
@Composable
fun PagePublishBar(page: VoiciPageUi, unpublished: Int, onPublish: () -> Unit) {
    if (unpublished <= 0 && !page.publishing) return
    val bg = MaterialTheme.colorScheme.inverseSurface
    val fg = MaterialTheme.colorScheme.inverseOnSurface
    Box(Modifier.fillMaxWidth().padding(horizontal = FS.space.s4, vertical = FS.space.s2)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 56.dp).shadow(10.dp, RoundedCornerShape(50)).clip(RoundedCornerShape(50)).background(bg)
                .padding(start = 20.dp, end = 6.dp, top = 6.dp, bottom = 6.dp).testTag("page-publish-bar"),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(FS.space.s3),
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (page.publishing) stringResource(R.string.voici_publishing_page) else pluralStringResource(R.plurals.voici_changes_pending, unpublished, unpublished),
                    color = fg,
                    style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold),
                    modifier = Modifier.testTag("page-pending-count"),
                )
                if (!page.canPublish) {
                    Text(stringResource(R.string.voici_waiting_for_admin), color = fg.copy(alpha = 0.8f), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("page-waiting-admin"))
                }
            }
            if (page.canPublish) {
                Box(
                    Modifier.heightIn(min = 44.dp).widthIn(min = 104.dp).clip(RoundedCornerShape(50)).background(FS.colors.fill)
                        .clickable(enabled = !page.publishing, onClick = onPublish).padding(horizontal = 18.dp).testTag("page-publish"),
                    contentAlignment = Alignment.Center,
                ) {
                    if (page.publishing) CircularProgressIndicator(color = FS.colors.onAccent, strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                    else Text(stringResource(R.string.voici_publish), color = FS.colors.onAccent, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

// ── Inbox / Requests ──────────────────────────────────────────────────────

@Composable
private fun SocialConversations(
    center: VoiciCenter,
    ui: com.flagshipserver.app.core.voici.VoiciMessagesUi,
    nav: NavController,
    requests: Boolean,
    openInPane: ((String) -> Unit)? = null,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val showRequests = requests
    val replies by center.replyNotices.collectAsState()
    val outgoing by com.flagshipserver.app.calls.VoiciOutgoingCalls.current.collectAsState()
    outgoing?.let { VoiciOutgoingCallPanel(it) }
    if (!showRequests) FSGroup {
        FSRow(
            title = stringResource(R.string.voici_my_conversations),
            icon = Icons.Outlined.ChatBubbleOutline,
            onClick = { nav.navigate("visitor-threads") },
            modifier = Modifier.testTag("messages-visitor-threads"),
        )
    }
    if (replies.isNotEmpty() && !showRequests) {
        FSGroup {
            replies.forEach { n ->
                FSRow(
                    title = stringResource(R.string.voici_reply_notice, n.username),
                    icon = Icons.AutoMirrored.Outlined.Reply,
                    iconTint = FS.colors.accent,
                    trailing = { VoiciCallButtons(com.flagshipserver.app.calls.VoiciCallTarget(n.username, n.pageId), "reply-notice-call") },
                    onClick = {
                        scope.launch { center.openedReply(n) }
                        runCatching {
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse("${com.flagshipserver.app.core.Endpoints.voiciOrigin}/${n.username}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                            )
                        }
                    },
                    modifier = Modifier.testTag("messages-reply-notice"),
                )
            }
        }
        Text(stringResource(R.string.voici_reply_footer), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    val list = if (showRequests) ui.requests else ui.accepted
    if (list.isEmpty()) {
        val page by center.page.collectAsState()
        val messagesOn = page.isPublic && page.published?.acceptsMessages == 1
        FSEmptyState(
            title = stringResource(
                when {
                    showRequests -> R.string.voici_empty_requests
                    messagesOn -> R.string.voici_empty_messages_on
                    else -> R.string.voici_empty_messages_options
                },
            ),
            icon = Icons.Outlined.ChatBubbleOutline,
            modifier = Modifier.testTag("messages-empty"),
        )
    } else {
        FSGroup {
            list.forEachIndexed { i, c ->
                ConversationRow(c, ui.name(c, VoiciCopy::visitorName), ui.unread(c)) {
                    openInPane?.invoke("thread/${c.conv}") ?: nav.navigate("thread/${c.conv}")
                }
                if (i < list.size - 1) FSDivider(0.dp)
            }
        }
    }
    ui.error?.let { Text(VoiciCopy.sendError(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
}

/**
 * A sample account's tab: its page is the operator's example, shown read only (VoiciDemoPage). No editor, no
 * conversations, no Page options: the device holds none of the account's keys.
 */
@Composable
private fun DemoSocialScreen(center: VoiciCenter, username: String) {
    val demo by center.demoPage.collectAsState()
    val scope = rememberCoroutineScope()
    var refreshing by remember { mutableStateOf(false) }
    LaunchedEffect(username) { if (username.isNotEmpty()) center.refreshDemoPage(username) }
    FSScreen(
        title = stringResource(R.string.voici_your_page),
        titleTag = "social-title",
        onRefresh = {
            scope.launch {
                refreshing = true
                center.refreshDemoPage(username)
                refreshing = false
            }
        },
        refreshing = refreshing,
    ) {
        DemoPageHeaderCard(demo?.takeIf { it.username == username.lowercase() } ?: com.flagshipserver.app.core.voici.VoiciDemoPageUi(username.lowercase()))
    }
}

/** The Social tab's icon in the bottom bar (a plain outline person). */
val SocialTabIcon = Icons.Outlined.Person
