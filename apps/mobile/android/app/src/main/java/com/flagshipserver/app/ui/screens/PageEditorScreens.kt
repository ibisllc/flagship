// A post's editor (docs/social-tab.md): New post and a post's Edit, opened from the Social tab's Profile. The post is a
// draft, grayed on the page until it is published; link previews are fetched here. Also the one-time rules dialog.

package com.flagshipserver.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.LocalToastCenter
import com.flagshipserver.app.core.voici.VoiciCard
import com.flagshipserver.app.core.voici.VoiciCopy
import com.flagshipserver.app.core.voici.VoiciJpeg
import com.flagshipserver.app.core.voici.VoiciOwner
import com.flagshipserver.app.core.voici.VoiciPageState
import com.flagshipserver.app.core.voici.VoiciPageUi
import com.flagshipserver.app.core.voici.VoiciPost
import com.flagshipserver.app.core.voici.VoiciPostLink
import com.flagshipserver.app.core.voici.VoiciCenter
import com.flagshipserver.app.core.DeepLink
import com.flagshipserver.app.core.voici.VoiciProfile
import com.flagshipserver.app.core.voici.VoiciProfileLink
import com.flagshipserver.app.core.voici.VoiciText
import com.flagshipserver.app.core.voici.VoiciTextField
import com.flagshipserver.app.ui.components.FSCard
import com.flagshipserver.app.ui.components.FSGhostButton
import com.flagshipserver.app.ui.components.FSNote
import com.flagshipserver.app.ui.components.FSPrimaryButton
import com.flagshipserver.app.ui.components.FSScreen
import com.flagshipserver.app.ui.components.FSSecondaryButton
import com.flagshipserver.app.ui.components.FSSectionHeader
import com.flagshipserver.app.ui.components.OutlinedTextField
import com.flagshipserver.app.ui.components.Switch
import com.flagshipserver.app.ui.theme.FS
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

private fun cps(s: String) = s.codePointCount(0, s.length)

/** "Page and message rules", once per device before the first publish or the first sign-in approval (§9.7). */
@Composable
fun VoiciRulesDialog(onAgree: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.voici_rules_title)) },
        text = { Text(stringResource(R.string.voici_rules_body)) },
        confirmButton = { FSGhostButton(stringResource(R.string.voici_rules_agree), onAgree, modifier = Modifier.testTag("voici-rules-agree")) },
        dismissButton = { FSGhostButton(stringResource(R.string.voici_cancel), onDismiss) },
    )
}

private class PostLinkDraft(val url: String, val host: String, card: VoiciCard?, var fetched: Boolean) {
    var card by mutableStateOf(card)
    var removed by mutableStateOf(false)
}

/** A repost or quote link waiting for the post editor (docs/voici-and-messages.md §15.7); taken once. */
object PendingRepost {
    var value: DeepLink.VoiciRepost? = null
}

/** The composer's "Allow comments" switch is sticky per device: the last choice, on the first time (§15). */
private const val ALLOW_COMMENTS_PREFS = "flagship.voici"
private const val ALLOW_COMMENTS_KEY = "allowComments"
private fun allowCommentsChoice(ctx: Context) = ctx.getSharedPreferences(ALLOW_COMMENTS_PREFS, Context.MODE_PRIVATE).getBoolean(ALLOW_COMMENTS_KEY, true)
private fun rememberAllowComments(ctx: Context, on: Boolean) = ctx.getSharedPreferences(ALLOW_COMMENTS_PREFS, Context.MODE_PRIVATE).edit().putBoolean(ALLOW_COMMENTS_KEY, on).apply()

@Composable
fun PostEditorScreen(nav: NavController, postId: String) {
    val center = LocalVoiciCenter.current ?: return
    val page by center.page.collectAsState()
    val existing = page.working?.chunks?.flatten()?.firstOrNull { it.id == postId }
    val scope = rememberCoroutineScope()
    val toasts = LocalToastCenter.current
    val context = LocalContext.current
    val commentsOn = com.flagshipserver.app.BuildConfig.VOICI_COMMENTS
    val repost = remember(postId) { if (postId == "new") PendingRepost.value.also { PendingRepost.value = null } else null }
    var allowComments by remember(postId) { mutableStateOf(existing?.comments ?: allowCommentsChoice(context)) }
    var showComments by remember { mutableStateOf(false) }
    if (repost != null && !repost.quote) {
        PlainRepostScreen(nav, center, repost.ref)
        return
    }
    val quote = existing?.quote ?: repost?.ref
    var text by remember(postId) { mutableStateOf(existing?.text ?: "") }
    var saving by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    val found = remember(text) { VoiciText.findVoiciLinks(text).map { it.url }.distinct().take(3) }
    val drafts = remember(postId) { HashMap<String, PostLinkDraft>() }
    existing?.links?.forEach { l -> if (l.url !in drafts) drafts[l.url] = PostLinkDraft(l.url, VoiciText.voiciUrlHost(l.url) ?: "", l.card, true) }

    FSScreen(title = stringResource(if (existing == null) R.string.voici_new_post else R.string.voici_edit), onBack = { nav.popBackStack() }, titleTag = "post-editor-title") {
        OutlinedTextField(
            value = text, onValueChange = { if (cps(it) <= 2000) text = it },
            label = { Text(stringResource(R.string.voici_post_text)) }, minLines = 5,
            supportingText = { Text(stringResource(R.string.voici_counter, cps(text), 2000)) },
            modifier = Modifier.fillMaxWidth().testTag("post-text"),
        )
        if (quote != null) Text(stringResource(R.string.voici_quoting, quote.u), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (commentsOn) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.voici_allow_comments), modifier = Modifier.weight(1f))
                Switch(checked = allowComments, onCheckedChange = { allowComments = it }, modifier = Modifier.testTag("post-allow-comments"))
            }
        }
        if (found.isNotEmpty()) {
            FSSectionHeader(stringResource(R.string.voici_post_links_found))
            found.forEach { url ->
                val d = drafts.getOrPut(url) { PostLinkDraft(url, VoiciText.voiciUrlHost(url) ?: "", null, false) }
                FSCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                        Icon(Icons.Outlined.Link, contentDescription = null)
                        Column(Modifier.weight(1f)) {
                            Text(d.card?.title ?: d.host, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                when {
                                    d.removed -> stringResource(R.string.voici_card_none)
                                    d.card != null -> d.card!!.site
                                    else -> url
                                },
                                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (!d.removed) FSGhostButton(stringResource(R.string.voici_remove_card), { d.removed = true; d.card = null })
                    }
                }
            }
            Text(stringResource(R.string.voici_card_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (saving) Text(stringResource(R.string.voici_card_fetching), style = MaterialTheme.typography.bodySmall)
        FSPrimaryButton(stringResource(R.string.voici_post_save), {
            val prepared = VoiciText.prepareVoiciText(VoiciTextField.postText, text.trim())
            val t = prepared.valueOrNull()
            if (t == null) {
                toasts.error(VoiciCopy.sendError(prepared.code))
                return@FSPrimaryButton
            }
            saving = true
            scope.launch {
                val links = VoiciText.findVoiciLinks(t).map { it.url }.distinct().take(3).map { url ->
                    val d = drafts[url]
                    val card = when {
                        d?.removed == true -> null
                        d?.fetched == true -> d.card
                        else -> withContext(Dispatchers.IO) { center.fetchCard(url) }
                    }
                    VoiciPostLink(url, card)
                }
                val now = System.currentTimeMillis()
                val comments = if (commentsOn) allowComments else existing?.comments == true
                if (commentsOn) rememberAllowComments(context, allowComments)
                if (existing == null) center.edit("post-add", post = VoiciPost(VoiciOwner.randomHex(16), now, null, t, links, comments = comments, quote = quote))
                else center.edit("post-edit", post = existing.copy(text = t, links = links, editedAt = now, comments = comments))
                saving = false
                nav.popBackStack()
            }
        }, enabled = !saving && text.isNotBlank(), block = true, modifier = Modifier.testTag("post-save"))
        if (commentsOn && existing != null && postId !in page.pendingPostIds && (existing.comments || existing.quote != null)) {
            FSGhostButton(stringResource(R.string.voici_comments), { showComments = true }, modifier = Modifier.testTag("post-comments"))
        }
        if (existing != null) FSGhostButton(stringResource(R.string.voici_delete_post), { deleting = true }, modifier = Modifier.testTag("post-delete"))
    }
    if (showComments && existing != null) PostCommentsDialog(center, existing.id, existing.comments) { showComments = false }
    if (deleting && existing != null) AlertDialog(
        onDismissRequest = { deleting = false },
        title = { Text(stringResource(R.string.voici_delete_post_title)) },
        confirmButton = {
            FSGhostButton(stringResource(R.string.voici_delete), {
                deleting = false
                scope.launch { center.edit("post-delete", postId = existing.id); nav.popBackStack() }
            }, modifier = Modifier.testTag("post-delete-confirm"))
        },
        dismissButton = { FSGhostButton(stringResource(R.string.voici_cancel), { deleting = false }) },
    )
}

/** A plain repost (§15.1): the original as it is on its page, with its comments; nothing of the owner's own. */
@Composable
private fun PlainRepostScreen(nav: NavController, center: VoiciCenter, ref: com.flagshipserver.app.core.voici.VoiciPostRef) {
    val scope = rememberCoroutineScope()
    FSScreen(title = stringResource(R.string.voici_repost), onBack = { nav.popBackStack() }, titleTag = "repost-title") {
        Text(stringResource(R.string.voici_repost_from, ref.u), style = MaterialTheme.typography.bodyMedium)
        Text(stringResource(R.string.voici_repost_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FSPrimaryButton(stringResource(R.string.voici_repost), {
            scope.launch {
                center.edit("post-add", post = VoiciPost(VoiciOwner.randomHex(16), System.currentTimeMillis(), null, "", emptyList(), repost = ref))
                nav.popBackStack()
            }
        }, block = true, modifier = Modifier.testTag("repost-save"))
    }
}

/** Why the owner's own comment didn't go. */
private fun ownerCommentProblem(code: String): String = when (code) {
    "too-short" -> FSStrings.get(R.string.voici_comment_write_first)
    "too-long" -> FSStrings.get(R.string.voici_comment_too_long)
    "rate-limited" -> FSStrings.get(R.string.voici_comment_too_many)
    "not-nfc", "control", "bidi", "bom", "surrogate", "edge-invisible" -> FSStrings.get(R.string.voici_comment_bad_chars)
    else -> FSStrings.get(R.string.voici_comment_send_failed)
}

/** A post's comments as visitors see them, each with Delete and Block author (§15.3), and the owner's own composer. */
@Composable
private fun PostCommentsDialog(center: VoiciCenter, postId: String, takesComments: Boolean, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    val toasts = LocalToastCenter.current
    var loaded by remember { mutableStateOf<VoiciCenter.VoiciPostComments?>(null) }
    var failed by remember { mutableStateOf(false) }
    var round by remember { mutableStateOf(0) }
    var ownerText by remember { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    val page by center.page.collectAsState()
    val ownerName = page.working?.profile?.displayName?.takeIf { it.isNotBlank() } ?: page.username
    LaunchedEffect(round) {
        val r = center.loadComments(postId)
        loaded = r
        failed = r == null
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.voici_comments)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                val l = loaded
                when {
                    failed -> Text(stringResource(R.string.voici_comments_load_failed))
                    l == null -> Text(stringResource(R.string.voici_comments_loading))
                    l.removed -> Text(stringResource(R.string.voici_post_removed_by_flagship))
                    else -> {
                        if (l.quotedBy > 0) Text(stringResource(R.string.voici_quoted_by, l.quotedBy.toInt()), style = MaterialTheme.typography.labelSmall)
                        if (l.items.isEmpty()) Text(stringResource(R.string.voici_comments_none))
                        l.items.forEach { c ->
                            FSCard(modifier = Modifier.testTag(if (c.owner) "page-comment-owner" else "page-comment")) {
                                if (c.owner) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s2), verticalAlignment = Alignment.CenterVertically) {
                                        Text(ownerName, style = MaterialTheme.typography.labelMedium)
                                        Text(stringResource(R.string.voici_comment_author), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                } else {
                                    Text(VoiciCopy.visitorName(c.from), style = MaterialTheme.typography.labelMedium)
                                }
                                Text(c.text, style = MaterialTheme.typography.bodyMedium)
                                Row(horizontalArrangement = Arrangement.spacedBy(FS.space.s2)) {
                                    FSGhostButton(stringResource(R.string.voici_delete), {
                                        scope.launch {
                                            if (center.deleteComment(postId, c.msgId) != null) toasts.error(FSStrings.get(R.string.voici_comment_delete_failed)) else round++
                                        }
                                    })
                                    if (!c.owner) FSGhostButton(stringResource(R.string.voici_block_author), {
                                        scope.launch {
                                            if (center.blockCommenter(postId, c) != null) toasts.error(FSStrings.get(R.string.voici_comment_block_failed)) else round++
                                        }
                                    })
                                }
                            }
                        }
                        if (takesComments) {
                            OutlinedTextField(
                                value = ownerText, onValueChange = { ownerText = it },
                                label = { Text(stringResource(R.string.voici_comment_write)) }, minLines = 2,
                                modifier = Modifier.fillMaxWidth().testTag("page-owner-comment"),
                            )
                            FSGhostButton(stringResource(R.string.voici_comment_send), {
                                sending = true
                                scope.launch {
                                    val problem = center.postOwnerComment(postId, ownerText.trim())
                                    sending = false
                                    if (problem != null) toasts.error(ownerCommentProblem(problem)) else {
                                        ownerText = ""
                                        round++
                                    }
                                }
                            }, enabled = !sending && ownerText.isNotBlank(), modifier = Modifier.testTag("page-owner-comment-send"))
                        }
                    }
                }
            }
        },
        confirmButton = { FSGhostButton(stringResource(R.string.voici_done), onDismiss) },
    )
}
