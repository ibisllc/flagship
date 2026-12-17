package com.flagshipserver.app.ui.screens.desk

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import com.flagshipserver.app.R
import com.flagshipserver.app.desk.DeskEditorViewModel
import com.flagshipserver.app.desk.LiveDeskPageStore
import com.flagshipserver.app.desk.PageSigner
import com.flagshipserver.app.keystore.DeskInboxKeys
import com.flagshipserver.app.keystore.OrgSeatRecord
import com.flagshipserver.app.viewmodels.OrgRuntime

/** The company page editor for one org seat: page, one slide, preview. */
@Composable
fun DeskPageRoute(rt: OrgRuntime, seat: OrgSeatRecord, onBack: () -> Unit) {
    val context = LocalContext.current
    val reason = stringResource(R.string.desk_publish)
    val vm = viewModel(key = "desk-page-${seat.id}") {
        val signer = PageSigner(seat.orgId, seat.seatId, seat.keyId, seat.orgName, seat.genesisHash) { p, m -> rt.keys.sign(seat, p, m) }
        val inbox = DeskInboxKeys(context.applicationContext)
        DeskEditorViewModel(LiveDeskPageStore(rt.client, signer, { inbox.seed(seat.orgId) }, { rt.umk(reason).fill(0) })) { "s${System.nanoTime()}" }
    }
    val ui by vm.ui.collectAsState()
    // Coming back keeps unpublished edits; only a clean editor reads again.
    LaunchedEffect(vm) { if (!ui.dirty) vm.load() }
    var slide by rememberSaveable { mutableStateOf<String?>(null) }
    var preview by rememberSaveable { mutableStateOf(false) }
    var index by remember { mutableIntStateOf(0) }
    BackHandler(slide != null || preview) { slide = null; preview = false }
    val draft = ui.draft
    val open = draft?.slides?.firstOrNull { it.id == slide }
    val address = "voi.ci/${seat.orgName}"
    when {
        draft != null && open != null -> DeskSlideEditScreen(open, draft.theme, draft.businessName, vm::slide, { vm.remove(open.id); slide = null }, { slide = null })
        draft != null && preview -> DeskPreviewScreen(ui, index, { index = it }, { preview = false })
        else -> DeskPageEditorScreen(
            ui, address,
            EditorActions(
                onBack = onBack, onName = vm::businessName, onAbout = vm::about, onHours = vm::hours, onLimits = vm::limits,
                onRetry = vm::load,
                onCopyLink = { context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(address, "https://$address")) },
                onShareLink = {
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "https://$address")
                    context.startActivity(Intent.createChooser(send, null))
                },
                onBlock = vm::block, onTheme = vm::theme,
                onOpenSlide = { slide = it },
                onAddSlide = { slide = vm.addSlide(it) },
                onMove = vm::move, onPreview = { preview = true }, onPublish = vm::publish,
            ),
        )
    }
}
