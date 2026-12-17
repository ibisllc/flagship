package com.flagshipserver.app.desk

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.flagshipserver.app.ui.screens.desk.DeskJoinUi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** A rep's phone asking to be added. [check] is polled while the code is on screen. */
class DeskJoinViewModel(private val store: DeskPhoneStore, private val client: DeskOrgClient) : ViewModel() {
    private val _ui = MutableStateFlow(DeskJoinUi(account = store.asked?.second, code = store.asked?.let { store.joinCode }))
    val ui: StateFlow<DeskJoinUi> = _ui
    private val _added = MutableStateFlow(store.profile != null)
    val added: StateFlow<Boolean> = _added
    private var scanned: Pair<String, String>? = store.asked

    fun scan(text: String) {
        val invite = DeskInviteCode.parse(text)
        scanned = invite
        _ui.value = if (invite == null) DeskJoinUi(failed = true) else DeskJoinUi(account = invite.second)
    }

    fun send(name: String) {
        val (orgId, account) = scanned ?: return
        if (name.isBlank() || _ui.value.busy) return
        _ui.update { it.copy(busy = true, failed = false) }
        viewModelScope.launch {
            runCatching { client.askToJoin(orgId, store.desk, store.deskPub, store.kemPub, name, store::sign) }
                .onSuccess {
                    store.ask(orgId, account)
                    _ui.value = DeskJoinUi(account = account, code = store.joinCode)
                }
                .onFailure { _ui.update { it.copy(busy = false, failed = true) } }
        }
    }

    suspend fun check() {
        val (orgId, _) = store.asked ?: return
        val got = runCatching { client.status(orgId, store.desk, store::sign) }.getOrNull() ?: return
        store.joined(repId = got.second, name = got.third)
        _added.value = true
    }

    fun startOver() {
        store.forget()
        scanned = null
        _added.value = false
        _ui.value = DeskJoinUi()
    }
}
