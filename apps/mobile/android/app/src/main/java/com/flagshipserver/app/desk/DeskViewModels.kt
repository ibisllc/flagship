package com.flagshipserver.app.desk

import com.flagshipserver.app.core.voici.VoiciCallHours
import com.flagshipserver.app.core.voici.VoiciCallHoursSettings
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class DeskHomeUi(
    val org: DeskOrg? = null,
    val clockedInSince: Long? = null,
    val queue: QueueState = QueueState(0),
    val team: List<Colleague> = emptyList(),
    val calls: List<CallRecord> = emptyList(),
    val shifts: List<Shift> = emptyList(),
    val busy: Boolean = false,
    val failed: Boolean = false,
)

class DeskHomeViewModel(private val repo: DeskRepository) : ViewModel() {
    private val _ui = MutableStateFlow(DeskHomeUi())
    val ui: StateFlow<DeskHomeUi> = _ui.asStateFlow()

    fun load() {
        viewModelScope.launch { refresh() }
    }

    private suspend fun refresh() {
        runCatching {
            val shifts = repo.myShifts()
            _ui.update {
                it.copy(
                    org = repo.org(), queue = repo.queue(), calls = repo.calls(), shifts = shifts, team = repo.team(),
                    clockedInSince = shifts.firstOrNull { s -> s.endedAt == null }?.startedAt, busy = false, failed = false,
                )
            }
        }.onFailure { _ui.update { it.copy(busy = false, failed = true) } }
    }

    /** The phone counts as clocked in only once `.com` has the record, so nothing changes until it answers. */
    fun setClockedIn(on: Boolean) {
        if (_ui.value.busy) return
        _ui.update { it.copy(busy = true, failed = false) }
        viewModelScope.launch {
            runCatching { repo.setClockedIn(on) }
                .onSuccess { refresh() }
                .onFailure { _ui.update { u -> u.copy(busy = false, failed = true) } }
        }
    }
}

enum class CallTab { SCRIPT, SLIDES, FORM }

data class OperatorUi(
    val callId: String,
    val caller: String?,
    val seconds: Int = 0,
    val tab: CallTab = CallTab.SCRIPT,
    val content: DeskContent? = null,
    val step: Int = 0,
    /** What the caller's screen shows. */
    val slideId: String? = null,
    /** A slide the agent is looking at and has not shown. */
    val previewId: String? = null,
    /** What the caller has sent (their submit only). */
    val received: Map<String, String> = emptyMap(),
    val suggested: Map<String, String> = emptyMap(),
    val notes: String = "",
    val micOn: Boolean = true,
    /** Video is the agent's choice, so a call starts without it. */
    val cameraOn: Boolean = false,
    val noteSaved: Boolean = false,
    val ended: Boolean = false,
    val outcome: CallOutcome? = null,
    val callBackDay: CallBackDay? = null,
) {
    private val formSlide: Slide? get() = content?.slides?.firstOrNull { it.fields.isNotEmpty() }
    val formShown: Boolean get() = formSlide?.let { it.id == slideId } == true
}

class OperatorViewModel(private val repo: DeskRepository, callId: String, caller: String?) : ViewModel() {
    private val _ui = MutableStateFlow(OperatorUi(callId, caller))
    val ui: StateFlow<OperatorUi> = _ui.asStateFlow()

    fun load() {
        viewModelScope.launch {
            val content = repo.content()
            _ui.update { it.copy(content = content) }
            content.script.firstOrNull()?.slideId?.let(::show)
        }
    }

    fun tab(tab: CallTab) = _ui.update { it.copy(tab = tab) }

    fun show(slideId: String) {
        val ui = _ui.value
        if (ui.content?.slides?.none { it.id == slideId } != false) return
        repo.showSlide(ui.callId, slideId)
        _ui.update { it.copy(slideId = slideId, previewId = null) }
    }

    fun preview(slideId: String) = _ui.update { it.copy(previewId = slideId.takeIf { id -> id != it.slideId }) }

    fun showForm() {
        _ui.value.content?.slides?.firstOrNull { it.fields.isNotEmpty() }?.let { show(it.id) }
    }

    fun goToStep(index: Int) {
        val script = _ui.value.content?.script ?: return
        if (index !in script.indices) return
        _ui.update { it.copy(step = index) }
        script[index].slideId?.let(::show)
    }

    fun suggest(fieldId: String, value: String) {
        val ui = _ui.value
        val field = ui.content?.slides?.flatMap { it.fields }?.firstOrNull { it.id == fieldId } ?: return
        // A consent box is never prefilled (design §5).
        if (field.kind == FieldKind.CONSENT || value.isBlank()) return
        repo.suggest(ui.callId, fieldId, value)
        _ui.update { it.copy(suggested = it.suggested + (fieldId to value)) }
    }

    fun received(values: Map<String, String>) = _ui.update { it.copy(received = it.received + values) }

    fun notes(text: String) {
        _ui.update { it.copy(notes = text, noteSaved = false) }
        val callId = _ui.value.callId
        viewModelScope.launch {
            runCatching { repo.saveNotes(callId, text) }
                .onSuccess { _ui.update { u -> if (u.notes == text) u.copy(noteSaved = true) else u } }
        }
    }

    fun toggleMic() = _ui.update { it.copy(micOn = !it.micOn) }
    fun toggleCamera() = _ui.update { it.copy(cameraOn = !it.cameraOn) }
    fun tick(seconds: Int) = _ui.update { it.copy(seconds = seconds) }

    fun outcome(outcome: CallOutcome) = record(outcome, null)
    fun callBack(day: CallBackDay) = record(CallOutcome.CALL_BACK, day)

    private fun record(outcome: CallOutcome, day: CallBackDay?) {
        _ui.update { it.copy(outcome = outcome, callBackDay = day) }
        val callId = _ui.value.callId
        viewModelScope.launch { runCatching { repo.saveOutcome(callId, outcome, day) } }
    }

    fun hangUp() {
        _ui.update { it.copy(ended = true) }
        notes(_ui.value.notes)
    }
}

data class EditorUi(
    val draft: DeskContent? = null,
    val published: DeskContent? = null,
    val publishing: Boolean = false,
    val failed: Boolean = false,
    val justPublished: Boolean = false,
    val access: PageAccess = PageAccess(),
    /** Why the last read or publish failed. */
    val failure: PageFailure? = null,
) {
    val dirty: Boolean get() = draft != null && draft != published
    val problem: PageProblem? get() = draft?.let(::pageProblem)
}

/** What still keeps a draft from being published; `.com` refuses all of these. */
enum class PageProblem { NAME, SLIDE_TITLE, POINTS, QUESTIONS, HOURS, LIMITS }

fun pageProblem(c: DeskContent): PageProblem? = when {
    c.businessName.isBlank() || c.businessName.length > 80 -> PageProblem.NAME
    c.slides.any { it.title.isBlank() || it.title.length > 80 } -> PageProblem.SLIDE_TITLE
    c.slides.any { s -> s.layout == SlideLayout.LIST && s.bullets.none { it.isNotBlank() } } -> PageProblem.POINTS
    c.slides.any { s -> s.layout == SlideLayout.FORM && (s.fields.isEmpty() || s.fields.any { it.label.isBlank() }) } -> PageProblem.QUESTIONS
    c.hours != null && VoiciCallHoursSettings.parseHours(c.hours.toJson()) == null -> PageProblem.HOURS
    c.maxQueue !in 1..100 || c.maxWaitMin !in 1..240 || c.smsDailyMax !in 0..10_000 -> PageProblem.LIMITS
    else -> null
}

class DeskEditorViewModel(private val repo: DeskPageStore, private val newId: () -> String) : ViewModel() {
    private val _ui = MutableStateFlow(EditorUi())
    val ui: StateFlow<EditorUi> = _ui.asStateFlow()

    fun load() {
        viewModelScope.launch {
            _ui.value = EditorUi()
            runCatching { repo.content() }
                .onSuccess { c ->
                    val access = repo.access()
                    // Nothing on the page yet, or nothing that still verifies: there is something to publish.
                    _ui.value = EditorUi(draft = c, published = c.takeUnless { access.needsReview || access.unpublished }, access = access)
                }
                .onFailure { _ui.value = EditorUi(failure = failureOf(it)) }
        }
    }

    private fun failureOf(e: Throwable) = (e as? DeskPageException)?.failure ?: PageFailure.OFFLINE

    private fun edit(change: (DeskContent) -> DeskContent) = _ui.update { u -> u.copy(draft = u.draft?.let(change), failed = false, failure = null, justPublished = false) }

    fun block(block: PageBlock) = edit { it.copy(block = block) }
    fun theme(theme: PageTheme) = edit { it.copy(theme = theme) }
    fun businessName(name: String) = edit { it.copy(businessName = name) }
    fun about(about: String) = edit { it.copy(about = about.take(300)) }
    fun hours(hours: VoiciCallHours?) = edit { it.copy(hours = hours) }
    fun limits(maxQueue: Int, maxWaitMin: Int, smsDailyMax: Int) = edit { it.copy(maxQueue = maxQueue, maxWaitMin = maxWaitMin, smsDailyMax = smsDailyMax) }
    fun slide(slide: Slide) = edit { c -> c.copy(slides = c.slides.map { if (it.id == slide.id) slide else it }) }

    fun addSlide(layout: SlideLayout): String {
        val slide = Slide(newId(), layout, "")
        edit { it.copy(slides = it.slides + slide) }
        return slide.id
    }

    fun move(slideId: String, by: Int) = edit { c ->
        val from = c.slides.indexOfFirst { it.id == slideId }
        val to = from + by
        if (from < 0 || to !in c.slides.indices) c
        else c.copy(slides = c.slides.toMutableList().apply { add(to, removeAt(from)) })
    }

    fun remove(slideId: String) = edit { c ->
        c.copy(
            slides = c.slides.filterNot { it.id == slideId },
            script = c.script.map { if (it.slideId == slideId) it.copy(slideId = null) else it },
        )
    }

    fun publish() {
        val ui = _ui.value
        val draft = ui.draft ?: return
        if (!ui.dirty || ui.publishing || ui.problem != null) return
        _ui.update { it.copy(publishing = true, failed = false, failure = null) }
        viewModelScope.launch {
            val next = draft.copy(version = draft.version + 1)
            runCatching { repo.publish(next) }
                .onSuccess { _ui.update { it.copy(draft = next, published = next, publishing = false, justPublished = true, access = repo.access()) } }
                .onFailure { e -> _ui.update { it.copy(publishing = false, failed = true, failure = failureOf(e)) } }
        }
    }
}
