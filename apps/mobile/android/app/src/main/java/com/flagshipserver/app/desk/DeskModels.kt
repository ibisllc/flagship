package com.flagshipserver.app.desk

/** Helpdesk UI models (docs/voici-helpdesk.md). No implementation of [DeskRepository] ships yet. */

data class DeskOrg(val name: String, val address: String)

data class Shift(val rep: String, val startedAt: Long, val endedAt: Long?, val endedBySystem: Boolean = false, val answered: Int = 0)

data class QueueState(val onDesk: Int, val waiting: Int)

data class CallRecord(
    val id: String,
    val caller: String?,
    val rep: String?,
    val startedAt: Long,
    val durationSeconds: Int,
    val outcome: String?,
) {
    val missed: Boolean get() = rep == null
}

data class IncomingCall(val id: String, val caller: String?, val waitedSeconds: Int)

enum class SlideLayout { COVER, PICTURE, LIST, FORM, CLOSING }

enum class PageTheme { CLASSIC, INK, SEA }

enum class PageBlock { COMMENTS, SLIDESHOW }

enum class FieldKind { TEXT, PHONE, CHOICE, CONSENT }

data class FormField(
    val id: String,
    val label: String,
    val kind: FieldKind,
    val choices: List<String> = emptyList(),
    val required: Boolean = false,
)

data class Slide(
    val id: String,
    val layout: SlideLayout,
    val title: String,
    val body: String = "",
    val bullets: List<String> = emptyList(),
    val fields: List<FormField> = emptyList(),
)

data class ScriptStep(val id: String, val say: String, val slideId: String?)

data class DeskContent(
    val block: PageBlock,
    val theme: PageTheme,
    val slides: List<Slide>,
    val script: List<ScriptStep>,
    val version: Int,
)

interface DeskRepository {
    suspend fun org(): DeskOrg
    suspend fun myShifts(): List<Shift>
    suspend fun queue(): QueueState
    suspend fun setClockedIn(on: Boolean)
    suspend fun calls(): List<CallRecord>
    suspend fun timesheet(dayStart: Long): List<Shift>
    suspend fun content(): DeskContent
    suspend fun publish(content: DeskContent)
    fun showSlide(callId: String, slideId: String)
    fun suggest(callId: String, fieldId: String, value: String)
    suspend fun saveNotes(callId: String, notes: String)
}
