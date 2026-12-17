package com.flagshipserver.app.desk

import com.flagshipserver.app.core.voici.VoiciCallHours

/** Helpdesk UI models (docs/voici-helpdesk.md). No implementation of [DeskRepository] ships yet. */

data class DeskOrg(val name: String, val address: String)

data class Shift(val rep: String, val startedAt: Long, val endedAt: Long?, val endedBySystem: Boolean = false, val answered: Int = 0)

/** [ringing] names the colleague whose phone rings for the longest-waiting caller, when it isn't this one. */
data class QueueState(val waiting: Int, val longestWaitSeconds: Int = 0, val ringing: String? = null)

enum class ColleagueStatus { READY, ON_CALL, OFF }

data class Colleague(val name: String, val status: ColleagueStatus)

/** [rep] answered, or for a missed call is whose phone rang. [phone] is what the caller left, if anything. */
data class CallRecord(
    val id: String,
    val caller: String?,
    val rep: String?,
    val startedAt: Long,
    val durationSeconds: Int,
    val note: String?,
    val phone: String? = null,
    val callBack: Boolean = false,
    val missed: Boolean = false,
) {
    val toCallBack: Boolean get() = phone != null && (missed || callBack)
}

data class IncomingCall(val id: String, val caller: String?, val waitedSeconds: Int, val reason: String? = null, val wantsVideo: Boolean = false)

enum class CallOutcome { SOLD, CALL_BACK, NOT_SOLD }

enum class CallBackDay { TODAY, TOMORROW, LATER }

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
    /** A picture as a data URL. The editor keeps it; it cannot pick one yet. */
    val image: String? = null,
)

data class ScriptStep(val id: String, val say: String, val slideId: String?)

data class DeskContent(
    val block: PageBlock,
    val theme: PageTheme,
    val slides: List<Slide>,
    val script: List<ScriptStep>,
    val version: Int,
    val businessName: String = "",
    val about: String = "",
    /** When callers may join the line; null = at any time. */
    val hours: VoiciCallHours? = null,
    val maxQueue: Int = 20,
    val maxWaitMin: Int = 60,
    val smsDailyMax: Int = 100,
)

/** What this phone may publish, as of the last [DeskPageStore.content]. */
data class PageAccess(
    /** Org admins sign the name, hours and limits; a page editor only the content. */
    val settings: Boolean = true,
    /** The published content's signer is gone: it has to be read through and signed again. */
    val needsReview: Boolean = false,
    /** Nothing is published yet. */
    val unpublished: Boolean = false,
)

/** Why a page could not be read or published. */
enum class PageFailure { NOT_ALLOWED, NEEDS_ADMIN, CHANGED, LOCKED, UNVERIFIED, TOO_BIG, OFFLINE }

class DeskPageException(val failure: PageFailure) : Exception(failure.name)

/** Reading and publishing the company page. */
interface DeskPageStore {
    suspend fun content(): DeskContent
    suspend fun publish(content: DeskContent)
    fun access(): PageAccess = PageAccess()
}

interface DeskRepository : DeskPageStore {
    suspend fun org(): DeskOrg
    suspend fun myShifts(): List<Shift>
    suspend fun queue(): QueueState
    suspend fun setClockedIn(on: Boolean)
    suspend fun calls(): List<CallRecord>
    suspend fun team(): List<Colleague>
    suspend fun timesheet(dayStart: Long): List<Shift>
    fun showSlide(callId: String, slideId: String)
    fun suggest(callId: String, fieldId: String, value: String)
    suspend fun saveNotes(callId: String, notes: String)
    suspend fun saveOutcome(callId: String, outcome: CallOutcome, day: CallBackDay?)
}
