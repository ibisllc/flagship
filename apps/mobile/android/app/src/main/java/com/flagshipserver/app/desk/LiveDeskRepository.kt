package com.flagshipserver.app.desk

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** What the desk keeps between starts: the shift counter must never repeat. */
interface DeskCounter {
    fun next(): Long
}

/**
 * [DeskRepository] against the helpdesk Worker: clock in and out, the queue, and answering. The page, team, hours and
 * customer records have no backend yet, so they are empty and publishing is refused; call history lasts as long as
 * the app does.
 */
class LiveDeskRepository(
    private val profile: DeskProfile,
    private val api: DeskApi,
    private val counter: DeskCounter,
    private val orgName: String,
    private val address: String,
    private val newCall: () -> DeskCall,
    /** Told when this phone goes on or off shift, with the start time: the service that keeps it reachable. */
    private val onShiftChange: (Long?) -> Unit = {},
    /** The queue says this phone is no desk any more; `.com` is asked before anything is erased. */
    private val onRefusedAsDesk: () -> Unit = {},
    private val now: () -> Long = System::currentTimeMillis,
) : DeskRepository {
    private val shifts = mutableListOf<Shift>()
    private val records = mutableListOf<CallRecord>()
    private var inboxSealed: String? = null
    private var ringing: QueueCall? = null
    private var live: Pair<String, DeskCall>? = null
    private var answeredAt = 0L

    private val _incoming = MutableStateFlow<IncomingCall?>(null)
    val incoming: StateFlow<IncomingCall?> = _incoming
    private val _ended = MutableStateFlow<String?>(null)
    /** The id of the last answered call that the other side ended. */
    val ended: StateFlow<String?> = _ended

    val liveCallId: String? get() = live?.first

    val onShift: Boolean get() = shifts.lastOrNull()?.let { it.endedAt == null } == true

    /** Picks up a shift the app was killed in; the queue says on the next poll if it has ended. */
    fun resume(startedAt: Long) {
        if (!onShift) shifts.add(Shift(profile.name, startedAt, null))
    }

    override suspend fun org() = DeskOrg(orgName, address)

    override suspend fun myShifts(): List<Shift> = shifts.reversed()

    override suspend fun setClockedIn(on: Boolean) {
        try {
            api.shift(on, counter.next())
        } catch (e: DeskRefused) {
            if (e.code == "not-a-desk") onRefusedAsDesk()
            throw e
        }
        if (on) {
            if (!onShift) {
                val at = now()
                shifts.add(Shift(profile.name, at, null))
                onShiftChange(at)
            }
        } else {
            closeShift(false)
            drop()
        }
    }

    private fun closeShift(bySystem: Boolean) {
        val i = shifts.lastIndex
        if (i >= 0 && shifts[i].endedAt == null) {
            shifts[i] = shifts[i].copy(endedAt = now(), endedBySystem = bySystem)
            onShiftChange(null)
        }
    }

    /** Asks the queue once. Call every couple of seconds while clocked in; a push only wakes the app to do so. */
    suspend fun poll() {
        if (!onShift) return
        val got = try {
            api.act()
        } catch (e: DeskRefused) {
            // The queue clocked this phone out (missed rings, shift limit, removed).
            if (e.code == "off-shift" || e.code == "not-a-desk") {
                closeShift(true)
                drop()
            }
            if (e.code == "not-a-desk") onRefusedAsDesk()
            return
        }
        got.inboxKey?.let { inboxSealed = it }
        val call = got.call
        live?.let { (id, c) ->
            if (call?.callId != id) {
                c.stop()
                finish(id)
                _ended.value = id
            }
            return
        }
        ringing = call?.takeIf { it.state == "ringing" }
        _incoming.value = ringing?.let {
            IncomingCall(it.callId, null, ((now() - it.since) / 1000).toInt().coerceAtLeast(0), it.note?.let { n -> openNote(it.callId, n) })
        }
    }

    /** The caller's note, if an admin has sealed the page's inbox key to this phone. */
    private fun openNote(callId: String, note: String): String? = DeskNotes.open(profile, inboxSealed, callId, note)

    suspend fun answer(): Boolean {
        val r = ringing ?: return false
        val offer = r.offer ?: return false
        val call = newCall()
        return try {
            call.answer(r.callId, offer)
            live = r.callId to call
            answeredAt = now()
            ringing = null
            _incoming.value = null
            true
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            false
        }
    }

    suspend fun decline() {
        val r = ringing ?: return
        ringing = null
        _incoming.value = null
        api.act("decline", r.callId)
    }

    fun setMuted(muted: Boolean) {
        live?.second?.setMuted(muted)
    }

    suspend fun hangUp() {
        val (id, call) = live ?: return
        call.stop()
        finish(id)
        runCatching { api.act("end", id) }
    }

    private fun finish(id: String) {
        live = null
        records.add(CallRecord(id, null, profile.name, answeredAt, ((now() - answeredAt) / 1000).toInt(), null))
    }

    /** Ends a call or ring on this phone, for a desk being erased. */
    fun stop() = drop()

    private fun drop() {
        live?.let { (id, c) -> c.stop(); finish(id) }
        ringing = null
        _incoming.value = null
    }

    override suspend fun queue() = QueueState(if (ringing != null) 1 else 0)

    override suspend fun calls(): List<CallRecord> = records.reversed()

    override suspend fun team(): List<Colleague> = emptyList()

    override suspend fun timesheet(dayStart: Long): List<Shift> = shifts.filter { it.startedAt >= dayStart }

    override suspend fun content() = DeskContent(PageBlock.SLIDESHOW, PageTheme.CLASSIC, emptyList(), emptyList(), 0, orgName)

    override suspend fun publish(content: DeskContent): Unit = throw UnsupportedOperationException("publishing from the app is not built")

    // Slides and suggested values need the call's data channel, which is not built.
    override fun showSlide(callId: String, slideId: String) {}

    override fun suggest(callId: String, fieldId: String, value: String) {}

    override suspend fun saveNotes(callId: String, notes: String) = update(callId) { it.copy(note = notes) }

    override suspend fun saveOutcome(callId: String, outcome: CallOutcome, day: CallBackDay?) =
        update(callId) { it.copy(callBack = outcome == CallOutcome.CALL_BACK) }

    private fun update(callId: String, change: (CallRecord) -> CallRecord) {
        val i = records.indexOfFirst { it.id == callId }
        if (i >= 0) records[i] = change(records[i])
    }
}
