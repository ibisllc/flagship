package com.flagshipserver.app.desk

/** Example data for the helpdesk screens. Debug source set only, so it cannot reach a release build. */
class MockDeskRepository(var now: Long = 0L) : DeskRepository {
    var fail = false
    var clockedIn = false
    val shown = mutableListOf<String>()
    val suggestions = mutableListOf<Pair<String, String>>()
    var savedNotes: String? = null
    var savedOutcome: Pair<CallOutcome, CallBackDay?>? = null
    var publishedContent: DeskContent = content

    private fun ago(minutes: Int) = now - minutes * 60_000L
    private fun gate() { if (fail) error("offline") }

    override suspend fun org() = DeskOrg("Acme Assurance", "voi.ci/acme")
    override suspend fun myShifts(): List<Shift> =
        if (clockedIn) listOf(Shift("Brice", ago(186), null, answered = 6)) else listOf(Shift("Brice", ago(1600), ago(1120), answered = 11))
    override suspend fun queue() = QueueState(waiting = 1, longestWaitSeconds = 95, ringing = "Aïcha")
    override suspend fun setClockedIn(on: Boolean) { gate(); clockedIn = on }
    override suspend fun team() = listOf(
        Colleague("Aïcha", ColleagueStatus.READY),
        Colleague("Brice", if (clockedIn) ColleagueStatus.READY else ColleagueStatus.OFF),
        Colleague("Clarisse", ColleagueStatus.OFF),
        Colleague("Patrick", ColleagueStatus.ON_CALL),
    )
    override suspend fun calls() = listOf(
        CallRecord("1", "Nadine M.", "Brice", ago(18), 260, "Claim opened"),
        CallRecord("2", null, "Aïcha", ago(41), 95, "Asked about prices"),
        CallRecord("3", null, "Aïcha", ago(66), 0, null, phone = "6 77 12 34 56", missed = true),
        CallRecord("4", "Paul E.", "Brice", ago(93), 412, "Wants a quote on Friday", phone = "6 99 40 11 02", callBack = true),
        CallRecord("5", "Sandrine T.", "Clarisse", ago(121), 188, "Policy renewed"),
        CallRecord("6", null, "Aïcha", ago(150), 77, null),
        CallRecord("7", "Joseph K.", "Patrick", ago(1500), 305, "Claim follow-up"),
        CallRecord("8", null, "Patrick", ago(1560), 0, null, missed = true),
    )
    override suspend fun timesheet(dayStart: Long): List<Shift> {
        fun at(h: Int, m: Int = 0) = dayStart + (h * 60 + m) * 60_000L
        return listOf(
            Shift("Aïcha", at(8, 2), at(12, 30), answered = 9),
            Shift("Aïcha", at(13, 15), null, answered = 7),
            Shift("Brice", at(11, 14), null, answered = 6),
            Shift("Clarisse", at(8, 0), at(11, 20), endedBySystem = true, answered = 4),
        )
    }
    override suspend fun content() = publishedContent
    override suspend fun publish(content: DeskContent) { gate(); publishedContent = content }
    override fun showSlide(callId: String, slideId: String) { shown += slideId }
    override fun suggest(callId: String, fieldId: String, value: String) { suggestions += fieldId to value }
    override suspend fun saveNotes(callId: String, notes: String) { gate(); savedNotes = notes }
    override suspend fun saveOutcome(callId: String, outcome: CallOutcome, day: CallBackDay?) { gate(); savedOutcome = outcome to day }

    companion object {
        val content = DeskContent(
            block = PageBlock.SLIDESHOW,
            theme = PageTheme.CLASSIC,
            businessName = "Acme Assurance",
            about = "Motor and home insurance in Douala. We answer in French and English.",
            slides = listOf(
                Slide("cover", SlideLayout.COVER, "Insurance that answers", "Talk to a person in Douala, in French or English."),
                Slide("steps", SlideLayout.LIST, "After an accident", bullets = listOf("Make sure everyone is safe", "Photograph the damage", "Tell us here, on this call")),
                Slide(
                    "claim", SlideLayout.FORM, "Your claim",
                    fields = listOf(
                        FormField("name", "Full name", FieldKind.TEXT, required = true),
                        FormField("phone", "Phone number", FieldKind.PHONE, required = true),
                        FormField("policy", "Policy number", FieldKind.TEXT),
                        FormField("consent", "I agree that Acme may keep these details", FieldKind.CONSENT),
                    ),
                ),
                Slide("bye", SlideLayout.CLOSING, "Thank you", "We will call you back within one working day."),
            ),
            script = listOf(
                ScriptStep("1", "“Hello, Acme Assurance. You're speaking with Brice. How can I help?”", "cover"),
                ScriptStep("2", "“I'm sorry about that. Here is what to do first. Is anyone hurt?”", "steps"),
                ScriptStep("3", "“Let's open your claim together. Please fill in the form on your screen, then press Send.”", "claim"),
                ScriptStep("4", "“That's everything. Is there anything else?”", "bye"),
            ),
            version = 4,
        )
    }
}
