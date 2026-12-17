#if DEBUG
import Foundation

/// Sample data for the helpdesk screens: a mobile-phone shop in Douala with five reps. Debug builds only.
@MainActor
public final class MockHelpdeskSource: HelpdeskSource {
    private var clockedIn: Bool
    private var deck: HelpdeskDeck

    public init(clockedIn: Bool = true) {
        self.clockedIn = clockedIn
        self.deck = Self.sampleDeck
    }

    public static var sampleDeck: HelpdeskDeck {
        HelpdeskDeck(
            orgName: "Mboa Mobile", shortDescription: "Calls, data and mobile money, explained by a person.", address: "voi.ci/mboa-mobile", theme: .sea, shows: .slideshow,
            slides: [
                HelpdeskSlide(id: "s1", layout: .cover, title: "Mboa Mobile", body: "Calls, data and mobile money, explained by a person.", symbol: "phone.bubble"),
                HelpdeskSlide(id: "s2", layout: .list, title: "Our plans", bullets: ["Starter: 2 GB, 30 days, 2,000 FCFA", "Family: 10 GB shared, 5,000 FCFA", "Business: 40 GB and 2 lines, 12,000 FCFA"], symbol: "list.bullet.rectangle"),
                HelpdeskSlide(id: "s3", layout: .pictureText, title: "Your SIM, in one visit", body: "Bring your ID. We register the SIM with you, then it is live in ten minutes.", symbol: "simcard.2"),
                HelpdeskSlide(id: "s4", layout: .form, title: "Register your SIM", body: "Fill this in with us. You press send.", symbol: "doc.text",
                              fields: [
                                HelpdeskField(id: "f1", label: "Full name", kind: .text, suggestion: "Nadine Tabi"),
                                HelpdeskField(id: "f2", label: "Phone number", kind: .phone, suggestion: "6 77 12 34 56"),
                                HelpdeskField(id: "f3", label: "Plan", kind: .choice, required: true, suggestion: "Family"),
                                HelpdeskField(id: "f4", label: "I agree to be called back", kind: .consent, required: false),
                              ]),
                HelpdeskSlide(id: "s5", layout: .closing, title: "Thank you", body: "We are open every day until 6 pm.", symbol: "hand.wave"),
            ],
            script: [
                HelpdeskScriptStep(id: "p1", text: "Greet by name. Say the shop and your first name.", slideId: "s1"),
                HelpdeskScriptStep(id: "p2", text: "Ask what they want to do today: a new SIM, a plan, or a problem.", slideId: nil),
                HelpdeskScriptStep(id: "p3", text: "Show the plans and let them choose.", slideId: "s2"),
                HelpdeskScriptStep(id: "p4", text: "Fill the SIM form together. Suggest, never type for them.", slideId: "s4"),
                HelpdeskScriptStep(id: "p5", text: "Confirm the number back. Close warmly.", slideId: "s5"),
            ],
            publishedVersion: 7, hasUnpublishedChanges: false)
    }

    private var team: [HelpdeskRep] {
        [
            HelpdeskRep(id: "r1", name: "Aïcha Nkomo", state: clockedIn ? .available : .clockedOut, shiftMinutes: clockedIn ? 206 : nil),
            HelpdeskRep(id: "r2", name: "Brice Tchinda", state: .onCall, shiftMinutes: 305),
            HelpdeskRep(id: "r3", name: "Estelle Mbarga", state: .available, shiftMinutes: 88),
            HelpdeskRep(id: "r4", name: "Patrick Fotso", state: .onCall, shiftMinutes: 211),
            HelpdeskRep(id: "r5", name: "Carine Ndjock", state: .clockedOut),
        ]
    }

    public func load() async -> HelpdeskSnapshot? {
        let team = self.team
        let me = team[0]
        return HelpdeskSnapshot(
            me: me, clockedInAt: clockedIn ? "08:14" : nil,
            queue: HelpdeskQueue(waiting: 1, longestWaitSeconds: 95, ringing: "Estelle", repsAvailable: team.filter { $0.state == .available }.count,
                                 repsOnCall: team.filter { $0.state == .onCall }.count, answeredToday: 41, missedToday: 3, opensUntil: "18:00"),
            team: team, deck: deck,
            calls: [
                HelpdeskCall(id: "c1", repId: "r2", repName: "Brice Tchinda", time: "10:42", seconds: 412, outcome: .answered, video: true, caller: "Anonymous, Douala"),
                HelpdeskCall(id: "c2", repId: "r3", repName: "Estelle Mbarga", time: "10:31", seconds: 188, outcome: .answered, video: false, caller: "Jean-Paul K."),
                HelpdeskCall(id: "c3", repId: "r1", repName: "Aïcha Nkomo", time: "10:20", seconds: 0, outcome: .missed, video: false, caller: "Nadine T.", callerNumber: "6 77 12 34 56"),
                HelpdeskCall(id: "c4", repId: "r4", repName: "Patrick Fotso", time: "10:05", seconds: 603, outcome: .answered, video: true, caller: "Anonymous, Yaoundé"),
                HelpdeskCall(id: "c5", repId: "r3", repName: "Estelle Mbarga", time: "09:30", seconds: 0, outcome: .declined, video: false, caller: "Anonymous, Douala"),
                HelpdeskCall(id: "c6", repId: "r2", repName: "Brice Tchinda", time: "16:52", seconds: 255, outcome: .answered, video: false, caller: "Anonymous, Bafoussam", yesterday: true),
                HelpdeskCall(id: "c7", repId: "r1", repName: "Aïcha Nkomo", time: "15:10", seconds: 0, outcome: .missed, video: false, caller: "Anonymous, Douala", yesterday: true),
            ],
            timesheet: [
                HelpdeskTimesheetRow(repId: "r1", repName: "Aïcha Nkomo", spans: [ShiftSpan(from: 8.23, to: nil)], answered: 14, missed: 2),
                HelpdeskTimesheetRow(repId: "r2", repName: "Brice Tchinda", spans: [ShiftSpan(from: 7.0, to: 10.0, endedBySystem: true), ShiftSpan(from: 10.5, to: nil)], answered: 12, missed: 0),
                HelpdeskTimesheetRow(repId: "r3", repName: "Estelle Mbarga", spans: [ShiftSpan(from: 9.0, to: nil)], answered: 9, missed: 1),
                HelpdeskTimesheetRow(repId: "r4", repName: "Patrick Fotso", spans: [ShiftSpan(from: 8.0, to: 10.9), ShiftSpan(from: 11.1, to: nil)], answered: 6, missed: 0),
            ],
            day: "Thursday 17 December",
            callbacks: [
                HelpdeskCallback(id: "b1", name: "Nadine T.", number: "6 77 12 34 56", reason: "A new SIM card", ago: "20 min ago"),
                HelpdeskCallback(id: "b2", name: "Anonymous, Douala", number: "6 55 01 02 03", reason: "Mobile money problem", ago: "1 h ago"),
            ],
            nowHour: 11.67)
    }

    public func setClockedIn(_ on: Bool) async { clockedIn = on }
    public func publish(_ deck: HelpdeskDeck) async {
        var d = deck
        d.publishedVersion += 1
        d.hasUnpublishedChanges = false
        self.deck = d
    }

    public static let incomingCaller = HelpdeskCaller(name: nil, place: "Douala", topic: "A new SIM card", waitedSeconds: 42, wantsVideo: true)
}
#endif
