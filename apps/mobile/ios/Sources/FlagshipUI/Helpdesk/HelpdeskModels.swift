import Foundation
import SwiftUI

// The voi.ci helpdesk on a phone (docs/voici-helpdesk.md): the desk a rep clocks into, the call that rings them, the
// screen they work from during it, the editor an admin builds the page's slides in, and the admin's own views. The
// screens read `HelpdeskSnapshot` through `HelpdeskSource`; the only source today is a mock (debug builds), because
// the queue, desk devices and sealed records are built elsewhere (H2 to H7).

public enum RepState: String, Sendable, Equatable { case available, onCall, clockedOut }

public struct HelpdeskRep: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public var state: RepState
    /// Minutes into the current shift (nil when clocked out).
    public var shiftMinutes: Int?
    public init(id: String, name: String, state: RepState, shiftMinutes: Int? = nil) {
        self.id = id; self.name = name; self.state = state; self.shiftMinutes = shiftMinutes
    }
    public var initials: String {
        name.split(separator: " ").prefix(2).compactMap { $0.first.map(String.init) }.joined().uppercased()
    }
}

public struct HelpdeskQueue: Equatable, Sendable {
    public var waiting: Int
    public var longestWaitSeconds: Int
    /// Who the next waiting caller is ringing now.
    public var ringing: String?
    public var repsAvailable: Int
    public var repsOnCall: Int
    public var answeredToday: Int
    public var missedToday: Int
    public var opensUntil: String
    public init(waiting: Int, longestWaitSeconds: Int, ringing: String? = nil, repsAvailable: Int, repsOnCall: Int, answeredToday: Int, missedToday: Int, opensUntil: String) {
        self.waiting = waiting; self.longestWaitSeconds = longestWaitSeconds; self.ringing = ringing; self.repsAvailable = repsAvailable
        self.repsOnCall = repsOnCall; self.answeredToday = answeredToday; self.missedToday = missedToday; self.opensUntil = opensUntil
    }
}

/// Someone who rang, was not served and left a number.
public struct HelpdeskCallback: Identifiable, Equatable, Sendable {
    public let id: String
    public var name: String
    public var number: String
    public var reason: String
    public var ago: String
    public init(id: String, name: String, number: String, reason: String, ago: String) {
        self.id = id; self.name = name; self.number = number; self.reason = reason; self.ago = ago
    }
}

public struct HelpdeskCaller: Equatable, Sendable {
    /// Nil for an anonymous caller.
    public var name: String?
    public var place: String
    public var topic: String
    public var waitedSeconds: Int
    public var wantsVideo: Bool
    public init(name: String?, place: String, topic: String, waitedSeconds: Int, wantsVideo: Bool) {
        self.name = name; self.place = place; self.topic = topic; self.waitedSeconds = waitedSeconds; self.wantsVideo = wantsVideo
    }
}

public enum SlideLayout: String, CaseIterable, Sendable, Equatable { case cover, pictureText, list, form, closing }
public enum DeskTheme: String, CaseIterable, Sendable, Equatable { case classic, ink, sea }
public enum PageShows: String, CaseIterable, Sendable, Equatable { case comments, slideshow }
public enum FieldKind: String, CaseIterable, Sendable, Equatable { case text, phone, choice, consent }

public struct HelpdeskField: Identifiable, Equatable, Sendable {
    public let id: String
    public var label: String
    public var kind: FieldKind
    public var required: Bool
    /// What the rep suggested; shown to the caller marked as a suggestion.
    public var suggestion: String?
    /// What the caller typed (only after their submit).
    public var value: String?
    public init(id: String, label: String, kind: FieldKind, required: Bool = true, suggestion: String? = nil, value: String? = nil) {
        self.id = id; self.label = label; self.kind = kind; self.required = required; self.suggestion = suggestion; self.value = value
    }
}

public struct HelpdeskSlide: Identifiable, Equatable, Sendable {
    public let id: String
    public var layout: SlideLayout
    public var title: String
    public var body: String
    public var bullets: [String]
    /// An SF Symbol standing in for the slide's picture.
    public var symbol: String
    public var fields: [HelpdeskField]
    public init(id: String, layout: SlideLayout, title: String, body: String = "", bullets: [String] = [], symbol: String = "photo", fields: [HelpdeskField] = []) {
        self.id = id; self.layout = layout; self.title = title; self.body = body; self.bullets = bullets; self.symbol = symbol; self.fields = fields
    }
}

public struct HelpdeskScriptStep: Identifiable, Equatable, Sendable {
    public let id: String
    public var text: String
    public var slideId: String?
    public init(id: String, text: String, slideId: String? = nil) { self.id = id; self.text = text; self.slideId = slideId }
}

public struct HelpdeskDeck: Equatable, Sendable {
    public var orgName: String
    public var shortDescription: String
    public var address: String
    public var theme: DeskTheme
    public var shows: PageShows
    public var slides: [HelpdeskSlide]
    public var script: [HelpdeskScriptStep]
    public var publishedVersion: Int
    public var hasUnpublishedChanges: Bool
    public init(orgName: String, shortDescription: String = "", address: String, theme: DeskTheme, shows: PageShows, slides: [HelpdeskSlide], script: [HelpdeskScriptStep],
                publishedVersion: Int, hasUnpublishedChanges: Bool) {
        self.orgName = orgName; self.shortDescription = shortDescription; self.address = address; self.theme = theme; self.shows = shows; self.slides = slides
        self.script = script; self.publishedVersion = publishedVersion; self.hasUnpublishedChanges = hasUnpublishedChanges
    }
}

public enum CallOutcome: String, Sendable, Equatable { case answered, missed, declined }

public struct HelpdeskCall: Identifiable, Equatable, Sendable {
    public let id: String
    public var repId: String
    public var repName: String
    public var time: String
    public var seconds: Int
    public var outcome: CallOutcome
    public var video: Bool
    public var caller: String
    /// Nil when the caller left no number.
    public var callerNumber: String?
    public var yesterday: Bool
    public init(id: String, repId: String, repName: String, time: String, seconds: Int, outcome: CallOutcome, video: Bool, caller: String,
                callerNumber: String? = nil, yesterday: Bool = false) {
        self.id = id; self.repId = repId; self.repName = repName; self.time = time; self.seconds = seconds
        self.outcome = outcome; self.video = video; self.caller = caller; self.callerNumber = callerNumber; self.yesterday = yesterday
    }
}

public struct ShiftSpan: Equatable, Sendable {
    /// Hours since midnight; `to` nil: still working.
    public var from: Double
    public var to: Double?
    /// The system closed the shift (no stop was sent).
    public var endedBySystem: Bool
    public init(from: Double, to: Double?, endedBySystem: Bool = false) { self.from = from; self.to = to; self.endedBySystem = endedBySystem }
}

public struct HelpdeskTimesheetRow: Identifiable, Equatable, Sendable {
    public var id: String { repId }
    public var repId: String
    public var repName: String
    public var spans: [ShiftSpan]
    public var answered: Int
    public var missed: Int
    public init(repId: String, repName: String, spans: [ShiftSpan], answered: Int, missed: Int) {
        self.repId = repId; self.repName = repName; self.spans = spans; self.answered = answered; self.missed = missed
    }
}

public struct HelpdeskSnapshot: Equatable, Sendable {
    public var me: HelpdeskRep
    public var clockedInAt: String?
    public var queue: HelpdeskQueue
    public var team: [HelpdeskRep]
    public var deck: HelpdeskDeck
    public var calls: [HelpdeskCall]
    public var timesheet: [HelpdeskTimesheetRow]
    public var day: String
    public var callbacks: [HelpdeskCallback]
    /// The hour of day it is now (11.67 = 11:40), for the timeline's "Now" line.
    public var nowHour: Double
    public init(me: HelpdeskRep, clockedInAt: String?, queue: HelpdeskQueue, team: [HelpdeskRep], deck: HelpdeskDeck, calls: [HelpdeskCall],
                timesheet: [HelpdeskTimesheetRow], day: String, callbacks: [HelpdeskCallback] = [], nowHour: Double = 11.67) {
        self.me = me; self.clockedInAt = clockedInAt; self.queue = queue; self.team = team; self.deck = deck; self.calls = calls
        self.timesheet = timesheet; self.day = day; self.callbacks = callbacks; self.nowHour = nowHour
    }
}

/// Where the desk's data comes from. The live one belongs to the queue and sealed records (H5, H7); only a mock exists.
@MainActor
public protocol HelpdeskSource: AnyObject {
    func load() async -> HelpdeskSnapshot?
    func setClockedIn(_ on: Bool) async
    func publish(_ deck: HelpdeskDeck) async
}

/// What a Release build gets: no desk.
@MainActor
public final class UnavailableHelpdeskSource: HelpdeskSource {
    public init() {}
    public func load() async -> HelpdeskSnapshot? { nil }
    public func setClockedIn(_ on: Bool) async {}
    public func publish(_ deck: HelpdeskDeck) async {}
}

/// The state every helpdesk screen shares.
@MainActor
@Observable
public final class HelpdeskDesk {
    public var snapshot: HelpdeskSnapshot?
    /// The deck being edited; `publish` sends it.
    public var draft: HelpdeskDeck?
    public var publishing = false
    private let source: HelpdeskSource

    public init(source: HelpdeskSource) { self.source = source }

    public func load() async {
        snapshot = await source.load()
        draft = snapshot?.deck
    }

    public var clockedIn: Bool { snapshot?.clockedInAt != nil }

    public func toggleClock() async {
        await source.setClockedIn(!clockedIn)
        await load()
    }

    public func edit(_ change: (inout HelpdeskDeck) -> Void) {
        guard var d = draft else { return }
        change(&d)
        d.hasUnpublishedChanges = true
        draft = d
    }

    public func publish() async {
        guard let d = draft else { return }
        publishing = true
        await source.publish(d)
        await load()
        publishing = false
    }
}
