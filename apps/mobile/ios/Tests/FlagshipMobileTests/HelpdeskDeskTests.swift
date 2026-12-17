import XCTest
@testable import FlagshipUI

/// The helpdesk screens' shared state (docs/voici-helpdesk.md): clocking in, editing a deck, publishing it.
@MainActor
final class HelpdeskDeskTests: XCTestCase {
    func test_aDeskWithNoSourceHasNothingToShow() async {
        let desk = HelpdeskDesk(source: UnavailableHelpdeskSource())
        await desk.load()
        XCTAssertNil(desk.snapshot)
        XCTAssertNil(desk.draft)
        XCTAssertFalse(desk.clockedIn)
    }

    func test_clockingInAndOutFollowsTheSource() async {
        let desk = HelpdeskDesk(source: MockHelpdeskSource(clockedIn: false))
        await desk.load()
        XCTAssertFalse(desk.clockedIn)
        XCTAssertEqual(desk.snapshot?.me.state, .clockedOut)
        await desk.toggleClock()
        XCTAssertTrue(desk.clockedIn)
        XCTAssertEqual(desk.snapshot?.me.state, .available)
        await desk.toggleClock()
        XCTAssertFalse(desk.clockedIn)
    }

    func test_anEditMarksTheDeckUnpublishedAndPublishingBumpsTheVersion() async throws {
        let desk = HelpdeskDesk(source: MockHelpdeskSource())
        await desk.load()
        let v = try XCTUnwrap(desk.draft).publishedVersion
        XCTAssertFalse(try XCTUnwrap(desk.draft).hasUnpublishedChanges)
        desk.edit { $0.theme = .ink }
        XCTAssertTrue(try XCTUnwrap(desk.draft).hasUnpublishedChanges)
        XCTAssertEqual(desk.snapshot?.deck.theme, .sea, "the live deck does not change until it is published")
        await desk.publish()
        XCTAssertEqual(desk.snapshot?.deck.theme, .ink)
        XCTAssertEqual(desk.snapshot?.deck.publishedVersion, v + 1)
        XCTAssertFalse(try XCTUnwrap(desk.draft).hasUnpublishedChanges)
    }

    func test_theSampleDeckIsCoherent() {
        let d = MockHelpdeskSource.sampleDeck
        let ids = Set(d.slides.map(\.id))
        XCTAssertEqual(ids.count, d.slides.count, "slide ids are unique")
        for step in d.script { if let s = step.slideId { XCTAssertTrue(ids.contains(s), "a script step names a slide that exists") } }
        XCTAssertTrue(d.slides.filter { $0.layout == .form }.allSatisfy { !$0.fields.isEmpty })
        XCTAssertTrue(d.slides.flatMap(\.fields).filter { $0.kind == .consent }.allSatisfy { $0.suggestion == nil },
                      "a consent box is never prefilled")
    }

    func test_timesheetSpansAreOrderedAndInsideTheDay() async throws {
        let desk = HelpdeskDesk(source: MockHelpdeskSource())
        await desk.load()
        let snapshotNow = try XCTUnwrap(desk.snapshot).nowHour
        for row in try XCTUnwrap(desk.snapshot).timesheet {
            var last = 0.0
            for s in row.spans {
                let end = s.to ?? snapshotNow
                XCTAssertGreaterThan(end, s.from)
                XCTAssertGreaterThanOrEqual(s.from, last)
                XCTAssertLessThanOrEqual(end, snapshotNow, "nothing is drawn in the future")
                last = end
            }
        }
    }

    func test_clockFormat() {
        XCTAssertEqual(DeskTime.clock(95), "1:35")
        XCTAssertEqual(DeskTime.clock(5), "0:05")
    }
}
