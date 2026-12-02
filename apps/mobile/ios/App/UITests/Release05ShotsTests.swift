import XCTest

/// 0.5 UI review (docs/runbooks/0.5-plan.md step E): the screens 0.5 changed, one PNG per state, in the language the
/// run names. Opt-in (skipped unless `SHOTS05_DIR` is set), so the gym suites never run it. The box's own sentences
/// (English on every box) are handed to the mock world from here.
///
///   TEST_RUNNER_SHOTS05_DIR=/abs/out TEST_RUNNER_SHOTS05_LANG=fr \
///   xcodebuild test-without-building … -only-testing:FlagshipAppUITests/Release05ShotsTests
final class Release05ShotsTests: GymSweepCase {
    private var outDir: URL!
    private var lang = "en"

    private static let planBlocked = "Live sync is part of Pro (one app) and Pro Max (every app)."
    private static let sharedDbBlocked = "This app keeps its data in the server's shared database: give it its own database first."
    private static let relayDownDetail = "At its last start-up the private relay did not answer, so this server asked Flagship to unlock it "
        + "directly: flagshipserver.com saw this server's address. The server started normally. If this keeps happening, check "
        + "the private relay's status or change the server's proxy."

    override func setUpWithError() throws {
        try super.setUpWithError()
        continueAfterFailure = true
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["SHOTS05_DIR"], !dir.isEmpty else { throw XCTSkip("Set TEST_RUNNER_SHOTS05_DIR to capture.") }
        outDir = URL(fileURLWithPath: dir, isDirectory: true)
        try? FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
        lang = env["SHOTS05_LANG"].flatMap { $0.isEmpty ? nil : $0 } ?? "en"
    }

    private var locale: String {
        switch lang {
        case "en": return "en_US"
        case "ja": return "ja_JP"
        case "zh-Hans": return "zh_CN"
        case "pt-BR": return "pt_BR"
        default: return "\(lang)_\(lang.uppercased())"
        }
    }

    /// Launch arguments lose quotes and spaces on the way: the seam decodes this.
    private static func enc(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? s }

    private func open(_ tab: String, _ extra: [String]) -> XCUIApplication {
        launch(tab: tab, admin: true, extra + ["-AppleLanguages", "(\(lang))", "-AppleLocale", locale])
    }

    private func snap(_ name: String, settle: UInt32 = 2) {
        sleep(settle)
        let image = XCUIScreen.main.screenshot()
        try? image.pngRepresentation.write(to: outDir.appendingPathComponent("\(name).png"))
    }

    /// Scroll so `el` sits near the top of the screen (under the navigation bar).
    private func toTop(_ app: XCUIApplication, _ el: XCUIElement) {
        guard el.exists else { return }
        let h = app.windows.firstMatch.frame.height
        for _ in 0..<4 {
            let y = el.frame.minY
            if y > h * 0.12 && y < h * 0.3 { return }
            let target = 0.2
            let dy = (y / h) - target
            let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.6))
            let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: max(0.05, min(0.95, 0.6 - dy))))
            start.press(forDuration: 0.05, thenDragTo: end)
            sleep(1)
        }
    }

    // MARK: live sync

    func test_appSync() throws {
        let states: [(String, String, [String])] = [
            ("sync-off", "off", ["-smoke-plan-tier", "maker"]),
            ("sync-on-master-with-live-copy", "master", ["-smoke-plan-tier", "maker"]),
            ("sync-held-by-plan", "plan", ["-smoke-plan-tier", "free", "-smoke-app-sync-blocked", Self.enc(Self.planBlocked)]),
            ("sync-held-by-shared-database", "shared-db", ["-smoke-plan-tier", "maker", "-smoke-app-sync-blocked", Self.enc(Self.sharedDbBlocked)]),
            ("sync-turned-on-by-app-definition", "app", ["-smoke-plan-tier", "maker"]),
        ]
        for (name, state, extra) in states {
            let app = open("apps", ["-smoke-app-sync", state] + extra)
            openApp(app, named: "Plants")
            // The section's own identifier covers its children (AppSyncSection), so the switch is found by it.
            let section = app.switches.matching(identifier: "app-sync-section").firstMatch
            XCTAssertTrue(reveal(app, section, tries: 14), "\(name): the Live sync switch")
            toTop(app, section)
            snap(name, settle: 3)
        }
    }

    // MARK: custom domain

    func test_customDomain() throws {
        let app = open("apps", ["-smoke-plan-tier", "maker", "-smoke-domain-connect", "Cloudflare"])
        openApp(app, named: "Plants")
        let field = any(app, "custom-domain-input")
        XCTAssertTrue(reveal(app, field, tries: 20), "The custom-domain field")
        bringToMiddle(app, field)
        field.tap()
        field.typeText("example.com\n")
        sleep(1)
        if app.keyboards.count > 0 { any(app, "custom-domain-plan").tap() }
        let cname = any(app, "custom-domain-record-CNAME")
        XCTAssertTrue(cname.waitForExistence(timeout: 20), "The records list")
        toTop(app, field)
        snap("custom-domain-records")
        let use = any(app, "custom-domain-use")
        XCTAssertTrue(reveal(app, use, tries: 6))
        bringToMiddle(app, use)
        use.tap()
        // A confirmation, if the page asks for one: take its first non-cancel action.
        sleep(2)
        if app.sheets.count > 0 || app.alerts.count > 0 {
            let buttons = (app.sheets.count > 0 ? app.sheets.firstMatch : app.alerts.firstMatch).buttons
            for i in 0..<buttons.count where buttons.element(boundBy: i).label != "Cancel" {
                buttons.element(boundBy: i).tap(); break
            }
        }
        let dc = any(app, "custom-domain-domain-connect")
        if dc.waitForExistence(timeout: 20) {
            if app.keyboards.count > 0 { app.navigationBars.firstMatch.tap() }
            if !reveal(app, dc, tries: 4) { revealUp(app, dc, tries: 6) }
            bringToMiddle(app, dc)
            snap("custom-domain-set-it-up-at-cloudflare")
        } else {
            snap("custom-domain-after-use-NO-DOMAIN-CONNECT")
            XCTFail("No Domain Connect button after Use this domain")
        }
    }

    // MARK: boot approval and Activity

    private func openSection(_ app: XCUIApplication, _ which: String) {
        let header = app.buttons["activity-section-\(which)"]
        XCTAssertTrue(reveal(app, header), "The \(which) section is listed.")
        // The header's value ("expanded") is localized, so only English can wait on it.
        if (header.value as? String) != "expanded" { header.tap() }
        sleep(2)
    }

    func test_bootApprovalRelayDown() throws {
        let app = open("activity", ["-smoke-approval-pending", "-smoke-boot-relay-down"])
        let header = app.buttons["activity-section-approvals"]
        XCTAssertTrue(reveal(app, header))
        wait(header, "label CONTAINS '1'", timeout: 20)
        openSection(app, "approvals")
        sleep(2)
        toTop(app, header)
        snap("boot-approval-private-relay-down")
    }

    func test_activityStartedWithoutRelay() throws {
        let app = open("activity", ["-smoke-activity", "-smoke-boot-relay-down", "-smoke-boot-relay-down-detail", Self.enc(Self.relayDownDetail)])
        openSection(app, "server")
        sleep(3)
        toTop(app, app.buttons["activity-section-server"])
        snap("activity-started-without-private-relay")
    }

    // MARK: Business plan below the seat floor

    func test_orgPlanBelowSeatFloor() throws {
        for state in ["trial", "paid"] {
            let app = open("settings", ["-smoke-org-plan", state, "-smoke-org-seats", "2"])
            let entry = app.buttons["settings-open-organizations"]
            XCTAssertTrue(reveal(app, entry, tries: 12) || revealUp(app, entry, tries: 12), "Settings should offer Organizations.")
            bringToMiddle(app, entry)
            entry.tap()
            XCTAssertTrue(any(app, "org-plan-status").waitForExistence(timeout: 15), "The org's Plan should open.")
            snap("plan-business-2-people-\(state)", settle: 3)
        }
    }
}
