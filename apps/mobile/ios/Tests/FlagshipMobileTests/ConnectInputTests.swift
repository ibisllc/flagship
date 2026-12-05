import XCTest
@testable import FlagshipUI
import FlagshipCore

/// "Connect to an existing account": what the one field does with what's
/// typed or pasted. Mirrors apps/web/tests/webappConnectAccount.test.ts and
/// Android's ConnectInputTest.
final class ConnectInputTests: XCTestCase {
    /// A QR pipe v3 join code (Q01 P07): the link, and its bare fragment.
    private let httpsLink = (try? QrDisplayer(channel: "enrol").url(apex: "flagshipserver.com")) ?? ""
    private var bareCode: String { String(httpsLink[httpsLink.index(after: httpsLink.firstIndex(of: "#")!)...]) }

    func testEveryPairingFormTheJoinParserReadsJoins() {
        for link in [httpsLink, bareCode] {
            XCTAssertEqual(ConnectInput.classify("  \(link)\n"), .pairing(link))
            XCTAssertEqual(ConnectInput.readField(link), .join(link))
        }
    }

    func testAnAccountNameSignsInLowercased() {
        XCTAssertEqual(ConnectInput.readField("  Bright-Maple "), .signIn("bright-maple"))
        XCTAssertEqual(ConnectInput.readField("@demo"), .signIn("demo"))
        XCTAssertEqual(ConnectInput.readField("  "), .none)
        XCTAssertEqual(ConnectInput.readField("50cent"), .signIn("50cent"))
        XCTAssertEqual(ConnectInput.readField(String(repeating: "a", count: 30)), .signIn(String(repeating: "a", count: 30)))
    }

    func testAMalformedAccountNameSaysWhatIsWrong() {
        XCTAssertEqual(ConnectInput.readField("ab"), .error(NameRuleText.problem(.tooShort)))
        XCTAssertEqual(ConnectInput.readField(String(repeating: "a", count: 31)), .error(NameRuleText.problem(.tooLong)))
        XCTAssertEqual(ConnectInput.readField("bright--maple"), .error(NameRuleText.problem(.hyphens)))
        XCTAssertEqual(ConnectInput.readField("bright_maple"), .error(NameRuleText.problem(.characters)))
        XCTAssertEqual(ConnectInput.readField("not a code!"), .error(NameRuleText.problem(.characters)))
    }

    func testOtherLinksAreRefusedInASentence() {
        XCTAssertEqual(ConnectInput.readField("https://flagshipserver.com/share#s=1"), .error(ConnectInput.badLinkMessage))
        XCTAssertEqual(ConnectInput.readField("https://flagshipserver.com/join?sid=abc"), .error(ConnectInput.badLinkMessage))
        let msg = ConnectInput.badLinkMessage
        XCTAssertTrue(msg.first!.isUppercase && msg.hasSuffix("."), msg)
    }
}
