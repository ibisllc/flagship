import XCTest
import CryptoKit
@testable import FlagshipAPI

/// `flagship/recovery-totp/v1` against the shared vectors (packages/protocol/test-vectors/recovery-totp), and the
/// wire shapes of the code-check routes and the gated fetch's `totpCode`.
final class RecoveryTotpChangeTests: XCTestCase {
    private struct Vectors: Decodable {
        let adminSeedHex: String
        let adminPubHex: String
        let secretBase32: String
        let secretDigestHex: String
        let cases: [Case]
        let invalid: [Invalid]
        struct Case: Decodable { let name: String; let change: RecoveryTotpChange; let canonical: String; let signatureHex: String }
        struct Invalid: Decodable { let name: String; let change: RecoveryTotpChange }
    }

    private func vectors() throws -> Vectors {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/recovery-totp/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) { return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url)) }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("recovery-totp vectors.json not found")
    }

    private func unhex(_ h: String) -> Data { RecoveryRecordV2.unhex(h)! }

    func testCanonicalBytesAndSignaturesMatchTheSharedVectors() throws {
        let v = try vectors()
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: unhex(v.adminSeedHex))
        XCTAssertEqual(key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined(), v.adminPubHex)
        XCTAssertEqual(v.cases.count, 2)
        for c in v.cases {
            let bytes = try c.change.canonicalBytes()
            XCTAssertEqual(String(decoding: bytes, as: UTF8.self), c.canonical, c.name)
            XCTAssertTrue(key.publicKey.isValidSignature(unhex(c.signatureHex), for: bytes), c.name)
        }
    }

    func testSecretDigestMatchesTheVectorWhateverTheSpacingOrCase() throws {
        let v = try vectors()
        XCTAssertEqual(RecoveryTotpChange.secretDigestHex(v.secretBase32), v.secretDigestHex)
        XCTAssertEqual(RecoveryTotpChange.secretDigestHex(v.secretBase32.lowercased()), v.secretDigestHex)
        let spaced = stride(from: 0, to: v.secretBase32.count, by: 4).map { i -> String in
            let s = v.secretBase32.index(v.secretBase32.startIndex, offsetBy: i)
            return String(v.secretBase32[s..<v.secretBase32.index(s, offsetBy: 4)])
        }.joined(separator: " ") + "=="
        XCTAssertEqual(RecoveryTotpChange.secretDigestHex(spaced), v.secretDigestHex)
    }

    func testInvalidChangesCannotBeSigned() throws {
        let v = try vectors()
        XCTAssertFalse(v.invalid.isEmpty)
        for bad in v.invalid { XCTAssertThrowsError(try bad.change.canonicalBytes(), bad.name) }
    }

    func testMakeBuildsOnAndOffChanges() throws {
        let v = try vectors()
        let on = RecoveryTotpChange.make(username: "Alice", enabled: true, secretBase32: v.secretBase32, issuedAt: 7,
                                         nonce: Data(repeating: 0x0a, count: 16))
        XCTAssertEqual(on.username, "alice")
        XCTAssertEqual(on.secretDigestHex, v.secretDigestHex)
        XCTAssertEqual(on.nonceHex, String(repeating: "0a", count: 16))
        XCTAssertEqual(String(decoding: try on.canonicalBytes(), as: UTF8.self),
                       "flagship/recovery-totp/v1|alice|on|\(v.secretDigestHex)|7|0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a")
        let off = RecoveryTotpChange.make(username: "alice", enabled: false, secretBase32: v.secretBase32, issuedAt: 8)
        XCTAssertEqual(off.secretDigestHex, "none", "Off never names a secret.")
        XCTAssertNoThrow(try off.canonicalBytes())
    }

    private func json(_ v: some Encodable) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(v)) as! [String: Any]
    }

    func testChangeRequestShapeOnAndOff() throws {
        let change = RecoveryTotpChange(username: "alice", enabled: true, secretDigestHex: String(repeating: "a", count: 64),
                                        issuedAt: 1, nonceHex: String(repeating: "0", count: 32))
        let on = try json(RecoveryTotpChangeRequest(change: change, signature: "00",
                                                    pqSignature: PqSignatureWire(suite: "hybrid-ed25519-mldsa65/v1", signature: "ab"),
                                                    pending: "p", code: "123456"))
        XCTAssertEqual(Set(on.keys), ["change", "signature", "pqSignature", "pending", "code"])
        XCTAssertEqual(Set((on["change"] as! [String: Any]).keys), ["username", "enabled", "secretDigestHex", "issuedAt", "nonceHex"],
                       "Exactly the signed fields: .com refuses any other key.")
        XCTAssertEqual(on["pqSignature"] as? [String: String], ["suite": "hybrid-ed25519-mldsa65/v1", "signature": "ab"])
        let offChange = RecoveryTotpChange(username: "alice", enabled: false, secretDigestHex: "none", issuedAt: 2,
                                           nonceHex: String(repeating: "1", count: 32))
        let off = try json(RecoveryTotpChangeRequest(change: offChange, signature: "00"))
        XCTAssertEqual(Set(off.keys), ["change", "signature"], "Off carries no pending, no code, and no pq half when there is none.")
        XCTAssertEqual((off["change"] as? [String: Any])?["enabled"] as? Bool, false)
    }

    func testBeginResponseDecodes() throws {
        let r = try JSONDecoder().decode(RecoveryTotpBeginResponse.self, from: Data(#"""
        {"secret":"JBSW","otpauthUrl":"otpauth://totp/Flagship:alice?secret=JBSW","qrPngBase64":"","issuer":"Flagship","pending":"x","expiresAt":9}
        """#.utf8))
        XCTAssertEqual(r.pending, "x")
        XCTAssertEqual(r.expiresAt, 9)
    }

    func testRefusalCodesHaveSentences() {
        XCTAssertEqual(RecoveryTotpCopy.message(forCode: "recovery-totp-admin-only"),
                       "Only an admin device of this account can change the code check on cloud recovery.")
        XCTAssertEqual(RecoveryTotpCopy.message(forCode: "recovery-totp-pending-expired"), "Set-up expired. Start again.")
        for code in ["invalid-totp-code", "recovery-totp-stale", "recovery-totp-secret-mismatch", "strict-requires-hybrid", "totp-not-configured"] {
            XCTAssertNotNil(RecoveryTotpCopy.message(forCode: code), code)
        }
        XCTAssertEqual(RecoveryTotpCopy.message(forBody: Data(#"{"error":"x","code":"recovery-totp-admin-only"}"#.utf8)), RecoveryTotpCopy.adminOnly)
        XCTAssertNil(RecoveryTotpCopy.message(forBody: Data(#"{"error":"x"}"#.utf8)))
    }

    func testGatedFetchBodySendsTheCodeOnlyWhenGivenAndNoPassphraseDerivedField() throws {
        let p = RecoveryPasskeyAssertion(challenge: "Y2g", assertion: .init(credentialId: "aWQ", authenticatorData: "YWQ",
                                                                            clientDataJSON: "Y2Q", signature: "c2ln"))
        let with = try json(RecoveryGatedFetchBody(issuedAt: 5, passkey: p, totpCode: "123456"))
        XCTAssertEqual(Set(with.keys), ["issuedAt", "passkey", "totpCode"])
        XCTAssertEqual(with["totpCode"] as? String, "123456")
        let without = try json(RecoveryGatedFetchBody(issuedAt: 5, passkey: p))
        XCTAssertEqual(Set(without.keys), ["issuedAt", "passkey"], "No fetchToken, ever; no totpCode unless asked.")
    }

    func testFetchRefusalCodesForTheCodeCheckAndOldRecords() {
        XCTAssertEqual(RecoveryPasskeyCopy.message(forCode: "recovery-set-up-again"),
                       "This cloud recovery was set up before the passkey check and can't be used. Set up cloud recovery again from a device that is still signed in.")
        XCTAssertEqual(RecoveryPasskeyCopy.message(forCode: "recovery-totp-required"), "Enter the 6-digit code from your authenticator app.")
        XCTAssertEqual(RecoveryPasskeyCopy.message(forCode: "recovery-totp-invalid"),
                       "That code isn't right. Check the time on your phone and try again.")
        XCTAssertEqual(RecoveryPasskeyCopy.message(forCode: "recovery-totp-unavailable"),
                       "The code check isn't available right now. Try again later.")
        XCTAssertTrue(RecoveryPasskeyCopy.isRefusalSentence(RecoveryPasskeyCopy.setUpAgain))
        XCTAssertFalse(RecoveryPasskeyCopy.isRefusalSentence("wrong passphrase"))
    }
}
