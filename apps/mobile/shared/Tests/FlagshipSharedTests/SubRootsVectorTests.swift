import XCTest
import CryptoKit
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/sub-roots/vectors.json (pq-suites.md §26.3.1, §28.1.1, §34.5;
/// Q01 P15): every derivation runs the iOS functions with the sub-root as the seed.
final class SubRootsVectorTests: XCTestCase {
    private func vectors() throws -> [[String: Any]] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/sub-roots/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                let o = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
                return try XCTUnwrap(o["cases"] as? [[String: Any]])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("sub-roots/vectors.json not found above \(#filePath)")
    }

    private func b(_ v: Any?) throws -> [UInt8] { try CanonicalJson.hexToBytes(try XCTUnwrap(v as? String)) }
    private func h(_ b: [UInt8]) -> String { CanonicalJson.hex(b) }
    private func h(_ d: Data) -> String { CanonicalJson.hex([UInt8](d)) }

    private func run(_ kind: String, _ i: [String: Any]) throws -> [String: String]? {
        switch kind {
        case "sub-roots":
            return try EnrolmentV3.deriveSubRoots(srk: try b(i["srk"])).mapValues { h($0) }
        case "visitor":
            let root = try b(i["visitorRoot"])
            let app = try SubRoots.visitorAppAccountId(root, accountZone: i["accountZone"] as! String, appRef: i["appRef"] as! String)
            return ["accountIdPub": h(try SubRoots.visitorAccountId(root).publicKey.rawRepresentation),
                    "appAccountIdPub": h(app.publicKey.rawRepresentation), "appAccountIdSeed": h(app.rawRepresentation)]
        case "directory":
            let d = try b(i["directoryKey"]), n = try b(i["nonce"])
            let acct = i["accountId"] as! String, cred = i["credId"] as! String, person = i["personId"] as! String
            let label = try SubRoots.sealCredentialLabel(d, accountId: acct, credId: cred, name: i["deviceName"] as! String, nonce: n)
            XCTAssertEqual(try SubRoots.openCredentialLabel(d, accountId: acct, credId: cred, label: label), i["deviceName"] as? String)
            let personLabel = try SubRoots.sealPersonLabel(d, accountId: acct, personId: person, name: i["personName"] as! String, nonce: n)
            XCTAssertEqual(try SubRoots.openPersonLabel(d, accountId: acct, personId: person, label: personLabel), i["personName"] as? String)
            let profile = try SubRoots.sealProfile(d, accountId: acct, displayName: i["displayName"] as! String, revision: 1, nonce: n)
            XCTAssertEqual(try SubRoots.openProfile(d, accountId: acct, revision: 1, keyVersion: 1, ciphertext: profile), i["displayName"] as? String)
            return ["profileKey": h(try SubRoots.directoryProfileKey(d)), "deviceDirectoryKey": h(try SubRoots.directoryDeviceKey(d)),
                    "credentialLabel": label, "credentialLabelDigest": try SubRoots.labelDigest(label), "personLabel": personLabel,
                    "profileCiphertext": profile.ciphertextHex,
                    "profileDigest": try SubRoots.profileDigest(nonceHex: profile.nonceHex, ciphertextHex: profile.ciphertextHex)]
        case "label-open":
            let d = try b(i["directoryKey"]), acct = i["accountId"] as! String, label = i["label"] as! String
            if let p = i["personId"] as? String { _ = try SubRoots.openPersonLabel(d, accountId: acct, personId: p, label: label) } else {
                _ = try SubRoots.openCredentialLabel(d, accountId: acct, credId: i["credId"] as! String, label: label)
            }
            return nil
        case "household":
            return ["householdKey": i["householdRoot"] as! String]
        case "vault":
            let k = try SubRoots.vaultKeys(try b(i["vaultRoot"]), serverDomain: i["serverDomain"] as? String)
            return ["vaultId": k.vaultId, "ownerPub": k.ownerPub, "slot": k.slot ?? ""]
        case "thread":
            let t = try b(i["threadSeedRoot"]), page = i["pageId"] as! String, epoch = (i["inboxEpoch"] as! NSNumber).int64Value
            let k = try SubRoots.threadKeys(t)
            return ["messagesSecret": h(k.messagesSecret), "draftsKey": h(k.draftsKey), "messagesStateKey": h(k.messagesStateKey),
                    "callSettingsKey": h(k.callSettingsKey), "inboxSeed": h(try SubRoots.threadInboxKey(t, pageId: page, inboxEpoch: epoch).seed),
                    "ownerSignPub": h(try SubRoots.threadOwnerSignKey(t, pageId: page, inboxEpoch: epoch).publicKey)]
        case "held":
            let d = try XCTUnwrap(i["delivered"] as? [String: String]).mapValues { try CanonicalJson.hexToBytes($0) }
            return try SubRoots.held(d).mapValues { h($0) }
        case "digest":
            return ["tokenDigest": try SubRoots.pushTokenDigest(i["providerToken"] as! String)]
        default:
            XCTFail("unknown kind \(kind)")
            return nil
        }
    }

    func testEveryCase() throws {
        let cases = try vectors()
        XCTAssertGreaterThan(cases.count, 10)
        for c in cases {
            let name = c["name"] as! String, expect = c["expect"] as! String
            let input = try XCTUnwrap(c["input"] as? [String: Any])
            if expect == "ok" {
                let want = try XCTUnwrap(c["output"] as? [String: String], name)
                XCTAssertEqual(try run(c["kind"] as! String, input), want, name)
            } else {
                var got = "ok"
                do { _ = try run(c["kind"] as! String, input) } catch let e as SubRootError { got = e.code }
                XCTAssertEqual(got, expect, name)
            }
        }
    }

    func testAMissingSubRootNamesThePermission() {
        XCTAssertThrowsError(try SubRoots.require([:], SubRoots.visitorRoot)) { e in
            XCTAssertEqual(e as? SubRootError, SubRootError("needs-approval", need: "use:apps"))
        }
    }

    func testTheSignedTagsMatchTheProtocol() {
        XCTAssertEqual(SubRoots.tagCredentialLabel, "flagship/credential-label/v1")
        XCTAssertEqual(SubRoots.tagPersonLabel, "flagship/person-label/v1")
    }
}
