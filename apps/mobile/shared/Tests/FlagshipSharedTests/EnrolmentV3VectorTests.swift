import XCTest
import CryptoKit
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/enrolment-v3/vectors.json (pq-suites.md §34.4); credential
/// seeds come from test-vectors/credential fixtures.
final class EnrolmentV3VectorTests: XCTestCase {
    private func load(_ rel: String) throws -> JSONValue {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/\(rel)/vectors.json")
            if let data = try? Data(contentsOf: url), let v = JSONValue.parse(utf8: Array(data)) { return v }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("\(rel) vectors not found above \(#filePath)")
    }

    private func h(_ v: JSONValue?) -> [UInt8] { PqBin.unhex(v?.string ?? "") ?? [] }

    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as EnrolError { return e.code } catch { return "other:\(error)" }
    }

    /// The ML-DSA half deterministic (rnd = 0^32), so it matches the TS bytes; CryptoKit's Ed25519 half is hedged.
    private struct DeterministicSigner: CredentialSigner {
        let edSeed: [UInt8], mldsaSeed: [UInt8], edPub: [UInt8], mldsaPub: [UInt8]
        init(edSeed: [UInt8], mldsaSeed: [UInt8]) throws {
            let k = try SoftwareHybridKey(edSeed: edSeed, mldsaSeed: mldsaSeed)
            self.edSeed = edSeed; self.mldsaSeed = mldsaSeed; edPub = k.edPub; mldsaPub = k.mldsaPub
        }
        func edSign(_ m: [UInt8]) throws -> [UInt8] { Array(try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).signature(for: m)) }
        func mldsaSign(_ m: [UInt8], context: [UInt8]) throws -> [UInt8] {
            XCTAssertEqual(context, PqBin.utf8(PqHybrid.tagHybridSigEd25519MlDsa65V1))
            return try PqHybrid.mldsaSignMessage(mldsaSeed: mldsaSeed, m: m, deterministic: true)
        }
    }

    func testEnrolmentV3Vectors() throws {
        let v = try load("enrolment-v3")
        let creds = try load("credential")["fixtures"]!["credentials"]!
        let now = v["now"]!.safeInt!
        let cases = v["cases"]!.array!
        XCTAssertGreaterThan(cases.count, 25)
        for c in cases {
            let name = c["name"]!.string!, expect = c["expect"]!.string!, i = c["input"]!, out = c["output"]
            switch c["kind"]!.string! {
            case "request":
                var r: EnrolmentV3.Request?
                XCTAssertEqual(code { r = try EnrolmentV3.parseRequest(i["message"]!) }, expect, name)
                if let r {
                    XCTAssertEqual(["credId": .string(r.credId), "recordHash": .string(r.recordHash),
                                    "fingerprint": .string(try EnrolmentV3.fingerprint(credId: r.credId))], out, name)
                }
            case "proof":
                let rec = try EnrolmentV3.record(i["record"])
                let sec = i["secret"]!
                let secret = EnrolmentV3.ChallengeSecret(accountId: i["accountId"]!.string!, challenge: sec["challenge"]!.string!,
                                                         ssU: h(sec["ssU"]), ssB: sec["ssB"] == nil ? nil : h(sec["ssB"]))
                let transcript = i["transcript"]!.string!
                XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: secret, transcript: transcript, proof: i["proof"]!), expect, name)
                if expect == "ok" {
                    let f = creds[i["credential"]!.string!]!
                    let signer = try DeterministicSigner(edSeed: h(f["edSeed"]), mldsaSeed: h(f["mldsaXi"]))
                    let ckpt = f["ckptEdSeed"] == nil ? nil : try DeterministicSigner(edSeed: h(f["ckptEdSeed"]), mldsaSeed: h(f["ckptMldsaXi"]))
                    let again = try EnrolmentV3.prove(signer: signer, checkpoint: ckpt, kemUnlockSeed: h(f["kemUnlockSeed"]),
                                                      kemBackupSeed: rec.kemBackupPub == nil ? nil : h(f["kemBackupSeed"]),
                                                      record: rec, challenge: i["challenge"]!, transcript: transcript)
                    let want = i["proof"]!
                    XCTAssertEqual(Set(again.object!.keys), Set(want.object!.keys), name)
                    XCTAssertEqual(again["t"], want["t"], name)
                    XCTAssertEqual(again["kemConfirm"], want["kemConfirm"], name)
                    XCTAssertEqual(again["pop"]?["cred"], want["pop"]?["cred"], name)
                    XCTAssertEqual(again["pop"]?["mldsa"], want["pop"]?["mldsa"], name)
                    XCTAssertEqual(again["popCheckpoint"]?["mldsa"], want["popCheckpoint"]?["mldsa"], name)
                    XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: secret, transcript: transcript, proof: again), "ok", name)
                }
            case "result":
                let f = creds[i["credential"]!.string!]!
                var r: EnrolmentV3.Accepted?
                XCTAssertEqual(code {
                    r = try EnrolmentV3.acceptResult(message: i["message"]!, credId: f["credId"]!.string!, recordHash: f["recordHash"]!.string!,
                                                     requested: i["requested"]!.array!.compactMap(\.string),
                                                     kemBackupSeed: f["kemBackupSeed"] == nil ? nil : h(f["kemBackupSeed"]), now: now)
                }, expect, name)
                if let r {
                    var got: [String: JSONValue] = ["version": r.state.body["version"]!, "stateHash": .string(r.state.stateHash),
                                                    "permissions": .array(r.permissions.map { .string($0) })]
                    if let s = r.subRoots { got["subRoots"] = .object(s.mapValues { .string($0) }) }
                    if let w = r.walletKey { got["walletKey"] = .string(PqBin.hex(w)) }
                    if let u = r.umk { got["umk"] = .string(PqBin.hex(u)) }
                    XCTAssertEqual(.object(got), out, name)
                }
            default:
                XCTFail("unknown kind \(c["kind"]?.string ?? "")")
            }
        }
    }

    func testFreshEnrolmentRoundTrip() throws {
        let v = try load("enrolment-v3")
        guard let c = v["cases"]!.array!.first(where: { $0["name"]?.string == "result-member-phone" }) else { return XCTFail("no case") }
        let s = try SoftwareCredentialSecrets.generate(kind: "phone")
        let rec = try s.record(kind: "phone", custody: .software, uv: .none, createdAt: 1)
        let transcript = PqBin.hex(PqBin.random(32))
        let ch = try EnrolmentV3.challenge(accountId: PqBin.hex(PqBin.random(16)), record: rec)
        let proof = try EnrolmentV3.prove(secrets: s, record: rec, challenge: ch.message, transcript: transcript)
        XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: ch.secret, transcript: transcript, proof: proof), "ok")
        XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: ch.secret, transcript: PqBin.hex(PqBin.random(32)), proof: proof), "pop-bad-signature")
        let hops = c["input"]!["message"]!["hops"]!.array!
        XCTAssertEqual(code {
            _ = try EnrolmentV3.result(hops: hops, checkpoint: .null, approverCredId: rec.credIdHex, credId: rec.credIdHex, record: rec)
        }, "enrol-mismatch")
    }
}
