import XCTest
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/credential/vectors.json (pq-suites.md §27).
final class CredentialVectorTests: XCTestCase {
    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/credential/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("credential vectors not found above \(#filePath)")
    }

    private func h(_ v: Any?) -> [UInt8] { PqBin.unhex((v as? String) ?? "") ?? [] }

    private func code(_ f: () throws -> Void) -> String {
        do { try f(); return "ok" } catch let e as CredentialError { return e.code } catch { return "other:\(error)" }
    }

    func testCredentialVectors() throws {
        let v = try vectors()
        let creds = (v["fixtures"] as! [String: Any])["credentials"] as! [String: [String: Any]]
        let cases = v["cases"] as! [[String: Any]]
        XCTAssertGreaterThan(cases.count, 40)
        for c in cases {
            let name = c["name"] as! String, expect = c["expect"] as! String
            let i = c["input"] as! [String: Any]
            let out = c["output"] as? [String: Any]
            switch c["kind"] as! String {
            case "credential-id":
                XCTAssertEqual(PqBin.hex(Credential.credentialId(edPub: h(i["edPub"]), mldsaPub: h(i["mldsaPub"]))), out?["credId"] as? String, name)
                XCTAssertEqual(try Credential.parseRecord(i["record"]).recordHashHex, out?["recordHash"] as? String, name)
            case "record":
                var parsed: CredentialRecord?
                XCTAssertEqual(code { parsed = try Credential.parseRecord(i["record"]) }, expect, name)
                if let p = parsed {
                    XCTAssertEqual(p.credIdHex, out?["credId"] as? String, name)
                    XCTAssertEqual(p.recordHashHex, out?["recordHash"] as? String, name)
                }
            case "signature":
                let known = try (i["known"] as! [String]).map { try Credential.parseRecord(creds[$0]!["record"]) }
                XCTAssertEqual(code {
                    try Credential.verifySignature(among: known, purpose: i["purpose"] as! String, payload: h(i["payload"]), sig: i["sig"])
                }, expect, name)
            case "pop":
                let r = try Credential.parseRecord(i["record"])
                let transcript = (i["transcript"] as? String) == "none" ? nil : h(i["transcript"])
                let ssB = i["ssB"] == nil ? nil : h(i["ssB"])
                XCTAssertEqual(code {
                    try Credential.verifyEnrolmentProof(record: r, accountId: h(i["accountId"]), challenge: h(i["challenge"]), transcript: transcript,
                                                        ssU: h(i["ssU"]), ssB: ssB, pop: i["pop"], popCheckpoint: i["popCheckpoint"],
                                                        kemConfirm: h(i["kemConfirm"]))
                }, expect, name)
                let f = creds[i["credential"] as! String]!
                XCTAssertEqual(PqPrim.xwingDecapsulate(h(i["ctU"]), h(f["kemUnlockSeed"])).map(PqBin.hex), i["ssU"] as? String, name)
                if i["ctB"] != nil {
                    XCTAssertEqual(PqPrim.xwingDecapsulate(h(i["ctB"]), h(f["kemBackupSeed"])).map(PqBin.hex), i["ssB"] as? String, name)
                }
                if expect == "ok" {
                    XCTAssertEqual(Credential.popStatement(accountId: h(i["accountId"]), credId: r.credId, recordHash: r.recordHash,
                                                           challenge: h(i["challenge"]), transcript: transcript), out?["statement"] as? String, name)
                    let resp = try Credential.kemConfirmRespond(kemUnlockSeed: h(f["kemUnlockSeed"]), kemBackupSeed: i["ctB"] == nil ? nil : h(f["kemBackupSeed"]),
                                                                accountId: h(i["accountId"]), credId: r.credId, challenge: h(i["challenge"]),
                                                                recordHash: r.recordHash, ctU: h(i["ctU"]), ctB: i["ctB"] == nil ? nil : h(i["ctB"]))
                    XCTAssertEqual(PqBin.hex(resp), out?["kemConfirm"] as? String, name)
                }
            default:
                XCTFail("unknown kind \(c["kind"] ?? "")")
            }
        }
    }

    func testFixtureRecordsFromSeedsAndSigning() throws {
        let v = try vectors()
        let f = ((v["fixtures"] as! [String: Any])["credentials"] as! [String: [String: Any]])["admin-phone"]!
        let rec = f["record"] as! [String: Any]
        let s = try SoftwareCredentialSecrets(edSeed: h(f["edSeed"]), mldsaSeed: h(f["mldsaXi"]), kemUnlockSeed: h(f["kemUnlockSeed"]), kemBackupSeed: h(f["kemBackupSeed"]),
                                              checkpointEdSeed: h(f["ckptEdSeed"]), checkpointMldsaSeed: h(f["ckptMldsaXi"]))
        let r = try s.record(kind: "phone", custody: CredentialCustody(rawValue: rec["custody"] as! String)!, uv: CredentialUv(rawValue: rec["uv"] as! String)!,
                             createdAt: (rec["createdAt"] as! NSNumber).int64Value)
        XCTAssertEqual(r.credIdHex, f["credId"] as? String)
        XCTAssertEqual(r.recordHashHex, f["recordHash"] as? String)
        let sig = try Credential.sign(s, purpose: Credential.tagEnrolPop, payload: [1, 2, 3])
        XCTAssertNoThrow(try Credential.verifySignature(edPub: r.edPub, mldsaPub: r.mldsaPub, purpose: Credential.tagEnrolPop, payload: [1, 2, 3], sig: sig.json))
    }

    func testFreshCredentialEnrols() throws {
        let s = try SoftwareCredentialSecrets.generate(kind: "phone")
        let probe = CredentialCustodyProbe.run()
        let r = try s.record(kind: "phone", custody: probe.label, uv: probe.uv, createdAt: 1)
        XCTAssertNotNil(r.checkpointKey)
        let account = PqBin.random(16), challenge = PqBin.random(32)
        let ch = try Credential.kemConfirmChallenge(r)
        let confirm = try Credential.kemConfirmRespond(kemUnlockSeed: s.kemUnlockSeed, kemBackupSeed: s.kemBackupSeed, accountId: account, credId: r.credId,
                                                       challenge: challenge, recordHash: r.recordHash, ctU: ch.ctU, ctB: ch.ctB)
        let st = PqBin.utf8(Credential.popStatement(accountId: account, credId: r.credId, recordHash: r.recordHash, challenge: challenge, transcript: nil))
        let pop = try Credential.sign(s, purpose: Credential.tagEnrolPop, payload: st)
        let popCheckpoint = try Credential.signWithCheckpointKey(XCTUnwrap(s.checkpoint), purpose: Credential.tagEnrolPop, payload: st)
        XCTAssertNoThrow(try Credential.verifyEnrolmentProof(record: r, accountId: account, challenge: challenge, transcript: nil, ssU: ch.ssU, ssB: ch.ssB,
                                                             pop: pop.json, popCheckpoint: popCheckpoint, kemConfirm: confirm))
        XCTAssertEqual(code {
            try Credential.verifyEnrolmentProof(record: r, accountId: account, challenge: challenge, transcript: nil, ssU: ch.ssU, ssB: ch.ssB,
                                                pop: pop.json, kemConfirm: confirm)
        }, "pop-bad-signature")
    }

    func testCustodyProbeLabelIsTheWeakerHalf() {
        XCTAssertEqual(CredentialCustodyProbe(mldsa: .hardware, ed: .hardwareWrapped).label, .hardwareWrapped)
        XCTAssertEqual(CredentialCustodyProbe(mldsa: .software, ed: .hardwareWrapped).label, .software)
        XCTAssertTrue(CredentialCustody.hardware.meets(.hardwareWrapped))
        XCTAssertFalse(CredentialCustody.software.meets(.hardwareWrapped))
        let p = CredentialCustodyProbe.run()
        XCTAssertLessThanOrEqual(p.label, p.mldsa)
    }
}
