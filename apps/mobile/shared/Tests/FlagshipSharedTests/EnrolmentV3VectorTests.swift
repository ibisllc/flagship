import XCTest
import CryptoKit
@testable import FlagshipCore

/// The Swift reader of packages/protocol/test-vectors/enrolment-v3/vectors.json (pq-suites.md §34.4-§34.5, §31.5);
/// credential seeds come from test-vectors/credential fixtures.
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
                let ch = i["challenge"]!
                let fresh = {
                    EnrolmentV3.ChallengeSecret(accountId: i["accountId"]!.string!, challenge: sec["challenge"]!.string!,
                                                credId: creds[i["credential"]!.string!]!["credId"]!.string!,
                                                ssU: self.h(sec["ssU"]), ctU: self.h(ch["ctUnlock"]),
                                                ssB: sec["ssB"] == nil ? nil : self.h(sec["ssB"]),
                                                ctB: sec["ssB"] == nil ? nil : self.h(ch["ctBackup"]))
                }
                let secret = fresh()
                let transcript = i["transcript"]!.string!
                let first = EnrolmentV3.verifyProof(record: rec, secret: secret, transcript: transcript, proof: i["proof"]!)
                let got = i["twice"]?.isNull == false && i["twice"] != nil
                    ? EnrolmentV3.verifyProof(record: rec, secret: secret, transcript: transcript, proof: i["proof"]!) : first
                XCTAssertEqual(got, expect, name)
                if expect == "ok" {
                    let f = creds[i["credential"]!.string!]!
                    let signer = try DeterministicSigner(edSeed: h(f["edSeed"]), mldsaSeed: h(f["mldsaXi"]))
                    let again = try EnrolmentV3.prove(signer: signer, kemUnlockSeed: h(f["kemUnlockSeed"]),
                                                      kemBackupSeed: rec.kemBackupPub == nil ? nil : h(f["kemBackupSeed"]),
                                                      record: rec, challenge: i["challenge"]!, transcript: transcript)
                    let want = i["proof"]!
                    XCTAssertEqual(Set(again.object!.keys), Set(want.object!.keys), name)
                    XCTAssertEqual(again["t"], want["t"], name)
                    XCTAssertEqual(again["kemConfirm"], want["kemConfirm"], name)
                    XCTAssertEqual(again["pop"]?["cred"], want["pop"]?["cred"], name)
                    XCTAssertEqual(again["pop"]?["mldsa"], want["pop"]?["mldsa"], name)
                    XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: fresh(), transcript: transcript, proof: again), "ok", name)
                }
            case "matrix":
                XCTAssertEqual(.array(EnrolmentV3.secretsAllowed(kind: i["kind"]!.string!, permissions: i["permissions"]!.array!.compactMap(\.string)).map { .string($0) }),
                               out?["secrets"], name)
            case "result":
                let f = creds[i["credential"]!.string!]!
                var r: EnrolmentV3.Accepted?
                XCTAssertEqual(code {
                    r = try EnrolmentV3.acceptResult(message: i["message"]!, credId: f["credId"]!.string!, recordHash: f["recordHash"]!.string!,
                                                     requested: i["requested"]!.array!.compactMap(\.string), channel: i["channel"]!.string!,
                                                     kemBackupSeed: f["kemBackupSeed"] == nil ? nil : h(f["kemBackupSeed"]), now: now,
                                                     verifyReceipt: { self.stubReceipt($0, v) })
                }, expect, name)
                if let r {
                    let got: JSONValue = ["version": r.state.body["version"]!, "stateHash": .string(r.state.stateHash),
                                          "permissions": .array(r.permissions.map { .string($0) }),
                                          "secrets": .object(r.secrets.mapValues { .string(PqBin.hex($0)) }), "stored": r.stored.json]
                    XCTAssertEqual(got, out, name)
                }
            case "stored":
                let f = creds[i["credential"]!.string!]!
                let t = i["trusted"]!, a = t["approver"]!
                var opened: [String: [UInt8]]?
                XCTAssertEqual(code {
                    opened = try EnrolmentV3.openStored(i["stored"]!, accountId: t["accountId"]!.string!, credId: t["credId"]!.string!,
                                                        version: t["version"]!.safeInt!, stateHash: t["stateHash"]!.string!, umkEpoch: t["umkEpoch"]!.safeInt!,
                                                        approver: (a["credId"]!.string!, h(a["edPub"]), h(a["mldsaPub"])), kemBackupSeed: h(f["kemBackupSeed"]))
                }, expect, name)
                if let opened { XCTAssertEqual(["secrets": .object(opened.mapValues { .string(PqBin.hex($0)) })], out, name) }
            case "grant":
                let f = creds[i["credential"]!.string!]!
                let hops = i["hops"]!.array!
                var states: [AuthState.State] = []
                for hop in hops { states.append(try AuthState.verifyHop(states.last, hop, now: now)) }
                var got: (version: Int64, secrets: [String: [UInt8]])?
                XCTAssertEqual(code {
                    got = try EnrolmentV3.acceptGrantDelivery(message: i["message"]!, states: states, entries: hops, head: states.last!,
                                                              credId: f["credId"]!.string!, kemBackupSeed: h(f["kemBackupSeed"]), now: now)
                }, expect, name)
                if let got {
                    XCTAssertEqual(["version": .int(got.version), "secrets": .object(got.secrets.mapValues { .string(PqBin.hex($0)) })], out, name)
                }
            default:
                XCTFail("unknown kind \(c["kind"]?.string ?? "")")
            }
        }
    }

    /// The stand-in for P46 the vectors name: a receipt under the fixture key is verified at `now`.
    private func stubReceipt(_ r: JSONValue?, _ v: JSONValue) -> AuthState.VerifiedHeadReceipt? {
        guard let r, r["sig"]?["key"] == v["fixtures"]!["receiptKeyId"], r["accountId"] == v["fixtures"]!["accountId"],
              let version = r["version"]?.safeInt, let hash = r["stateHash"]?.string, let at = r["issuedAt"]?.safeInt else { return nil }
        let now = v["now"]!.safeInt!
        return AuthState.VerifiedHeadReceipt(accountId: r["accountId"]!.string!, version: version, stateHash: hash, pending: r["pending"]?.string ?? "",
                                             issuedAt: at, firstVerifiedAt: now, elapsedSinceVerifyMs: 0, verifiedThisBoot: true)
    }

    /// D on a phone: a result built here (the approver's software key, a fresh proof) is accepted by the same port; a
    /// result before a good proof, a second result and a stale head are refused.
    func testApproverRoundTrip() throws {
        let v = try load("enrolment-v3")
        let creds = try load("credential")["fixtures"]!["credentials"]!
        let now = v["now"]!.safeInt!
        guard let c = v["cases"]!.array!.first(where: { $0["name"]?.string == "result-member-phone" }) else { return XCTFail("no case") }
        let msg = c["input"]!["message"]!
        let hops = msg["hops"]!.array!
        let soft = { (n: String) throws -> SoftwareCredentialSecrets in
            let f = creds[n]!
            return try SoftwareCredentialSecrets(edSeed: self.h(f["edSeed"]), mldsaSeed: self.h(f["mldsaXi"]), kemUnlockSeed: self.h(f["kemUnlockSeed"]),
                                                 kemBackupSeed: f["kemBackupSeed"] == nil ? nil : self.h(f["kemBackupSeed"]))
        }
        let admin = try soft("admin-phone"), member = try soft("member-phone")
        let rec = try EnrolmentV3.record(creds["member-phone"]!["record"])
        let transcript = v["fixtures"]!["transcript"]!.string!
        let ch = try EnrolmentV3.challenge(accountId: v["fixtures"]!["accountId"]!.string!, record: rec)
        let proof = try EnrolmentV3.prove(secrets: member, record: rec, challenge: ch.message, transcript: transcript)
        let secrets = ["visitor-root": [UInt8](repeating: 7, count: 32)]
        func build(_ freshness: String = "fresh") throws -> JSONValue {
            try EnrolmentV3.result(hops: hops, challenge: ch.secret, approver: admin, credId: rec.credIdHex, record: rec, secrets: secrets,
                                   receipt: msg["receipt"]!, freshness: freshness, channel: transcript)
        }
        XCTAssertEqual(code { _ = try build() }, "enrol-mismatch")
        XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: ch.secret, transcript: transcript, proof: proof), "ok")
        XCTAssertEqual(EnrolmentV3.verifyProof(record: rec, secret: ch.secret, transcript: transcript, proof: proof), "replayed")
        XCTAssertEqual(code { _ = try build("auth-state-stale") }, "auth-state-stale")
        let result = try build()
        XCTAssertEqual(code { _ = try build() }, "replayed")
        let a = try EnrolmentV3.acceptResult(message: result, credId: rec.credIdHex, recordHash: rec.recordHashHex, requested: c["input"]!["requested"]!.array!.compactMap(\.string),
                                             channel: transcript, kemBackupSeed: member.kemBackupSeed, now: now, verifyReceipt: { self.stubReceipt($0, v) })
        XCTAssertEqual(a.secrets["visitor-root"], [UInt8](repeating: 7, count: 32))
        let srk = h(v["fixtures"]!["srk"])
        for (n, want) in v["fixtures"]!["subRoots"]!.object! { XCTAssertEqual(PqBin.hex(try EnrolmentV3.deriveSubRoot(srk: srk, name: n)), want.string, n) }
    }
}
