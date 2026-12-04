import XCTest
@testable import FlagshipCore

/// The phone's reader of the signed feature rights against packages/protocol/test-vectors/feature-rights/vectors.json
/// and the CA's hybrid key against packages/protocol/test-vectors/ca-key-pq/vectors.json.
final class FeatureRightsVectorTests: XCTestCase {
    private func root() throws -> URL {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol").path) { return dir }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("repo root not found")
    }

    private func load(_ set: String) throws -> [String: Any] {
        let url = try root().appendingPathComponent("packages/protocol/test-vectors/\(set)/vectors.json")
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func trust(_ k: [String: Any], keys: [String]? = nil, bindings: [Any]? = nil, pinKeyIds: [String]? = nil) -> FeatureRights.Trust {
        let pin = k["pin"] as! [String: Any]
        return FeatureRights.Trust(authorizedCaKeys: keys ?? [k["caEd25519PubHex"] as! String], holderBindings: bindings ?? [k["holderBinding"]!],
                                   pin: CaLeasePq.Pin(keyIds: pinKeyIds ?? (pin["keyIds"] as! [String]), legacyLeases: []))
    }

    private func reason(_ f: () throws -> Any) -> String? {
        do { _ = try f(); return nil } catch let r as FeatureRights.Refusal { return r.reason } catch { return "\(error)" }
    }

    func testTheCaKeyStatement() throws {
        let k = try load("ca-key-pq")
        let v = try load("feature-rights")
        let now = (v["now"] as! NSNumber).int64Value
        let b = try FeatureRights.verifyCaKeyPq(k["caPq"], trust: trust(k), now: now)
        XCTAssertEqual(b.ed25519PubHex, k["caEd25519PubHex"] as? String)
        for r in k["refused"] as! [[String: Any]] {
            let t = trust(k, keys: r["authorizedCaKeys"] as? [String], bindings: r["holderBindings"] as? [Any])
            XCTAssertEqual(reason { try FeatureRights.verifyCaKeyPq(r["caPq"], trust: t, now: now) }, r["reason"] as? String, r["why"] as? String ?? "")
        }
        XCTAssertEqual(reason { try FeatureRights.verifyCaKeyPq(k["caPq"], trust: self.trust(k, pinKeyIds: []), now: now) }, "ca-pq-pin-unconfigured")
    }

    func testTheDocument() throws {
        let k = try load("ca-key-pq")
        let v = try load("feature-rights")
        let now = (v["now"] as! NSNumber).int64Value
        func expect(_ e: [String: Any]) -> (String, String, String?, Bool) {
            (e["subjectKind"] as! String, e["subjectId"] as! String, e["audience"] as? String, (e["allowRunning"] as? Bool) ?? false)
        }
        for a in v["accepted"] as! [[String: Any]] {
            let signed = a["signed"] as! [String: Any]
            XCTAssertEqual(String(decoding: try FeatureRights.canonical(signed), as: UTF8.self), a["canonicalUtf8"] as? String)
            let (kind, sid, aud, run) = expect(a["expect"] as! [String: Any])
            let got = try FeatureRights.verify(signed, subjectKind: kind, subjectId: sid, audience: aud, now: now, trust: trust(k), allowRunning: run)
            let known = a["knownRights"] as! [String: Any]
            XCTAssertEqual(Set(got.doc.rights.keys), Set(known.keys), a["why"] as? String ?? "")
            for (id, raw) in known { XCTAssertEqual(got.doc.rights[id], FeatureRights.value(raw), id) }
        }
        for r in v["refused"] as! [[String: Any]] {
            let (kind, sid, aud, run) = expect(r["expect"] as! [String: Any])
            let at = (r["now"] as? NSNumber)?.int64Value ?? now
            XCTAssertEqual(reason { try FeatureRights.verify(r["doc"], subjectKind: kind, subjectId: sid, audience: aud, now: at, trust: self.trust(k), allowRunning: run) },
                           r["reason"] as? String, r["why"] as? String ?? "")
        }
        for r in v["running"] as! [[String: Any]] {
            let (kind, sid, aud, run) = expect(r["expect"] as! [String: Any])
            let at = (r["now"] as! NSNumber).int64Value
            let got = try FeatureRights.verify(r["doc"], subjectKind: kind, subjectId: sid, audience: aud, now: at, trust: trust(k), allowRunning: run)
            XCTAssertEqual(got.fresh, r["fresh"] as? Bool, r["why"] as? String ?? "")
        }
        for u in v["updates"] as! [[String: Any]] {
            func mark(_ x: Any?) -> FeatureRights.Mark? {
                guard let o = x as? [String: Any] else { return nil }
                return .init(incarnation: (o["incarnation"] as! NSNumber).int64Value, keyEpoch: (o["keyEpoch"] as! NSNumber).int64Value,
                             policyRevision: (o["policyRevision"] as! NSNumber).int64Value, issuedAt: (o["issuedAt"] as! NSNumber).int64Value)
            }
            XCTAssertEqual(FeatureRights.updateRefusal(held: mark(u["held"]), next: mark(u["next"])!), u["refusal"] as? String, u["why"] as? String ?? "")
        }
    }

    func testTheHolderKeepsTheNewestAndSaysWhatItKnows() async throws {
        let k = try load("ca-key-pq")
        let v = try load("feature-rights")
        let now = (v["now"] as! NSNumber).int64Value
        let doc = (v["accepted"] as! [[String: Any]])[0]["signed"] as! [String: Any]
        let defaults = UserDefaults(suiteName: "rights-\(UUID().uuidString)")!
        let h = FeatureRightsHolder(defaults: defaults)
        let t = trust(k)
        let a = await h.load(kind: "account", id: "alice", now: now, trust: { t }, fetch: { (200, doc) })
        guard case .known(let d, offline: false) = a.status(now: now) else { return XCTFail("not known") }
        XCTAssertEqual(d.plan, "pro")
        // Offline: the held document until its expiry, then unknown (never Free).
        let off = await h.load(kind: "account", id: "alice", now: now + 1, trust: { t }, fetch: { nil })
        if case .known(_, offline: true) = off.status(now: now + 1) {} else { XCTFail("held document not shown offline") }
        XCTAssertEqual(off.status(now: d.expiresAt), .unknown)
        // A format this build doesn't read asks for an update.
        var newer = doc
        newer["version"] = 2
        let up = await FeatureRightsHolder(defaults: UserDefaults(suiteName: "rights-\(UUID().uuidString)")!).load(kind: "account", id: "alice", now: now, trust: { t }, fetch: { (200, newer) })
        XCTAssertEqual(up.status(now: now), .update)
        // Stored and read back by a fresh holder on the same device.
        XCTAssertEqual(FeatureRightsHolder(defaults: defaults).held(kind: "account", id: "alice")?.signature, d.signature)
    }
}
