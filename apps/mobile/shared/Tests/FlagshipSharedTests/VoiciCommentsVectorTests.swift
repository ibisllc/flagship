import XCTest
@testable import FlagshipCore

/// Pins the Swift comments port (VoiciComments, the post fields of VoiciPage) to
/// packages/protocol/test-vectors/voici-comments/vectors.json (tools/voici-comments-vectors.ts; the TS replay is
/// packages/protocol/tests/voiciCommentsVectors.test.ts). CryptoKit's Ed25519 signatures are randomized, so the
/// accept and delete signatures are verified, never compared.
final class VoiciCommentsVectorTests: XCTestCase {
    typealias S = VoiciVectorSupport

    private func vectors() throws -> JSONValue {
        try S.load("packages/protocol/test-vectors/voici-comments/vectors.json", from: #filePath)
    }

    func testStreamsTextPosts() throws {
        let v = try vectors()
        for c in S.a(v["streams"]) {
            XCTAssertEqual(try VoiciComments.stream(pageId: S.s(c["pageId"]), postId: S.s(c["postId"])), S.s(c["stream"]))
        }
        for c in S.a(v["text"]) {
            XCTAssertEqual(VoiciComments.checkText(S.s(c["text"])), S.optS(c["expected"]), S.s(c["text"]))
        }
        for c in S.a(v["posts"]) {
            let got = VoiciPage.parseVoiciPost(c["post"])
            if c["ok"] == .bool(true) {
                let p = try XCTUnwrap(got, S.s(c["name"]))
                XCTAssertEqual(S.cj(p.json), S.cj(c["parsed"]!), S.s(c["name"]))
            } else {
                XCTAssertNil(got, S.s(c["name"]))
            }
        }
    }

    func testCommentChecks() throws {
        let v = try vectors()
        let env = try XCTUnwrap(WebEnvelope.parseWebEnvelope(v["comment"]!["envelope"]!))
        XCTAssertEqual(try VoiciComments.hash(env), S.s(v["comment"]?["hash"]))
        for c in S.a(v["commentChecks"]) {
            let ctx = c["ctx"]!
            let got = VoiciComments.check(
                c["envelope"]!,
                pageId: S.s(ctx["pageId"]), postId: S.s(ctx["postId"]), origin: S.s(ctx["origin"]),
                caKeys: S.a(ctx["caKeys"]).map { $0.string! }, now: S.i(ctx["now"]),
                fresh: ctx["fresh"] == .bool(true),
                blocked: ctx["blocked"].map { Set(S.a($0).map { $0.string! }) },
                revoked: ctx["revoked"].map { Set(S.a($0).map { $0.string! }) },
                rateLimit: ctx["rateLimited"] == .bool(true) ? { _ in .rateLimited } : nil
            )
            XCTAssertEqual(got.code, S.s(c["expected"]), S.s(c["name"]))
        }
    }

    func testAcceptReaderDeleteFollowReport() throws {
        let v = try vectors()
        let keys = v["keys"]!
        let acc = v["accept"]!
        let a = try XCTUnwrap(VoiciComments.parseAccept(acc["accept"]))
        XCTAssertEqual(S.text(try VoiciComments.canonicalAccept(a)), S.s(acc["canonical"]))
        XCTAssertTrue(CanonicalJson.ed25519VerifyHex(S.s(acc["signature"]), try VoiciComments.canonicalAccept(a), S.s(keys["ownerSignPub"])))
        let env = try XCTUnwrap(WebEnvelope.parseWebEnvelope(v["comment"]!["envelope"]!))
        let mine = try VoiciComments.signAccept(env, postId: S.s(keys["postId"]), acceptedAt: a.acceptedAt, ownerSignSeed: S.h(keys["ownerSignSeed"]))
        XCTAssertEqual(mine.accept, a)
        XCTAssertTrue(CanonicalJson.ed25519VerifyHex(mine.signature, try VoiciComments.canonicalAccept(a), S.s(keys["ownerSignPub"])))
        for c in S.a(v["readerChecks"]) {
            let w = c["want"]!
            let got = VoiciComments.verifyAccepted(c["item"]!, pageId: S.s(w["pageId"]), postId: S.s(w["postId"]), ownerSignPub: S.s(w["ownerSignPub"]))
            XCTAssertEqual(got != nil, c["ok"] == .bool(true), S.s(c["name"]))
        }
        let oc = v["ownerComment"]!
        let own = try XCTUnwrap(VoiciComments.parseOwnerComment(oc["comment"]))
        XCTAssertEqual(S.text(try VoiciComments.canonicalOwnerComment(own)), S.s(oc["canonical"]))
        let ownSig = try VoiciComments.signOwnerComment(own, ownerSignSeed: S.h(keys["ownerSignSeed"]))
        XCTAssertTrue(CanonicalJson.ed25519VerifyHex(ownSig, try VoiciComments.canonicalOwnerComment(own), S.s(keys["ownerSignPub"])))
        for c in S.a(v["ownerChecks"]) {
            let w = c["want"]!
            let got = VoiciComments.verifyOwnerComment(c["item"]!, pageId: S.s(w["pageId"]), postId: S.s(w["postId"]), ownerSignPub: S.s(w["ownerSignPub"]))
            XCTAssertEqual(got != nil, c["ok"] == .bool(true), S.s(c["name"]))
        }
        let row = VoiciComments.verifyStreamItem(oc["item"]!, pageId: S.s(keys["pageId"]), postId: S.s(keys["postId"]), ownerSignPub: S.s(keys["ownerSignPub"]))
        XCTAssertEqual(row?.owner, true)
        let d = v["delete"]!
        let del = try XCTUnwrap(VoiciComments.verifyDelete(d["del"], signature: S.s(d["signature"]), ownerSignPub: S.s(keys["ownerSignPub"])))
        XCTAssertEqual(S.text(try VoiciComments.canonicalDelete(del)), S.s(d["canonical"]))
        let mySig = try VoiciComments.signDelete(del, ownerSignSeed: S.h(keys["ownerSignSeed"]))
        XCTAssertNotNil(VoiciComments.verifyDelete(del.json, signature: mySig, ownerSignPub: S.s(keys["ownerSignPub"])))
        for c in S.a(v["deleteChecks"]) {
            let got = VoiciComments.verifyDelete(c["del"], signature: S.s(c["signature"]), ownerSignPub: S.s(c["ownerSignPub"]))
            XCTAssertEqual(got != nil, c["ok"] == .bool(true), S.s(c["name"]))
        }
        let f = v["follow"]!, fo = f["follow"]!
        XCTAssertEqual(CanonicalJson.sha256Hex(S.s(f["endpoint"])), S.s(fo["endpointHash"]))
        let fb = try VoiciComments.canonicalFollow(stream: S.s(fo["stream"]), op: S.s(fo["op"]), endpointHash: S.s(fo["endpointHash"]), issuedAt: S.i(fo["issuedAt"]))
        XCTAssertEqual(S.text(fb), S.s(f["canonical"]))
        XCTAssertTrue(WebEnvelope.p256VerifyP1363(S.s(f["signature"]), fb, S.s(keys["browserPub"])))
        let r = v["report"]!, ro = r["report"]!
        let rb = try VoiciComments.canonicalReport(pageId: S.s(ro["pageId"]), postId: S.s(ro["postId"]), msgId: S.s(ro["msgId"]), reason: S.s(ro["reason"]), note: S.s(ro["note"]), issuedAt: S.i(ro["issuedAt"]))
        XCTAssertEqual(S.text(rb), S.s(r["canonical"]))
        XCTAssertTrue(WebEnvelope.p256VerifyP1363(S.s(r["signature"]), rb, S.s(keys["browserPub"])))
    }

    /// The repost link opens the page editor only while the release switch is on (§15.7).
    func testRepostLink() throws {
        let h = String(repeating: "ab", count: 32), p = String(repeating: "0f", count: 16), i = String(repeating: "9c", count: 16)
        let url = try XCTUnwrap(URL(string: DeepLink.appRouteURL("voici-repost").absoluteString + "#u=carol&p=\(p)&i=\(i)&c=2&h=\(h)&k=quote"))
        let ref = VoiciPostRef(u: "carol", pageId: p, postId: i, chunk: 2, sha256: h)
        XCTAssertEqual(DeepLink.parse(url), ProductFeatures.voiciComments ? .voiciRepost(quote: true, ref: ref) : nil)
        XCTAssertEqual(VoiciPage.parseVoiciPostRef(ref.json), ref)
    }
}
