import XCTest
import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// The owner's side of voi.ci comments (docs/voici-and-messages.md §15) against the mock `.com`
/// (MockVoiciComClient, which answers the comment routes with `.com`'s checks): a visitor's comment waits until this
/// device accepts it under the page's key, then reads back as visitors see it; the owner deletes one, blocks an author
/// (whose next comment is dropped), comments as the page, and sees "quoted by" and a renamed original's new name.
@MainActor
final class VoiciCommentsLoopTests: XCTestCase {
    private var user = ""
    private var mock = MockVoiciComClient()

    override func setUp() {
        super.setUp()
        GymSeams.adminRootSeed = GymSeams.gymAdminRootSeed
        GymSeams.accountRootSeed = Data(repeating: 0x42, count: 32)
        user = "cmt-" + String(UUID().uuidString.prefix(8)).lowercased()
        mock = MockVoiciComClient()
        let admin = CanonicalJson.hex(try! CanonicalJson.ed25519PublicKey(seed: Array(GymSeams.gymAdminRootSeed)))
        mock.keys[user] = VoiciAccountKeys(irkPub: String(repeating: "11", count: 32), adminRootPub: admin)
    }

    override func tearDown() {
        GymSeams.adminRootSeed = nil
        GymSeams.accountRootSeed = nil
        super.tearDown()
    }

    private var nowMs: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// An admin store whose public page has one post that takes comments and one that doesn't.
    private func ownerWithPosts() async throws -> (MessagesStore, open: VoiciPost, closed: VoiciPost) {
        let s = MessagesStore()
        s.directDelivery = false
        s.configure(client: mock, username: user, deviceId: "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0", isDemo: false)
        await s.refresh()
        await s.goPublic()
        await s.addPost(text: "Comments welcome", links: [], images: [:], comments: true)
        await s.addPost(text: "No comments here", links: [], images: [:], comments: false)
        await s.publishNow()
        let posts = s.published?.chunks.flatMap { $0 } ?? []
        let open = try XCTUnwrap(posts.first { $0.text == "Comments welcome" })
        let closed = try XCTUnwrap(posts.first { $0.text == "No comments here" })
        XCTAssertTrue(open.comments)
        XCTAssertFalse(closed.comments)
        return (s, open, closed)
    }

    private func visitor(_ s: MessagesStore, seed: UInt8) throws -> MockVoiciVisitor {
        let pageId = try XCTUnwrap(s.index?.pageId)
        return try MockVoiciVisitor(secret: [UInt8](repeating: seed, count: 32), pageId: pageId, origin: Endpoints.voiciOrigin, now: nowMs)
    }

    func test_acceptDeleteAndBlockLoop() async throws {
        let (s, open, closed) = try await ownerWithPosts()
        let bob = try visitor(s, seed: 0x61)
        let eve = try visitor(s, seed: 0x62)

        // A closed post refuses; an open one holds the comment pending, unseen by readers.
        XCTAssertThrowsError(try mock.sendComment(postId: closed.id, envelope: try bob.comment("Hi", postId: closed.id, sentAt: nowMs)))
        try mock.sendComment(postId: open.id, envelope: try bob.comment("Lovely post", postId: open.id, sentAt: nowMs))
        try mock.sendComment(postId: open.id, envelope: try eve.comment("Buy cheap pills", postId: open.id, sentAt: nowMs))
        let before = await s.loadComments(postId: open.id)
        XCTAssertEqual(before?.items.count, 0, "Nothing shows before an owner device accepts.")

        // This device accepts both under the page's key; readers verify the accepts.
        let accepted = await s.acceptPendingComments()
        XCTAssertEqual(accepted, 2)
        let shownR = await s.loadComments(postId: open.id)
        let shown = try XCTUnwrap(shownR)
        XCTAssertEqual(shown.items.map(\.text), ["Lovely post", "Buy cheap pills"])
        XCTAssertEqual(shown.items.map(\.owner), [false, false])

        // Delete one; block the other's author (their comment goes too, and their next one is dropped).
        let bobRow = try XCTUnwrap(shown.items.first { $0.from == bob.pseudonymPub })
        let eveRow = try XCTUnwrap(shown.items.first { $0.from == eve.pseudonymPub })
        let deleted = await s.deleteComment(postId: open.id, msgId: bobRow.msgId)
        XCTAssertNil(deleted)
        let blocked = await s.blockCommenter(postId: open.id, row: eveRow)
        XCTAssertNil(blocked)
        XCTAssertTrue(mock.blocks[user]?.contains(eve.pseudonymPub) == true)
        try mock.sendComment(postId: open.id, envelope: try eve.comment("Again", postId: open.id, sentAt: nowMs))
        let afterAccept = await s.acceptPendingComments()
        XCTAssertEqual(afterAccept, 0)
        let afterR = await s.loadComments(postId: open.id)
        let after = try XCTUnwrap(afterR)
        XCTAssertTrue(after.items.isEmpty)
    }

    func test_aBlockedAuthorsPendingCommentIsDeletedNotAccepted() async throws {
        let (s, open, _) = try await ownerWithPosts()
        let eve = try visitor(s, seed: 0x63)
        try mock.sendComment(postId: open.id, envelope: try eve.comment("First", postId: open.id, sentAt: nowMs))
        // Blocked on another device (the Messages state), after the comment reached `.com`.
        let accepted0 = await s.acceptPendingComments()
        XCTAssertEqual(accepted0, 1)
        let rowR = await s.loadComments(postId: open.id)
        let row = try XCTUnwrap(rowR?.items.first)
        _ = await s.blockCommenter(postId: open.id, row: row)
        mock.blocks[user] = []  // `.com` lost the filter: the device's own copy of the block still refuses.
        try mock.sendComment(postId: open.id, envelope: try eve.comment("Second", postId: open.id, sentAt: nowMs))
        let accepted1 = await s.acceptPendingComments()
        XCTAssertEqual(accepted1, 0)
        XCTAssertEqual(mock.comments[s.index!.pageId]?.filter { $0.status == "pending" }.count, 0, "Refused comments are deleted, not left waiting.")
    }

    func test_theOwnerCommentsAsThePage() async throws {
        let (s, open, closed) = try await ownerWithPosts()
        let problem = await s.postOwnerComment(postId: open.id, text: "Thanks for reading!")
        XCTAssertNil(problem)
        let rowsR = await s.loadComments(postId: open.id)
        let rows = try XCTUnwrap(rowsR).items
        XCTAssertEqual(rows.map(\.text), ["Thanks for reading!"])
        XCTAssertEqual(rows.first?.owner, true)
        XCTAssertEqual(rows.first?.from, s.index?.ownerSignPub)
        let empty = await s.postOwnerComment(postId: open.id, text: "   ")
        XCTAssertNotNil(empty)
        let shut = await s.postOwnerComment(postId: closed.id, text: "Hello")
        XCTAssertNotNil(shut, "A post that doesn't take comments refuses the owner's too.")
        let gone = await s.deleteComment(postId: open.id, msgId: try XCTUnwrap(rows.first?.msgId))
        XCTAssertNil(gone)
        let after = await s.loadComments(postId: open.id)
        XCTAssertEqual(after?.items.count, 0)
    }

    func test_quotedByAndARenamedOriginalInThePostList() async throws {
        let (s, open, _) = try await ownerWithPosts()
        let pageId = try XCTUnwrap(s.index?.pageId)
        let original = String(repeating: "ab", count: 16)
        await s.addRepost(VoiciPostRef(u: "carol-old", pageId: original, postId: String(repeating: "cd", count: 16), chunk: 0, sha256: String(repeating: "ef", count: 32)))
        await s.publishNow()
        mock.quoteCounts[pageId] = [open.id: 3]
        mock.pageNames[original] = "carol-new"
        await s.loadPageMeta()
        XCTAssertEqual(s.quotedBy[open.id], 3)
        let repost = try XCTUnwrap(s.published?.chunks.flatMap { $0 }.first { $0.repost != nil }?.repost)
        XCTAssertEqual(s.refName(repost), "carol-new")
    }
}
