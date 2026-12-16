import XCTest
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore
@testable import FlagshipUI

/// Restore a backup into a running server against the mock box (docs/restore-into-server.md §7).
@MainActor
final class RestoreMergeViewModelTests: XCTestCase {
    private let fqdn = "home.demo.flagship.services"
    private let admin = Curve25519.Signing.PrivateKey()

    private struct Missing: Error {}

    private func need<T>(_ v: T?) throws -> T {
        guard let v else { throw Missing() }
        return v
    }

    private func run(_ body: () async throws -> Void) async {
        do { try await body() } catch { XCTFail("\(error)") }
    }

    private let umk = [UInt8](repeating: 0x2a, count: 32)
    private let authorizer = MockRestoreAuthorizer()

    /// A v3 backup file of this account: the account wrap is sealed to the recipient its umk derives.
    private func backupFile(archiveId: String) throws -> Data {
        let ids = ServerBackupV3.Ids(accountId: String(repeating: "ac", count: 16), serverId: String(repeating: "5e", count: 32), archiveId: archiveId)
        let ck = [UInt8](repeating: 0x42, count: 32)
        let recipient = try AccountBackupRecipient.recipient(umk: umk)
        let wrap = try ServerBackupV3.sealWrap(ids, role: "account", recipientId: recipient.keyId,
                                               recipientPub: try AccountBackupRecipient.checkRecipient(recipient), contentKey: ck, issuedAt: 1)
        let body: [String: Any] = [
            "createdAt": 1_793_000_000_000,
            "server": ["name": "home", "domain": "home.demo.flagship.services", "bootUnlockMode": "auto", "diskEncryption": "luks"],
            "apps": [["serviceId": "demo--notes", "name": "notes"]], "left": [], "includes": [], "excludes": [],
            "data": ["fileName": "home.flagship-data", "bytes": 4096, "sha256": String(repeating: "ab", count: 32), "frameBytes": 1 << 20],
        ]
        let f = try ServerBackupV3.sealFile(ids, contentKey: ck, slots: [wrap], bodyJson: try JSONSerialization.data(withJSONObject: body),
                                            nonce: [UInt8](repeating: 1, count: 12))
        let text = "{\"magic\":\"flagship-backup\",\"v\":3,\"accountId\":\"\(ids.accountId)\",\"serverId\":\"\(ids.serverId)\",\"archiveId\":\"\(archiveId)\",\"slots\":[{\"kind\":\"account\",\"recipientKeyId\":\"\(wrap.recipientKeyId!)\",\"sealedHex\":\"\(wrap.sealedHex!)\"}],\"bodyNonceHex\":\"\(f.bodyNonceHex)\",\"bodyHex\":\"\(f.bodyHex)\"}"
        return Data(text.utf8)
    }

    private struct World {
        let c: MockScreensClient
        let m: RestoreMergeViewModel
        let saved: SavedBackup
    }

    private func world(admin isAdmin: Bool = true, pq: PqSignatureWire? = nil) throws -> World {
        let c = MockScreensClient()
        c.simulatedLatency = 0
        let archiveId = "00112233445566778899aabbccddeeff"
        let saved = c.makeSavedBackup(createdAt: 1_793_700_000_000, id: archiveId)
        c.savedBackupsList = [saved]
        c.restoreMergeSavedFiles[archiveId] = try backupFile(archiveId: archiveId)
        let key = admin, k = umk
        let m = RestoreMergeViewModel(serverFqdn: fqdn, isAdminDevice: isAdmin, clients: .shared(c),
                                      signer: { _ in key }, accountKeys: { ServerBackupFormat.AccountKeys(umks: [k]) }, authorizer: authorizer,
                                      pqSigner: { _, _ in pq },
                                      now: { 1_794_000_000_000 }, pollNs: 1_000_000)
        return World(c: c, m: m, saved: saved)
    }

    func testOpensASavedBackupUnderASignedStageAndPreselectsTheSafeDefaults() async {
        await run {
        let w = try world(); let c = w.c, m = w.m, saved = w.saved
        await m.start(.saved(saved))
        XCTAssertEqual(m.phase, .choosing)
        let stage = try need(c.restoreMergeStages.first)
        XCTAssertEqual(stage.order.source, "saved")
        XCTAssertEqual(stage.order.serverDomain, fqdn)
        let bytes = try ServerRestoreMerge.stageBytes(.init(serverDomain: stage.order.serverDomain, archiveId: stage.order.archiveId, bytes: stage.order.bytes,
                                                            sha256: stage.order.sha256, source: stage.order.source, issuedAt: stage.order.issuedAt))
        XCTAssertTrue(admin.publicKey.isValidSignature(try need(HexUtil.decode(stage.signatureHex)), for: bytes))
        XCTAssertEqual(c.restoreMergeCommits, ["ee00112233445566778899aabbccddeeff"], "the key goes sealed to this box")
        XCTAssertEqual(authorizer.calls.map(\.into), [.runningServer])
        XCTAssertEqual(m.choices["demo--notes"]?.action, "keep")
        XCTAssertEqual(m.choices["demo--todo"]?.action, "install")
        XCTAssertEqual(m.choices["demo--chess"]?.action, "skip")
        XCTAssertEqual(m.choices["sam--blog"]?.action, "copy")
        XCTAssertEqual(m.apps(in: .different).map(\.name), ["blog"])
        }
    }

    func testTheSignedPlanIsExactlyTheChoicesWithTheGuards() async {
        await run {
        let w = try world(); let c = w.c, m = w.m, saved = w.saved
        await m.start(.saved(saved))
        let notes = try need(m.preview?.apps.first { $0.archivedServiceId == "demo--notes" })
        m.choose(notes, action: "replace")
        m.choose(notes, action: "install")
        XCTAssertEqual(m.choices["demo--notes"]?.action, "replace", "an action the box refused is never chosen")
        await m.restore()
        XCTAssertEqual(m.phase, .done)
        let plan = try need(c.restoreMergePlans.first)
        let lines = try need(plan.lines)
        let replace = try need(lines.first { $0.archivedServiceId == "demo--notes" })
        XCTAssertEqual(replace.guardCode, notes.guards?.guardCode)
        XCTAssertEqual(replace.guardGen, 0)
        XCTAssertEqual(lines.first { $0.archivedServiceId == "sam--blog" }?.targetServiceId, "demo--blog-restored")
        let sha = try ServerRestoreMerge.planSha256(lines.map { .init(archivedServiceId: $0.archivedServiceId, action: $0.action, targetServiceId: $0.targetServiceId, sameApp: $0.sameApp, guardCode: $0.guardCode, guardSchema: $0.guardSchema, guardGen: $0.guardGen) })
        XCTAssertEqual(plan.order.planSha256, sha)
        let bytes = try ServerRestoreMerge.mergeBytes(.init(serverDomain: plan.order.serverDomain, restoreId: plan.order.restoreId, archiveId: plan.order.archiveId, sha256: plan.order.sha256, planSha256: plan.order.planSha256, issuedAt: plan.order.issuedAt, expiresAt: plan.order.expiresAt))
        XCTAssertTrue(admin.publicKey.isValidSignature(try need(HexUtil.decode(plan.signatureHex)), for: bytes))
        XCTAssertEqual(m.undoPoints.map(\.serviceId), ["demo--notes"])
        }
    }

    func testRestoreStaysOffWithOnlyKeepAndSkipOrABadCopyName() async {
        await run {
        let w = try world(); let m = w.m, saved = w.saved
        await m.start(.saved(saved))
        for a in m.preview?.apps ?? [] { m.choose(a, action: a.allowed.contains("keep") ? "keep" : "skip") }
        XCTAssertFalse(m.canRestore)
        let blog = try need(m.preview?.apps.first { $0.name == "blog" })
        m.choose(blog, action: "copy")
        m.setCopyName(blog, "Bad Name")
        XCTAssertFalse(m.canRestore)
        m.setCopyName(blog, "blog-2")
        XCTAssertTrue(m.canRestore)
        }
    }

    func testTheBoxRefusalIsShownAndUndoIsSigned() async {
        await run {
        let w = try world(); let c = w.c, m = w.m, saved = w.saved
        await m.start(.saved(saved))
        c.restoreMergeNextRefusal = ("plan-guard-mismatch", "An app changed since you chose. Look at the choices again.")
        await m.restore()
        XCTAssertEqual(m.actionError, "An app changed since you chose. Look at the choices again.")
        let notes = try need(m.preview?.apps.first { $0.archivedServiceId == "demo--notes" })
        m.choose(notes, action: "replace")
        await m.restore()
        let p = try need(m.undoPoints.first)
        await m.undo(p, discard: false)
        let u = try need(c.restoreMergeUndos.first)
        XCTAssertEqual(u.order.action, "undo")
        XCTAssertTrue(admin.publicKey.isValidSignature(try need(HexUtil.decode(u.signatureHex)),
                                                       for: try ServerRestoreMerge.undoBytes(.init(serverDomain: u.order.serverDomain, restoreId: u.order.restoreId, serviceId: u.order.serviceId, action: u.order.action, issuedAt: u.order.issuedAt))))
        XCTAssertTrue(m.undoPoints.isEmpty)
        }
    }

    func testTheWordsForEachAction() {
        let a = MockScreensClient.restoreMergeDemoApps()[0]
        XCTAssertFalse(RestoreMergeViewModel.consequence("replace", a).isEmpty)
        XCTAssertEqual(RestoreMergeViewModel.refusal("busy"), String(localized: "It is being changed right now. Try again when that is done."))
    }

    func testANonAdminDeviceCannotStart() async {
        await run {
        let w = try world(admin: false); let c = w.c, m = w.m, saved = w.saved
        await m.start(.saved(saved))
        XCTAssertEqual(m.phase, .failed(RestoreMergeViewModel.adminOnly))
        XCTAssertTrue(c.restoreMergeStages.isEmpty)
        }
    }

    func testAQuantumSafeServerGetsTheHybridHalfOnEveryOrder() async {
        await run {
        let wire = PqSignatureWire(suite: "hybrid-ed25519-mldsa65/v1", signature: "ab")
        let w = try world(pq: wire); let c = w.c, m = w.m, saved = w.saved
        await m.start(.saved(saved))
        XCTAssertEqual(c.restoreMergeStages.first?.pqSignature, wire)
        let notes = try need(m.preview?.apps.first { $0.archivedServiceId == "demo--notes" })
        m.choose(notes, action: "replace")
        await m.restore()
        XCTAssertEqual(c.restoreMergePlans.first?.pqSignature, wire)
        await m.undo(try need(m.undoPoints.first), discard: true)
        XCTAssertEqual(c.restoreMergeUndos.first?.pqSignature, wire)
        XCTAssertEqual(c.restoreMergeUndos.first?.order.action, "discard")
        }
    }

    func testAQuantumSafeRefusalSaysHowToSignIt() {
        let e = ScreensClientError.http(status: 403, message: #"{"error":"x","code":"needs-hybrid"}"#)
        XCTAssertEqual(RestoreMergeViewModel.message(e), String(localized: "This server needs a quantum-safe signature. Turn on Quantum-safe protection on this device and try again."))
    }
}
