import XCTest
import CryptoKit
@testable import FlagshipAPI
@testable import FlagshipCore
@testable import FlagshipUI

/// The iOS app-sync order against THE reference,
/// `packages/protocol/test-vectors/app-sync/vectors.json`, loaded from disk.
final class AppSyncVectorTests: XCTestCase {

    private func vectors() throws -> [String: Any] {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<14 {
            let url = dir.appendingPathComponent("packages/protocol/test-vectors/app-sync/vectors.json")
            if FileManager.default.fileExists(atPath: url.path) {
                return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("vectors.json not found above \(#filePath)")
    }

    private func order(_ o: [String: Any]) -> AppSyncOrder {
        AppSyncOrder(serviceId: o["serviceId"] as! String, enabled: (o["enabled"] as! NSNumber).boolValue,
                     issuedAt: (o["issuedAt"] as! NSNumber).int64Value)
    }

    func test_canonicalBytesAndPinnedSignatures() throws {
        let v = try vectors()
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: XCTUnwrap(HexUtil.decode(v["seedHex"] as! String)))
        XCTAssertEqual(HexUtil.encode(key.publicKey.rawRepresentation), v["publicKeyHex"] as? String)
        let cases = try XCTUnwrap(v["vectors"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let o = order(try XCTUnwrap(c["order"] as? [String: Any]))
            let bytes = try o.canonicalBytes()
            XCTAssertEqual(String(data: bytes, encoding: .utf8), c["canonicalUtf8"] as? String)
            let pinned = try XCTUnwrap(HexUtil.decode(c["signatureHex"] as! String))
            XCTAssertTrue(key.publicKey.isValidSignature(pinned, for: bytes))
            let req = try AppSyncOrderSigner.signed(serviceId: o.serviceId, enabled: o.enabled,
                                                    key: key, issuedAt: o.issuedAt)
            XCTAssertEqual(req.order, o)
            XCTAssertTrue(key.publicKey.isValidSignature(try XCTUnwrap(HexUtil.decode(req.signature)), for: bytes))
            let flipped = AppSyncOrder(serviceId: o.serviceId, enabled: !o.enabled, issuedAt: o.issuedAt)
            let later = AppSyncOrder(serviceId: o.serviceId, enabled: o.enabled, issuedAt: o.issuedAt + 1)
            for t in [flipped, later] {
                XCTAssertFalse(key.publicKey.isValidSignature(pinned, for: try t.canonicalBytes()))
            }
        }
    }

    func test_refusedOrders() throws {
        let refused = try XCTUnwrap(try vectors()["refused"] as? [[String: Any]])
        XCTAssertFalse(refused.isEmpty)
        for r in refused {
            let o = order(try XCTUnwrap(r["order"] as? [String: Any]))
            XCTAssertThrowsError(try o.canonicalBytes(), r["why"] as? String ?? "")
        }
    }

    func test_requestBodyShapeAndStatusDecode() throws {
        let req = AppSyncOrderRequest(order: AppSyncOrder(serviceId: "u--notes", enabled: true, issuedAt: 7), signature: "ab")
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(req)) as? [String: Any])
        XCTAssertEqual(body.keys.sorted(), ["order", "signature"])
        let o = try XCTUnwrap(body["order"] as? [String: Any])
        XCTAssertEqual(o.keys.sorted(), ["enabled", "issuedAt", "serviceId"])
        let view = try JSONDecoder().decode(AppSyncView.self, from: Data("""
        {"serviceId":"u--notes","on":true,"source":"app","blocked":null,"orderIssuedAt":null,
         "members":["a.u.flagship.services"],"role":"standby","term":3,"primary":"a.u.flagship.services",
         "cloned":false,"lastError":null,"changedAt":9}
        """.utf8))
        XCTAssertEqual(view.role, .standby)
        XCTAssertEqual(view.source, .app)
        XCTAssertEqual(view.term, 3)
        XCTAssertEqual(view.orderIssuedAt, 0)
        XCTAssertEqual(view.members, ["a.u.flagship.services"])
        XCTAssertNil(view.lastError)
        XCTAssertNil(view.blocked)
        let held = try JSONDecoder().decode(AppSyncView.self, from: Data("""
        {"serviceId":"u--notes","on":false,"source":"owner","blocked":"Live sync is part of Pro.","orderIssuedAt":5,"role":"off"}
        """.utf8))
        XCTAssertFalse(held.on)
        XCTAssertTrue(held.wanted)
        XCTAssertEqual(held.blocked, "Live sync is part of Pro.")
        let odd = try JSONDecoder().decode(AppSyncView.self, from: Data(#"{"serviceId":"u--x","role":"sideways","source":"?"}"#.utf8))
        XCTAssertEqual(odd.role, .off)
        XCTAssertEqual(odd.source, .none)
        XCTAssertFalse(odd.on)
        let app = try JSONDecoder().decode(AppSummary.self, from: Data("""
        {"serviceId":"u--notes","creator":"u","slug":"notes","urlLabel":"notes","url":"https://x/","status":"running",
         "installedAt":1,"syncRequested":true}
        """.utf8))
        XCTAssertEqual(app.syncRequested, true)
    }
}

/// "Keep this app's data on every server" on the app's page.
@MainActor
final class AppSyncControllerTests: XCTestCase {
    private let serviceId = "u--notes"
    private let home = "home.bright-maple.flagship.services"
    private let cabin = "cabin.bright-maple.flagship.services"
    private let office = "office.bright-maple.flagship.services"
    private let key = Curve25519.Signing.PrivateKey()

    private var pods: [PodInfo] {
        [PodInfo(podId: "h", name: "Home", fqdn: home, status: .online),
         PodInfo(podId: "c", name: "Cabin", fqdn: cabin, status: .online),
         PodInfo(podId: "o", name: "Office", fqdn: office, status: .online)]
    }

    private func box(_ fqdn: String, leads: Bool = false) -> MockScreensClient {
        let c = MockScreensClient()
        c.simulatedLatency = 0
        c.mockBoxDomain = fqdn
        c.appSyncLeads = leads
        return c
    }

    private func controller(_ pods: [PodInfo], boxes: [String: MockScreensClient], tier: String? = nil,
                            canChange: Bool = true, requested: Bool = false,
                            pq: AppSyncPqSigner? = nil) -> AppSyncController {
        let factory = PodScreensClientFactory { fqdn in boxes[fqdn] ?? MockScreensClient() }
        let key = self.key
        return AppSyncController(serviceId: serviceId, appName: "Notes", requested: requested, candidates: pods,
                                 clients: factory, canChange: canChange, planTier: tier,
                                 signer: { _ in key }, pqSigner: pq, now: { Date(timeIntervalSince1970: 1_764_633_600) })
    }

    func test_needsTwoServers() async {
        let one = controller([pods[0]], boxes: [home: box(home)])
        await one.load()
        XCTAssertFalse(one.enoughServers)
        XCTAssertFalse(one.switchEnabled)
        let sent = await one.setOn(true)
        XCTAssertFalse(sent)
        XCTAssertFalse(one.isOn)
    }

    func test_turnOnSignsOnceAndSendsToEveryServerWithTheApp() async throws {
        let boxes = [home: box(home), cabin: box(cabin, leads: true), office: box(office)]
        let s = controller(pods, boxes: boxes, tier: "maker")
        await s.load()
        XCTAssertTrue(s.loaded)
        XCTAssertEqual(s.rows.map(\.state), [.off, .off, .off])
        XCTAssertFalse(s.isOn)
        let ok = await s.setOn(true)
        XCTAssertTrue(ok)
        let sent = try XCTUnwrap(boxes[home]!.appSyncOrderCalls.first)
        XCTAssertEqual(boxes[cabin]!.appSyncOrderCalls, [sent])
        XCTAssertEqual(boxes[office]!.appSyncOrderCalls, [sent])
        XCTAssertEqual(sent.order, AppSyncOrder(serviceId: serviceId, enabled: true, issuedAt: 1_764_633_600_000))
        XCTAssertNil(sent.pqSignature)
        XCTAssertTrue(key.publicKey.isValidSignature(try XCTUnwrap(HexUtil.decode(sent.signature)),
                                                     for: try sent.order.canonicalBytes()))
        XCTAssertEqual(s.message, AppSyncCopy.accepted(["Home", "Cabin", "Office"]))
        XCTAssertTrue(s.isOn)
        XCTAssertFalse(s.turnedOnByApp)
        XCTAssertEqual(s.roleLabel(for: cabin)?.label, AppSyncCopy.master)
        XCTAssertEqual(s.roleLabel(for: home)?.label, AppSyncCopy.copying)
        let again = await s.setOn(true)
        XCTAssertFalse(again, "nothing new to send")
        // Off goes to every server too.
        let off = await s.setOn(false)
        XCTAssertTrue(off)
        XCTAssertEqual(boxes[office]!.appSyncOrderCalls.last?.order.enabled, false)
        XCTAssertFalse(s.isOn)
        XCTAssertEqual(s.roleLabel(for: cabin)?.label, AppSyncCopy.off)
    }

    func test_strictAccountsGetTheHybridHalf() async throws {
        let pq = PqSignatureWire(suite: "x", signature: "s")
        let boxes = [home: box(home), cabin: box(cabin)]
        let s = controller(Array(pods.prefix(2)), boxes: boxes, pq: { _, _ in pq })
        await s.load()
        await s.setOn(true)
        XCTAssertEqual(boxes[home]!.appSyncOrderCalls.first?.pqSignature, pq)
    }

    func test_refusalsAndHeldBack() async {
        let h = box(home), c = box(cabin)
        h.appSyncOrderError = ScreensClientError.http(status: 403, message: #"{"error":"the order is stale: sign it again"}"#)
        let s = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: c])
        await s.load()
        let ok = await s.setOn(true)
        XCTAssertFalse(ok)
        XCTAssertEqual(s.message, AppSyncCopy.accepted(["Cabin"]))
        XCTAssertEqual(s.errors, [AppSyncCopy.refusedBy("Home", AppSyncCopy.clock)])
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.http(status: 404, message: "{}")), AppSyncCopy.needsUpdate)
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.noSessionToken), AppSyncCopy.notPaired)
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.http(status: 409, message: #"{"error":"the app isn't installed on this server"}"#)),
                       "the app isn't installed on this server")
        // A 200 that the plan holds back: the switch stays on, the sentence shows.
        let why = "Live sync for another app isn't part of this account's plan."
        let held = box(home)
        held.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: false, source: .owner, blocked: why,
                                                  orderIssuedAt: 5, role: .off)
        let t = controller(Array(pods.prefix(2)), boxes: [home: held, cabin: box(cabin)])
        await t.load()
        XCTAssertTrue(t.isOn)
        XCTAssertEqual(t.blocked, AppSyncCopy.planRefused, "the box's sentence, in the owner's language")
        XCTAssertFalse(t.showsPlanLine, "said once: the plan line would repeat it")
        XCTAssertEqual(t.roleLabel(for: home)?.label, AppSyncCopy.off)
    }

    /// The box's two known sentences map to the app's translated ones (webapp BOX_BLOCKED); anything else shows as
    /// the box wrote it.
    func test_blockedSentencesAreTranslated() async {
        XCTAssertEqual(AppSyncCopy.blockedMessage("Live sync for another app isn't part of this account's plan."), AppSyncCopy.planRefused)
        XCTAssertEqual(AppSyncCopy.blockedMessage("Live sync for another app isn't part of this plan."), AppSyncCopy.planRefused)
        XCTAssertEqual(AppSyncCopy.blockedMessage("Live sync can't be granted right now. Try again later."), AppSyncCopy.crownUnavailable)
        XCTAssertEqual(AppSyncCopy.blockedMessage("This app keeps its data in the server's shared database: give it its own database first."),
                       AppSyncCopy.ownDatabase)
        XCTAssertEqual(AppSyncCopy.blockedMessage("Something new."), "Something new.")
        let why = "This app keeps its data in the server's shared database: give it its own database first."
        let held = box(home)
        held.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: false, source: .owner, blocked: why,
                                                  orderIssuedAt: 5, role: .off)
        let t = controller(Array(pods.prefix(2)), boxes: [home: held, cabin: box(cabin)], tier: "maker")
        await t.load()
        XCTAssertEqual(t.blocked, AppSyncCopy.ownDatabase)
        XCTAssertTrue(t.showsPlanLine)
    }

    func test_statusRendering() async {
        let h = box(home), c = box(cabin), o = box(office)
        h.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, orderIssuedAt: 5,
                                               role: .primary, term: 2, primary: home)
        c.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, orderIssuedAt: 5,
                                               role: .standby, term: 2, primary: home, cloned: true)
        o.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, orderIssuedAt: 5,
                                               role: .standby, term: 2, primary: home, cloned: false, lastError: "disk full")
        let s = controller(pods, boxes: [home: h, cabin: c, office: o])
        await s.load()
        XCTAssertTrue(s.isOn)
        XCTAssertEqual(s.roleLabel(for: home)?.label, AppSyncCopy.master)
        XCTAssertEqual(s.roleLabel(for: cabin)?.label, AppSyncCopy.copy)
        XCTAssertEqual(s.roleLabel(for: office)?.label, AppSyncCopy.copying)
        XCTAssertEqual(s.lastProblem(for: office), AppSyncCopy.lastProblem("disk full"))
        XCTAssertNil(s.lastProblem(for: home))
        XCTAssertEqual(AppSyncController.roleLabel(.needsUpdate).label, String(localized: "Needs an update"))
        XCTAssertEqual(AppSyncController.roleLabel(.unknown).label, String(localized: "Can't reach"))
        XCTAssertEqual(AppSyncController.roleLabel(.synced(AppSyncView(serviceId: serviceId, on: true, role: .demoting))).tone, .busy)
    }

    func test_theNewestOrderWins() async {
        let h = box(home), c = box(cabin)
        h.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, orderIssuedAt: 5, role: .primary)
        c.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: false, orderIssuedAt: 9, role: .off)
        let s = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: c])
        await s.load()
        XCTAssertFalse(s.isOn)
    }

    func test_olderServerAndPlanLines() async {
        let h = box(home)
        let s = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: box(cabin)], tier: "hobby")
        await s.load()
        XCTAssertEqual(s.planLine, AppSyncCopy.planLine("hobby"))
        XCTAssertNotEqual(AppSyncCopy.planLine("hobby"), AppSyncCopy.planLine("maker"))
        XCTAssertNotEqual(AppSyncCopy.planLine("free"), AppSyncCopy.planLine(nil))
        let never = await AppSyncController.probe(serviceId, on: {
            let m = MockScreensClient(); m.simulatedLatency = 0; m.simulatedFailureStatus = 404; return m
        }())
        XCTAssertEqual(never, .needsUpdate)
    }

    func test_turnedOnByTheAppsDefinitionAndReadOnly() async {
        let h = box(home), c = box(cabin)
        h.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, source: .app, role: .primary)
        c.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, on: true, source: .app, role: .standby, cloned: true)
        let s = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: c], canChange: false, requested: true)
        XCTAssertTrue(s.isOn, "the definition says on before any server answers")
        await s.load()
        XCTAssertTrue(s.isOn)
        XCTAssertTrue(s.turnedOnByApp)
        XCTAssertFalse(s.switchEnabled)
        let sent = await s.setOn(false)
        XCTAssertFalse(sent, "a device that can't sign admin orders changes nothing")
        XCTAssertTrue(h.appSyncOrderCalls.isEmpty)
        // The owner's order wins over the definition.
        let owner = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: c], requested: true)
        await owner.load()
        let off = await owner.setOn(false)
        XCTAssertTrue(off)
        XCTAssertFalse(owner.isOn)
        XCTAssertFalse(owner.turnedOnByApp)
    }
}
