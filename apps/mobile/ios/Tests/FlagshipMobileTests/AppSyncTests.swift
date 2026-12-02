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
                     servers: o["servers"] as! [String], issuedAt: (o["issuedAt"] as! NSNumber).int64Value)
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
            let req = try AppSyncOrderSigner.signed(serviceId: o.serviceId, enabled: o.enabled, servers: o.servers,
                                                    key: key, issuedAt: o.issuedAt)
            XCTAssertEqual(req.order, o)
            XCTAssertTrue(key.publicKey.isValidSignature(try XCTUnwrap(HexUtil.decode(req.signature)), for: bytes))
            let flipped = AppSyncOrder(serviceId: o.serviceId, enabled: !o.enabled, servers: o.servers, issuedAt: o.issuedAt)
            let reordered = AppSyncOrder(serviceId: o.serviceId, enabled: o.enabled, servers: o.servers.reversed(), issuedAt: o.issuedAt)
            for t in [flipped, reordered] {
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
        let nine = (1...9).map { "s\($0).u.flagship.services" }
        XCTAssertThrowsError(try AppSyncOrder(serviceId: "u--a", enabled: true, servers: nine, issuedAt: 1).canonicalBytes())
    }

    func test_requestBodyShapeAndStatusDecode() throws {
        let req = AppSyncOrderRequest(order: AppSyncOrder(serviceId: "u--notes", enabled: true,
                                                          servers: ["a.u.flagship.services", "b.u.flagship.services"], issuedAt: 7),
                                      signature: "ab")
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(req)) as? [String: Any])
        XCTAssertEqual(body.keys.sorted(), ["order", "signature"])
        let o = try XCTUnwrap(body["order"] as? [String: Any])
        XCTAssertEqual(o.keys.sorted(), ["enabled", "issuedAt", "servers", "serviceId"])
        let view = try JSONDecoder().decode(AppSyncView.self, from: Data("""
        {"serviceId":"u--notes","enabled":true,"servers":["a.u.flagship.services","b.u.flagship.services"],
         "orderIssuedAt":7,"role":"standby","term":3,"primary":"a.u.flagship.services","cloned":false,
         "lastError":"","changedAt":9}
        """.utf8))
        XCTAssertEqual(view.role, .standby)
        XCTAssertEqual(view.term, 3)
        XCTAssertNil(view.lastError)
        let odd = try JSONDecoder().decode(AppSyncView.self, from: Data(#"{"serviceId":"u--x","role":"sideways"}"#.utf8))
        XCTAssertEqual(odd.role, .off)
        XCTAssertFalse(odd.enabled)
        let app = try JSONDecoder().decode(AppSummary.self, from: Data("""
        {"serviceId":"u--notes","creator":"u","slug":"notes","urlLabel":"notes","url":"https://x/","status":"running",
         "installedAt":1,"syncRequested":true}
        """.utf8))
        XCTAssertEqual(app.syncRequested, true)
    }
}

/// "Keep running if a server goes down" on the app's page.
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

    private func box(_ fqdn: String) -> MockScreensClient {
        let c = MockScreensClient()
        c.simulatedLatency = 0
        c.mockBoxDomain = fqdn
        return c
    }

    private func controller(_ pods: [PodInfo], boxes: [String: MockScreensClient], tier: String? = nil,
                            canChange: Bool = true, requested: Bool = false) -> AppSyncController {
        let factory = PodScreensClientFactory { fqdn in boxes[fqdn] ?? MockScreensClient() }
        let key = self.key
        return AppSyncController(serviceId: serviceId, appName: "Notes", requested: requested, candidates: pods,
                                 served: cabin, clients: factory, canChange: canChange, planTier: tier,
                                 signer: { _ in key }, now: { Date(timeIntervalSince1970: 1_764_633_600) })
    }

    func test_needsTwoServers() async {
        let one = controller([pods[0]], boxes: [home: box(home)])
        await one.load()
        XCTAssertFalse(one.enoughServers)
        XCTAssertFalse(one.switchEnabled)
        one.setOn(true)
        XCTAssertFalse(one.draft.on)
        XCTAssertNil(one.pendingOrder)
        XCTAssertNil(one.applyLabel)
    }

    func test_turnOnSignsOnceAndSendsToEveryNamedServer() async throws {
        let boxes = [home: box(home), cabin: box(cabin), office: box(office)]
        let s = controller(pods, boxes: boxes, tier: "maker")
        await s.load()
        XCTAssertTrue(s.loaded)
        XCTAssertEqual(s.rows.map(\.state), [.off, .off, .off])
        s.setOn(true)
        // The server serving it now comes first by default.
        XCTAssertEqual(s.draft.primary, cabin)
        s.toggle(office)
        XCTAssertEqual(s.pendingOrder?.servers, [cabin, home])
        XCTAssertEqual(s.applyLabel, AppSyncCopy.turnOn)
        let ok = await s.apply()
        XCTAssertTrue(ok)
        XCTAssertEqual(boxes[office]!.appSyncOrderCalls.count, 0)
        let sent = try XCTUnwrap(boxes[home]!.appSyncOrderCalls.first)
        XCTAssertEqual(boxes[cabin]!.appSyncOrderCalls, [sent])
        XCTAssertEqual(sent.order.servers, [cabin, home])
        XCTAssertTrue(sent.order.enabled)
        XCTAssertTrue(key.publicKey.isValidSignature(try XCTUnwrap(HexUtil.decode(sent.signature)),
                                                     for: try sent.order.canonicalBytes()))
        XCTAssertEqual(s.message, AppSyncCopy.accepted(["Cabin", "Home"]))
        XCTAssertTrue(s.currentOrder.enabled)
        XCTAssertNil(s.pendingOrder, "nothing new to send")
        XCTAssertEqual(s.roleLabel(for: cabin)?.label, String(localized: "Serving"))
        XCTAssertNil(s.roleLabel(for: office), "not named: no pill")
    }

    func test_cantUntickBelowTwo() async {
        let s = controller(Array(pods.prefix(2)), boxes: [home: box(home), cabin: box(cabin)])
        await s.load()
        s.setOn(true)
        XCTAssertFalse(s.canToggle(home))
        s.toggle(home)
        XCTAssertEqual(Set(s.draft.servers), [home, cabin])
    }

    func test_refusalSentences() async {
        let h = box(home), c = box(cabin)
        h.appSyncOrderError = ScreensClientError.http(status: 402, message: #"{"error":"x","code":"sync-plan"}"#)
        c.appSyncOrderError = ScreensClientError.http(status: 409, message: #"{"error":"y","code":"sync-needs-own-database"}"#)
        let s = controller(Array(pods.prefix(2)), boxes: [home: h, cabin: c])
        await s.load()
        s.setOn(true)
        let ok = await s.apply()
        XCTAssertFalse(ok)
        XCTAssertNil(s.message)
        XCTAssertEqual(s.errors, [AppSyncCopy.refusedBy("Cabin", AppSyncCopy.ownDatabase),
                                  AppSyncCopy.refusedBy("Home", AppSyncCopy.planRefused)])
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.http(status: 402, message: "{}")), AppSyncCopy.planRefused)
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.http(status: 404, message: "{}")), AppSyncCopy.needsUpdate)
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.noSessionToken), AppSyncCopy.notPaired)
        XCTAssertEqual(AppSyncCopy.refusal(ScreensClientError.http(status: 403, message: #"{"error":"the order is stale: sign it again"}"#)),
                       AppSyncCopy.clock)
    }

    func test_statusRendering() async {
        let h = box(home), c = box(cabin), o = box(office)
        let servers = [home, cabin, office]
        h.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, enabled: true, servers: servers, orderIssuedAt: 5,
                                               role: .primary, term: 2, primary: home)
        c.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, enabled: true, servers: servers, orderIssuedAt: 5,
                                               role: .standby, term: 2, primary: home, cloned: true)
        o.mockAppSync[serviceId] = AppSyncView(serviceId: serviceId, enabled: true, servers: servers, orderIssuedAt: 5,
                                               role: .standby, term: 2, primary: home, cloned: false, lastError: "disk full")
        let s = controller(pods, boxes: [home: h, cabin: c, office: o])
        await s.load()
        XCTAssertTrue(s.draft.on, "the order in force opens the editor")
        XCTAssertEqual(s.draft.primary, home)
        XCTAssertEqual(s.roleLabel(for: home)?.label, String(localized: "Serving"))
        XCTAssertEqual(s.roleLabel(for: cabin)?.label, String(localized: "Live copy"))
        XCTAssertEqual(s.roleLabel(for: office)?.label, String(localized: "Copying…"))
        XCTAssertEqual(s.lastProblem(for: office), AppSyncCopy.lastProblem("disk full"))
        XCTAssertNil(s.lastProblem(for: home))
        XCTAssertEqual(AppSyncController.roleLabel(.needsUpdate).label, String(localized: "Needs an update"))
        XCTAssertEqual(AppSyncController.roleLabel(.unknown).label, String(localized: "Can't reach"))
        XCTAssertEqual(AppSyncController.roleLabel(.synced(AppSyncView(serviceId: serviceId, enabled: true, servers: servers,
                                                                       orderIssuedAt: 5, role: .demoting))).tone, .busy)
        // Turning it off sends the same servers, off.
        s.setOn(false)
        XCTAssertEqual(s.pendingOrder?.enabled, false)
        XCTAssertEqual(s.pendingOrder?.servers, servers)
        XCTAssertEqual(s.applyLabel, AppSyncCopy.turnOff)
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

    func test_requestAndReadOnly() async {
        let s = controller(Array(pods.prefix(2)), boxes: [home: box(home), cabin: box(cabin)], canChange: false, requested: true)
        await s.load()
        XCTAssertTrue(s.showsRequest)
        s.startFromRequest()
        XCTAssertFalse(s.draft.on, "a device that can't sign admin orders changes nothing")
        let ok = await s.apply()
        XCTAssertFalse(ok)
        let owner = controller(Array(pods.prefix(2)), boxes: [home: box(home), cabin: box(cabin)], requested: true)
        await owner.load()
        owner.startFromRequest()
        XCTAssertTrue(owner.draft.on)
        XCTAssertFalse(owner.showsRequest)
    }
}
