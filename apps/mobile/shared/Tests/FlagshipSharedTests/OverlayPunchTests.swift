import XCTest
import Foundation
#if canImport(Network)
import Network
#endif
@testable import FlagshipAPI

/// The overlay's UDP path (docs/overlay-network.md §9): the shared vectors, and Network.framework's QUIC punching
/// to the box's real overlay binary (skipped unless `rust/target/debug/flagship-overlay` is built).
final class OverlayPunchTests: XCTestCase {
    private func root() -> URL? {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("packages/protocol/test-vectors/overlay/punch.json").path) { return dir }
            dir.deleteLastPathComponent()
        }
        return nil
    }

    private func punch() throws -> [String: Any] {
        guard let r = root() else { throw XCTSkip("vectors not found") }
        return try JSONSerialization.jsonObject(with: Data(contentsOf: r.appendingPathComponent("packages/protocol/test-vectors/overlay/punch.json"))) as! [String: Any]
    }

    private func hex(_ s: String) -> [UInt8] { [UInt8](LanHint.hexDecode(s)!) }
    private func mapped(_ v: Any?) -> OverlayPunch.Mapped? {
        guard let o = v as? [String: Any] else { return nil }
        return .init(address: o["address"] as! String, port: (o["port"] as! NSNumber).intValue)
    }

    func testStun() throws {
        let s = try punch()["stun"] as! [String: Any]
        let req = s["request"] as! [String: Any]
        let tx = hex(req["transactionIdHex"] as! String)
        XCTAssertEqual(OverlayPunch.stunRequest(tx).map { String(format: "%02x", $0) }.joined(), req["packetHex"] as! String)
        for r in s["responses"] as! [[String: Any]] {
            XCTAssertEqual(OverlayPunch.parseStunResponse(Data(hex(r["packetHex"] as! String)), txid: tx), mapped(r["mapped"]))
        }
        for c in s["responseChecks"] as! [[String: Any]] {
            XCTAssertEqual(OverlayPunch.parseStunResponse(Data(hex(c["packetHex"] as! String)), txid: hex(c["transactionIdHex"] as! String)), mapped(c["mapped"]), c["name"] as! String)
        }
    }

    func testMappingCandidatesPlans() throws {
        let v = try punch()
        for c in v["mapping"] as! [[String: Any]] {
            let answers = (c["answers"] as! [[String: Any]]).map { OverlayPunch.EchoAnswer(server: $0["server"] as! String, mapped: mapped($0["mapped"])!) }
            XCTAssertEqual(OverlayPunch.classify(answers).rawValue, c["expect"] as! String, c["name"] as! String)
        }
        for c in v["candidates"] as! [[String: Any]] {
            XCTAssertEqual(OverlayPunch.candidateProblem(json: c["candidate"]) ?? "ok", c["result"] as! String, "\(c["candidate"]!)")
        }
        func side(_ o: Any?) -> OverlayPunch.Side {
            let d = o as! [String: Any]
            return .init(candidates: (d["candidates"] as! [[String: Any]]).map { .init(kind: $0["kind"] as! String, address: $0["address"] as! String, port: ($0["port"] as! NSNumber).intValue) },
                         mapping: OverlayPunch.Mapping(rawValue: d["mapping"] as! String)!)
        }
        for c in v["plan"] as! [[String: Any]] {
            let want = c["expect"] as! [String: Any]
            switch OverlayPunch.plan(local: side(c["local"]), remote: side(c["remote"])) {
            case .attempt(let t):
                XCTAssertEqual(want["try"] as? Bool, true, c["name"] as! String)
                XCTAssertEqual(t.map { [$0.kind, $0.address, String($0.port)] }, (want["targets"] as! [[String: Any]]).map { [$0["kind"] as! String, $0["address"] as! String, "\(($0["port"] as! NSNumber).intValue)"] })
            case .no(let r):
                XCTAssertEqual(want["reason"] as? String, r, c["name"] as! String)
            }
        }
    }

    func testQuicKeyOffersCalls() throws {
        let v = try punch()
        let q = v["quicKey"] as! [String: Any]
        let k = OverlayPunch.parseQuicKey(q["binding"])!
        XCTAssertEqual(String(decoding: OverlayPunch.canonical(k), as: UTF8.self), q["canonical"] as! String)
        for c in q["checks"] as! [[String: Any]] {
            let got = OverlayPunch.checkQuicPeer(binding: c["binding"], signatureHex: c["signatureHex"] as? String, dialedAddress: c["dialedAddress"] as! String,
                                                 role: c["role"] as! String, trustedKeyHex: c["trustedKeyHex"] as! String,
                                                 presentedSpkiSha256: c["presentedSpkiSha256"] as! String, now: (c["now"] as! NSNumber).int64Value)
            XCTAssertEqual(got ?? "ok", c["result"] as! String, c["name"] as! String)
        }
        for c in v["offers"] as! [[String: Any]] {
            XCTAssertEqual(OverlayPunch.parseOffer(c["raw"]) != nil, c["ok"] as! Bool, "\(c["raw"]!)")
        }
        let calls = v["calls"] as! [String: Any]
        for c in calls["policy"] as! [[String: Any]] {
            let p = c["policy"] as! [String: Any]
            let policy = PeerPathPicker.Policy(trust: PeerTrust(rawValue: p["trust"] as! String)!, strangerDirectOptIn: p["strangerDirectOptIn"] as? Bool ?? false)
            XCTAssertEqual(OverlayPunch.callIceCandidateTypes(policy), c["types"] as! [String])
        }
        for c in calls["candidates"] as! [[String: Any]] {
            XCTAssertEqual(OverlayPunch.checkCallCandidate(c["line"] as! String, allowed: c["allowed"] as! [String]) ?? "ok", c["result"] as! String, "\(c["line"]!) \(c["allowed"]!)")
        }
    }

    #if canImport(Network)
    func testAStrangerIsNeverSentAnOffer() async throws {
        let r = UdpDirectRegistry(interfaceAddresses: { ["192.168.1.30"] })
        let posted = Flag()
        r.refresh(box: "home.alice.flagship.services", stkPub: Data(repeating: 1, count: 32), trust: .stranger,
                  post: { _ in posted.set(); return nil }, echo: { [] })
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertFalse(posted.value)
        XCTAssertNil(r.overlayAddress(for: "home.alice.flagship.services"))
    }

    /// Network.framework's QUIC, from a fixed local port first used for STUN, against the box's binary: refused
    /// before an offer names this address, refused for a key the binding doesn't name, then one stream end to end.
    func testNetworkQuicPunchesToTheBoxBinary() async throws {
        guard let r = root() else { throw XCTSkip("no repo") }
        let bin = r.appendingPathComponent("rust/target/debug/flagship-overlay")
        guard FileManager.default.isExecutableFile(atPath: bin.path) else { throw XCTSkip("flagship-overlay is not built") }
        let backend = try await TcpEcho.start()
        let echo = try await StunEcho.start()
        let proc = Process()
        proc.executableURL = bin
        proc.arguments = ["--listen", "127.0.0.1:0", "--backend", "127.0.0.1:\(backend.port)"]
        let toBox = Pipe(), fromBox = Pipe()
        proc.standardInput = toBox
        proc.standardOutput = fromBox
        try proc.run()
        defer { proc.terminate(); backend.stop(); echo.stop() }
        let lines = LineReader(fromBox.fileHandleForReading)
        let ready = try JSONSerialization.jsonObject(with: Data(lines.next().utf8)) as! [String: Any]
        let boxPort = (ready["port"] as! NSNumber).intValue
        let spki = ready["spkiSha256"] as! String

        let reflected = await NetworkQuic.reflect(servers: [("127.0.0.1", Int(echo.port))])
        XCTAssertEqual(reflected.answers.first?.mapped.address, "127.0.0.1")
        let local = try XCTUnwrap(reflected.port)
        XCTAssertEqual(reflected.answers.first?.mapped.port, Int(local))

        let notYet = await NetworkQuic.dial(targets: [("127.0.0.1", boxPort)], localPort: nil, spkiSha256: spki, window: 1.5)
        XCTAssertNil(notYet)
        toBox.fileHandleForWriting.write(Data("{\"id\":1,\"op\":\"punch\",\"nonce\":\"\(String(repeating: "ab", count: 16))\",\"targets\":[\"127.0.0.1:\(local)\"],\"allow\":[\"127.0.0.1\"],\"windowMs\":1000}\n".utf8))
        XCTAssertTrue(lines.next().contains("\"ok\":true"))
        let wrongKey = await NetworkQuic.dial(targets: [("127.0.0.1", boxPort)], localPort: nil, spkiSha256: String(repeating: "00", count: 32), window: 1.5)
        XCTAssertNil(wrongKey)
        XCTAssertEqual(backend.accepted, 0)
        let tunnel = await NetworkQuic.dial(targets: [("127.0.0.1", boxPort)], localPort: local, spkiSha256: spki, window: 3)
        let t = try XCTUnwrap(tunnel)
        let bridge = await QuicBridge.start(tunnel: t)
        let b = try XCTUnwrap(bridge)
        defer { b.stop() }
        let got = try await TcpEcho.roundTrip(port: b.port, Data("over Network.framework QUIC".utf8))
        XCTAssertEqual(String(decoding: got, as: UTF8.self), "over Network.framework QUIC")
        // Network.framework opens one more, empty stream alongside the first one it is asked for (seen on macOS 26);
        // the box's forwarder drops a connection that never shows a ClientHello.
        XCTAssertGreaterThanOrEqual(backend.accepted, 1)
    }
    #endif
}

#if canImport(Network)
private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var v = false
    func set() { lock.withLock { v = true } }
    var value: Bool { lock.withLock { v } }
}

private final class LineReader {
    private let h: FileHandle
    private var buf = Data()
    init(_ h: FileHandle) { self.h = h }
    func next() -> String {
        while true {
            if let i = buf.firstIndex(of: 0x0a) {
                let line = buf[..<i]
                buf = Data(buf[(i + 1)...])
                return String(decoding: line, as: UTF8.self)
            }
            let d = h.availableData
            if d.isEmpty { return "" }
            buf.append(d)
        }
    }
}

/// A TCP echo on loopback (the box's backend stand-in) that counts connections.
private final class TcpEcho: @unchecked Sendable {
    let listener: NWListener
    let port: UInt16
    private let lock = NSLock()
    private var n = 0
    var accepted: Int { lock.withLock { n } }
    private init(_ l: NWListener, _ p: UInt16) { listener = l; port = p }

    static func start() async throws -> TcpEcho {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let l = try NWListener(using: params)
        let q = DispatchQueue(label: "tcp-echo")
        let port: UInt16 = try await withCheckedThrowingContinuation { c in
            var done = false
            l.stateUpdateHandler = { s in if case .ready = s, !done { done = true; c.resume(returning: l.port!.rawValue) } }
            l.newConnectionHandler = { $0.cancel() }
            l.start(queue: q)
        }
        let e = TcpEcho(l, port)
        l.newConnectionHandler = { [weak e] conn in
            e?.lock.withLock { e?.n += 1 }
            conn.start(queue: q)
            func loop() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, done, err in
                    if let d, !d.isEmpty { conn.send(content: d, completion: .contentProcessed { _ in }) }
                    if done || err != nil { conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent) } else { loop() }
                }
            }
            loop()
        }
        return e
    }

    func stop() { listener.cancel() }

    static func roundTrip(port: UInt16, _ data: Data) async throws -> Data {
        let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
        let q = DispatchQueue(label: "tcp-client")
        return try await withCheckedThrowingContinuation { cont in
            var got = Data()
            var finished = false
            func finish(_ r: Result<Data, Error>) { if !finished { finished = true; c.cancel(); cont.resume(with: r) } }
            c.stateUpdateHandler = { s in
                if case .ready = s {
                    c.send(content: data, completion: .contentProcessed { _ in })
                    func read() {
                        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, done, err in
                            if let d { got.append(d) }
                            if got.count >= data.count { return finish(.success(got)) }
                            if let err { return finish(.failure(err)) }
                            if done { return finish(.success(got)) }
                            read()
                        }
                    }
                    read()
                }
                if case let .failed(e) = s { finish(.failure(e)) }
            }
            c.start(queue: q)
            q.asyncAfter(deadline: .now() + 5) { finish(.success(got)) }
        }
    }
}

/// A STUN Binding echo on loopback UDP, as a relay runs one.
private final class StunEcho: @unchecked Sendable {
    let listener: NWListener
    let port: UInt16
    private init(_ l: NWListener, _ p: UInt16) { listener = l; port = p }
    static func start() async throws -> StunEcho {
        let params = NWParameters.udp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let l = try NWListener(using: params)
        let q = DispatchQueue(label: "stun-echo")
        let port: UInt16 = try await withCheckedThrowingContinuation { c in
            var done = false
            l.stateUpdateHandler = { s in if case .ready = s, !done { done = true; c.resume(returning: l.port!.rawValue) } }
            l.newConnectionHandler = { $0.cancel() }
            l.start(queue: q)
        }
        l.newConnectionHandler = { conn in
            conn.start(queue: q)
            conn.receiveMessage { d, _, _, _ in
                guard let d, d.count >= 20, case let .hostPort(host, p)? = conn.endpoint as NWEndpoint? else { return }
                let tx = [UInt8](d[8..<20])
                guard case let .ipv4(a) = host else { return }
                let ip = [UInt8](a.rawValue)
                let cookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]
                let xp = p.rawValue ^ 0x2112
                let resp: [UInt8] = [0x01, 0x01, 0x00, 0x0c] + cookie + tx + [0x00, 0x20, 0x00, 0x08, 0x00, 0x01, UInt8(xp >> 8), UInt8(xp & 0xff)] + zip(ip, cookie).map { $0 ^ $1 }
                conn.send(content: Data(resp), completion: .contentProcessed { _ in })
            }
        }
        return StunEcho(l, port)
    }
    func stop() { listener.cancel() }
}
#endif
