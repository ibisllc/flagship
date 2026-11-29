import Foundation
#if canImport(Network)
import Network
import Security

/// The overlay's `udp-direct` provider on iOS (docs/overlay-network.md §9), in the background, never in front of a
/// request. The phone learns its reflexive address from two relay echo endpoints with a UDP NWConnection on a fixed
/// local port, sends its candidates to its own box over the relayed TLS (`POST /api/screens/overlay/punch`), checks
/// that the box's STK vouched for the outer QUIC key and derives the overlay address being dialed, and then dials
/// the box with `NWProtocolQUIC` from the same local port (`allowLocalEndpointReuse`), so the mapping the box
/// punched toward is the one used. The handshake is accepted only for the certificate the binding names, so a
/// mismatch fails before the inner TLS starts.
///
/// URLSession reaches the box through a loopback forwarder: each TCP connection becomes one QUIC stream, and the
/// box's forwarder on the other end takes the CONNECT and the TLS as its LAN listener does. TLS stays between
/// URLSession and the box (SNI, name check and the pin), so a path never adds trust.
public final class QuicTunnel: @unchecked Sendable {
    let group: NWConnectionGroup
    let queue: DispatchQueue
    private let lock = NSLock()
    private var ready = true

    init(group: NWConnectionGroup, queue: DispatchQueue) {
        self.group = group
        self.queue = queue
        group.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.lock.withLock { self?.ready = false }
            default: break
            }
        }
    }

    public var isOpen: Bool { lock.withLock { ready } }

    /// A new bidirectional stream on the connection.
    public func openStream() -> NWConnection? {
        NWConnection(from: group)
    }

    public func close() {
        lock.withLock { ready = false }
        group.cancel()
    }
}

public enum NetworkQuic {
    static func udpParams(localPort: NWEndpoint.Port?) -> NWParameters {
        let p = NWParameters.udp
        p.allowLocalEndpointReuse = true
        if let localPort { p.requiredLocalEndpoint = .hostPort(host: .ipv4(.any), port: localPort) }
        return p
    }

    /// Ask each echo endpoint from one local port; returns the answers and the port they were asked from.
    public static func reflect(servers: [(host: String, port: Int)], localPort: UInt16? = nil, timeout: TimeInterval = 1.5) async -> (answers: [OverlayPunch.EchoAnswer], port: UInt16?) {
        var port = localPort.flatMap(NWEndpoint.Port.init(rawValue:))
        var answers: [OverlayPunch.EchoAnswer] = []
        for s in servers.prefix(4) {
            guard let sp = NWEndpoint.Port(rawValue: UInt16(clamping: s.port)) else { continue }
            let conn = NWConnection(host: NWEndpoint.Host(s.host), port: sp, using: udpParams(localPort: port))
            let txid = (0..<12).map { _ in UInt8.random(in: 0...255) }
            let got: (OverlayPunch.Mapped?, UInt16?) = await withCheckedContinuation { cont in
                let once = Once<(OverlayPunch.Mapped?, UInt16?)>(cont)
                let q = DispatchQueue(label: "flagship.overlay.stun")
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        var local: UInt16?
                        if case let .hostPort(_, p)? = conn.currentPath?.localEndpoint { local = p.rawValue }
                        conn.send(content: OverlayPunch.stunRequest(txid), completion: .contentProcessed { _ in })
                        conn.receiveMessage { data, _, _, _ in
                            once.resume((data.flatMap { OverlayPunch.parseStunResponse($0, txid: txid) }, local))
                        }
                    case .failed, .cancelled: once.resume((nil, nil))
                    default: break
                    }
                }
                conn.start(queue: q)
                q.asyncAfter(deadline: .now() + timeout) { once.resume((nil, nil)) }
            }
            conn.cancel()
            if port == nil, let p = got.1 { port = NWEndpoint.Port(rawValue: p) }
            if let m = got.0 { answers.append(.init(server: "\(s.host):\(s.port)", mapped: m)) }
        }
        return (answers, port?.rawValue)
    }

    /// Dial every target from `localPort` at once; the first handshake that shows exactly the certificate whose
    /// SubjectPublicKeyInfo hashes to `spkiSha256` wins. Nil when none did within `window`.
    public static func dial(targets: [(host: String, port: Int)], localPort: UInt16?, spkiSha256: String, window: TimeInterval) async -> QuicTunnel? {
        let queue = DispatchQueue(label: "flagship.overlay.quic")
        let groups: [NWConnectionGroup] = targets.prefix(8).compactMap { t in
            guard let port = NWEndpoint.Port(rawValue: UInt16(clamping: t.port)) else { return nil }
            let quic = NWProtocolQUIC.Options(alpn: [OverlayPunch.alpn])
            quic.direction = .bidirectional
            quic.idleTimeout = 30_000
            let expected = spkiSha256.lowercased()
            sec_protocol_options_set_verify_block(quic.securityProtocolOptions, { _, trust, complete in
                let t = sec_trust_copy_ref(trust).takeRetainedValue()
                let chain = (SecTrustCopyCertificateChain(t) as? [SecCertificate]) ?? []
                let der = chain.first.map { SecCertificateCopyData($0) as Data }
                complete(der.flatMap(OverlayPunch.spkiSha256(certDer:)) == expected)
            }, queue)
            let params = NWParameters(quic: quic)
            params.allowLocalEndpointReuse = true
            if let lp = localPort.flatMap(NWEndpoint.Port.init(rawValue:)) {
                params.requiredLocalEndpoint = .hostPort(host: t.host.contains(":") ? .ipv6(.any) : .ipv4(.any), port: lp)
            }
            return NWConnectionGroup(with: NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(t.host), port: port)), using: params)
        }
        guard !groups.isEmpty else { return nil }
        let winner: NWConnectionGroup? = await withCheckedContinuation { cont in
            let once = Once<NWConnectionGroup?>(cont)
            let left = Counter(groups.count)
            for g in groups {
                g.stateUpdateHandler = { state in
                    switch state {
                    case .ready: once.resume(g)
                    case .failed, .cancelled: if left.down() == 0 { once.resume(nil) }
                    default: break
                    }
                }
                // The box opens no streams toward the phone.
                g.newConnectionHandler = { $0.cancel() }
                g.start(queue: queue)
            }
            queue.asyncAfter(deadline: .now() + window) { once.resume(nil) }
        }
        for g in groups where g !== winner { g.cancel() }
        return winner.map { QuicTunnel(group: $0, queue: queue) }
    }
}

/// A loopback port whose every connection is piped into one new stream on the tunnel.
public final class QuicBridge: @unchecked Sendable {
    private let listener: NWListener
    private let tunnel: QuicTunnel
    private let queue = DispatchQueue(label: "flagship.overlay.bridge")
    public let port: UInt16

    private init(listener: NWListener, tunnel: QuicTunnel, port: UInt16) {
        self.listener = listener
        self.tunnel = tunnel
        self.port = port
    }

    public static func start(tunnel: QuicTunnel) async -> QuicBridge? {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        guard let listener = try? NWListener(using: params) else { return nil }
        let q = DispatchQueue(label: "flagship.overlay.bridge.start")
        let port: UInt16? = await withCheckedContinuation { cont in
            let once = Once<UInt16?>(cont)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: once.resume(listener.port?.rawValue)
                case .failed, .cancelled: once.resume(nil)
                default: break
                }
            }
            listener.newConnectionHandler = { $0.cancel() }
            listener.start(queue: q)
            q.asyncAfter(deadline: .now() + 2) { once.resume(nil) }
        }
        guard let port else { listener.cancel(); return nil }
        let b = QuicBridge(listener: listener, tunnel: tunnel, port: port)
        listener.newConnectionHandler = { [weak b] c in b?.accept(c) }
        return b
    }

    public func stop() {
        listener.cancel()
        tunnel.close()
    }

    private func accept(_ client: NWConnection) {
        guard tunnel.isOpen, let stream = tunnel.openStream() else { return client.cancel() }
        client.start(queue: queue)
        stream.start(queue: queue)
        pump(client, stream)
        pump(stream, client)
    }

    private func pump(_ from: NWConnection, _ to: NWConnection) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, done, error in
            if let data, !data.isEmpty {
                to.send(content: data, completion: .contentProcessed { err in
                    if err != nil { from.cancel(); to.cancel() } else if !done && error == nil { self?.pump(from, to) }
                })
            } else if !done && error == nil {
                self?.pump(from, to)
            }
            if error != nil {
                from.cancel(); to.cancel()
            } else if done {
                to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
            }
        }
    }
}

/// Punched connections to the device's own boxes, offered to the picker as `udp-direct` while they are up.
public final class UdpDirectRegistry: @unchecked Sendable {
    public static let shared = UdpDirectRegistry()
    public static let retryInterval: TimeInterval = 5 * 60

    struct Live {
        let overlayAddress: String
        let bridge: QuicBridge
        let tunnel: QuicTunnel
        let session: URLSession
    }

    private let lock = NSLock()
    private var live: [String: Live] = [:]
    private var lastTry: [String: Date] = [:]
    private var running: Set<String> = []
    private let clock: @Sendable () -> Date
    /// The phone's interface addresses that may be host candidates.
    private let interfaceAddresses: @Sendable () -> [String]
    public var pinFor: (@Sendable (String) -> String?)?
    private var postPunch: (@Sendable ([String: Any]) async -> Any?)?
    private var echo: (@Sendable () async -> [(host: String, port: Int)])?

    /// App-layer glue: the pin, how to send an offer to the active box (over its relayed TLS) and where the relays'
    /// echo endpoints come from (`.com`'s endpoints answer).
    public func configure(pinFor: @escaping @Sendable (String) -> String?,
                          postPunch: @escaping @Sendable ([String: Any]) async -> Any?,
                          echo: @escaping @Sendable () async -> [(host: String, port: Int)]) {
        lock.withLock {
            self.pinFor = pinFor
            self.postPunch = postPunch
            self.echo = echo
        }
    }

    /// The device's own active box (LanDirectRegistry calls this after each hint refresh).
    public func refreshOwn(box: String, stkPub: Data) {
        guard let (post, echo) = lock.withLock({ () -> ((@Sendable ([String: Any]) async -> Any?), (@Sendable () async -> [(host: String, port: Int)]))? in
            guard let p = postPunch, let e = echo else { return nil }
            return (p, e)
        }) else { return }
        refresh(box: box, stkPub: stkPub, trust: .own, post: post, echo: echo)
    }

    public init(clock: @escaping @Sendable () -> Date = { Date() }, interfaceAddresses: @escaping @Sendable () -> [String] = UdpDirectRegistry.localAddresses) {
        self.clock = clock
        self.interfaceAddresses = interfaceAddresses
    }

    public static func localAddresses() -> [String] {
        var out: [String] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            if let sa = cur.pointee.ifa_addr, (cur.pointee.ifa_flags & UInt32(IFF_UP)) != 0, (cur.pointee.ifa_flags & UInt32(IFF_LOOPBACK)) == 0 {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let len = socklen_t(sa.pointee.sa_family == UInt8(AF_INET6) ? MemoryLayout<sockaddr_in6>.size : MemoryLayout<sockaddr_in>.size)
                if (sa.pointee.sa_family == UInt8(AF_INET) || sa.pointee.sa_family == UInt8(AF_INET6)),
                   getnameinfo(sa, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let s = String(cString: host).split(separator: "%").first.map(String.init) ?? ""
                    if let c = DirectAccess.canonicalIp(s) { out.append(c) }
                }
            }
            p = cur.pointee.ifa_next
        }
        return out
    }

    public func overlayAddress(for host: String) -> String? {
        lock.withLock { live[host.lowercased()].flatMap { $0.tunnel.isOpen ? $0.overlayAddress : nil } }
    }

    /// A session whose requests to `host` ride the punched connection, or nil.
    public func session(for host: String) -> URLSession? {
        lock.withLock { live[host.lowercased()].flatMap { $0.tunnel.isOpen ? $0.session : nil } }
    }

    public func markFailed(host: String) {
        let gone = lock.withLock { () -> Live? in
            lastTry[host.lowercased()] = clock()
            return live.removeValue(forKey: host.lowercased())
        }
        gone?.bridge.stop()
    }

    public func onNetworkChanged() {
        let all = lock.withLock { () -> [Live] in
            defer { live.removeAll(); lastTry.removeAll() }
            return Array(live.values)
        }
        all.forEach { $0.bridge.stop() }
    }

    /// Try a punched path to `box`, at most every `retryInterval`. A peer the picker may not show an address is never
    /// sent an offer, so it never learns a candidate.
    public func refresh(box: String, stkPub: Data, trust: PeerTrust, strangerDirectOptIn: Bool = false,
                        post: @escaping @Sendable ([String: Any]) async -> Any?,
                        echo: @escaping @Sendable () async -> [(host: String, port: Int)]) {
        guard PeerPathPicker.mayShowAddress(.init(trust: trust, strangerDirectOptIn: strangerDirectOptIn)) else { return }
        let b = box.lowercased()
        let go: Bool = lock.withLock {
            if live[b]?.tunnel.isOpen == true || running.contains(b) { return false }
            if let t = lastTry[b], clock().timeIntervalSince(t) < Self.retryInterval { return false }
            running.insert(b)
            lastTry[b] = clock()
            return true
        }
        guard go else { return }
        Task.detached { [self] in
            let made = await attempt(box: b, stkPub: stkPub, post: post, echo: await echo())
            lock.withLock {
                running.remove(b)
                if let made { live[b] = made }
            }
        }
    }

    func attempt(box: String, stkPub: Data, post: @Sendable ([String: Any]) async -> Any?, echo: [(host: String, port: Int)]) async -> Live? {
        let reflected = await NetworkQuic.reflect(servers: echo)
        guard let port = reflected.port ?? (echo.isEmpty ? UInt16.random(in: 49152...65000) : nil) else { return nil }
        let host = interfaceAddresses().map { OverlayPunch.Candidate(kind: "host", address: $0, port: Int(port)) }
        let srflx = reflected.answers.map { OverlayPunch.Candidate(kind: "srflx", address: $0.mapped.address, port: $0.mapped.port) }
        let local = OverlayPunch.Side(candidates: OverlayPunch.offerable(srflx + host), mapping: OverlayPunch.classify(reflected.answers))
        guard !local.candidates.isEmpty else { return nil }
        let nonce = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        guard case let .ok(n, side, key, sig, window)? = OverlayPunch.parseAnswer(await post(OverlayPunch.offerJson(nonce: nonce, candidates: local.candidates, mapping: local.mapping))),
              n == nonce, let overlay = OverlayAddress.address(role: .boxStk, publicKey: stkPub) else { return nil }
        let keyHex = stkPub.map { String(format: "%02x", $0) }.joined()
        let now = Int64(clock().timeIntervalSince1970 * 1000)
        guard OverlayPunch.checkQuicPeer(key: key, signatureHex: sig, dialedAddress: overlay, role: "box-stk", trustedKeyHex: keyHex,
                                         presentedSpkiSha256: key.spkiSha256, now: now) == nil,
              case let .attempt(targets) = OverlayPunch.plan(local: local, remote: side),
              let tunnel = await NetworkQuic.dial(targets: targets.map { ($0.address, $0.port) }, localPort: port, spkiSha256: key.spkiSha256,
                                                  window: TimeInterval(min(window, OverlayPunch.windowMs)) / 1000) else { return nil }
        guard let bridge = await QuicBridge.start(tunnel: tunnel), let bridgePort = NWEndpoint.Port(rawValue: bridge.port) else {
            tunnel.close()
            return nil
        }
        let cfg = URLSessionConfiguration.default
        cfg.proxyConfigurations = [ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: bridgePort), tlsOptions: nil)]
        let pin = pinFor ?? { _ in nil }
        let session = URLSession(configuration: cfg, delegate: BoxCertPinningDelegate(pinFor: pin), delegateQueue: nil)
        return Live(overlayAddress: overlay, bridge: bridge, tunnel: tunnel, session: session)
    }
}

/// The punched path as a picker input: proven while its connection is up (the handshake proved it).
public struct UdpDirectPathProvider: PeerPathProvider {
    let registry: UdpDirectRegistry
    public init(registry: UdpDirectRegistry = .shared) { self.registry = registry }
    public func paths(for host: String) -> [PeerPathPicker.Path] {
        guard let a = registry.overlayAddress(for: host) else { return [] }
        return [.init(id: a, kind: .udpDirect, state: .proven)]
    }
}

/// The relays' UDP echo endpoints in a `/api/services/endpoints` body (`udpEcho`), at most four.
public func udpEchoEndpoints(_ body: Data) -> [(host: String, port: Int)] {
    guard let o = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let list = o["udpEcho"] as? [[String: Any]] else { return [] }
    return list.compactMap { e -> (host: String, port: Int)? in
        guard let a = e["address"] as? String, DirectAccess.canonicalIp(a) != nil, let p = e["port"] as? Int, (1...65535).contains(p) else { return nil }
        return (a, p)
    }.prefix(4).map { $0 }
}

private final class Once<T>: @unchecked Sendable {
    private var cont: CheckedContinuation<T, Never>?
    private let lock = NSLock()
    init(_ c: CheckedContinuation<T, Never>) { cont = c }
    func resume(_ v: T) {
        let c: CheckedContinuation<T, Never>? = lock.withLock { defer { cont = nil }; return cont }
        c?.resume(returning: v)
    }
}

private final class Counter: @unchecked Sendable {
    private var n: Int
    private let lock = NSLock()
    init(_ n: Int) { self.n = n }
    func down() -> Int { lock.withLock { n -= 1; return n } }
}
#endif
