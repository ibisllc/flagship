import Foundation
import CryptoKit

/// The overlay's UDP path, milestone 2 (docs/overlay-network.md §9): the phone's half of the shared rules. Swift
/// mirror of `packages/protocol/src/overlayPunch.ts`; pinned by `packages/protocol/test-vectors/overlay/punch.json`.
public enum OverlayPunch {
    public static let alpn = "flagship-overlay/1"
    public static let path = "/api/screens/overlay/punch"
    public static let windowMs: Int64 = 3000
    public static let maxCandidates = 8
    static let tagQuicKey = "flagship/overlay-quic-key/v1"
    static let quicKeyMaxTtlMs: Int64 = 24 * 60 * 60_000
    static let skewMs: Int64 = 5 * 60_000
    static let cookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]

    // MARK: STUN Binding

    public static func stunRequest(_ txid: [UInt8]) -> Data {
        precondition(txid.count == 12)
        return Data([0x00, 0x01, 0x00, 0x00] + cookie + txid)
    }

    public struct Mapped: Equatable, Sendable {
        public let address: String
        public let port: Int
        public init(address: String, port: Int) { self.address = address; self.port = port }
    }

    /// The mapped address in a Binding success response for `txid`; nil for anything else.
    public static func parseStunResponse(_ data: Data, txid: [UInt8]) -> Mapped? {
        let p = [UInt8](data)
        guard p.count >= 20, txid.count == 12, p[0] == 0x01, p[1] == 0x01, Array(p[4..<8]) == cookie else { return nil }
        let len = Int(p[2]) << 8 | Int(p[3])
        guard len % 4 == 0, len + 20 == p.count, Array(p[8..<20]) == txid else { return nil }
        let mask = cookie + txid
        var at = 20
        var plain: Mapped?
        while at + 4 <= p.count {
            let type = Int(p[at]) << 8 | Int(p[at + 1])
            let alen = Int(p[at + 2]) << 8 | Int(p[at + 3])
            let body = at + 4
            guard body + alen <= p.count else { return nil }
            if type == 0x0020 || type == 0x0001 {
                let size: Int
                switch p[body + 1] { case 1: size = 4; case 2: size = 16; default: return nil }
                guard alen == 4 + size else { return nil }
                var port = Int(p[body + 2]) << 8 | Int(p[body + 3])
                var ip = Array(p[(body + 4)..<(body + 4 + size)])
                if type == 0x0020 {
                    port ^= 0x2112
                    for i in ip.indices { ip[i] ^= mask[i] }
                }
                guard port != 0, let text = ipText(ip) else { return nil }
                let found = Mapped(address: text, port: port)
                if type == 0x0020 { return found }
                plain = found
            }
            at = body + (alen + 3) / 4 * 4
        }
        return plain
    }

    static func ipText(_ b: [UInt8]) -> String? {
        if b.count == 4 { return b.map(String.init).joined(separator: ".") }
        guard b.count == 16 else { return nil }
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff { return b[12...].map(String.init).joined(separator: ".") }
        let groups = stride(from: 0, to: 16, by: 2).map { String(Int(b[$0]) << 8 | Int(b[$0 + 1]), radix: 16) }
        return DirectAccess.canonicalIp(groups.joined(separator: ":"))
    }

    // MARK: NAT mapping

    public enum Mapping: String, Sendable { case independent, dependent, unknown }

    public struct EchoAnswer: Equatable, Sendable {
        public let server: String
        public let mapped: Mapped
        public init(server: String, mapped: Mapped) { self.server = server; self.mapped = mapped }
    }

    public static func classify(_ answers: [EchoAnswer]) -> Mapping {
        var seen: [(String, Mapped)] = []
        for a in answers where !seen.contains(where: { $0.0 == a.server }) { seen.append((a.server, a.mapped)) }
        guard seen.count >= 2 else { return .unknown }
        return seen.allSatisfy({ $0.1 == seen[0].1 }) ? .independent : .dependent
    }

    // MARK: candidates

    public struct Candidate: Equatable, Hashable, Sendable {
        public let kind: String
        public let address: String
        public let port: Int
        public init(kind: String, address: String, port: Int) { self.kind = kind; self.address = address; self.port = port }
        public var json: [String: Any] { ["kind": kind, "address": address, "port": port] }
    }

    public static func candidateProblem(_ c: Candidate) -> String? {
        guard c.kind == "host" || c.kind == "srflx" else { return "malformed" }
        guard (1...65535).contains(c.port) else { return "bad-port" }
        guard let canon = DirectAccess.canonicalIp(c.address) else { return "malformed" }
        guard canon == c.address else { return "non-canonical" }
        if OverlayAddress.isOverlay(canon) { return "overlay-address" }
        if c.kind == "srflx" { return DirectAccess.isPublicAddress(canon) ? nil : "srflx-not-public" }
        return DirectAccess.isPublicAddress(canon) || LanHint.isLanAddress(canon) ? nil : "special-address"
    }

    /// A candidate as JSON (exactly kind, address, port), or the refusal.
    public static func candidateProblem(json: Any?) -> String? {
        guard let o = json as? [String: Any], Set(o.keys) == ["kind", "address", "port"],
              let kind = o["kind"] as? String, let address = o["address"] as? String, let n = o["port"] as? NSNumber,
              CFGetTypeID(n) != CFBooleanGetTypeID() else { return "malformed" }
        let d = n.doubleValue
        guard d == d.rounded(), d >= 1, d <= 65535 else { return "bad-port" }
        return candidateProblem(Candidate(kind: kind, address: address, port: Int(d)))
    }

    public static func offerable(_ cands: [Candidate]) -> [Candidate] {
        var out: [Candidate] = []
        for c in cands where candidateProblem(c) == nil && !out.contains(c) {
            out.append(c)
            if out.count == maxCandidates { break }
        }
        return out
    }

    public struct Side: Equatable, Sendable {
        public let candidates: [Candidate]
        public let mapping: Mapping
        public init(candidates: [Candidate], mapping: Mapping) { self.candidates = candidates; self.mapping = mapping }
    }

    public enum Plan: Equatable, Sendable {
        case attempt([Candidate])
        case no(String)
    }

    public static func plan(local: Side, remote: Side) -> Plan {
        let family = { (a: String) in a.contains(":") ? 6 : 4 }
        let families = Set(offerable(local.candidates).map { family($0.address) })
        let usable = offerable(remote.candidates).filter { families.contains(family($0.address)) }
        let privateHosts = usable.filter { $0.kind == "host" && !DirectAccess.isPublicAddress($0.address) }
        let reflexive = usable.filter { $0.kind == "srflx" }
        let publicHosts = usable.filter { $0.kind == "host" && DirectAccess.isPublicAddress($0.address) }
        let symmetric = local.mapping == .dependent || remote.mapping == .dependent
        let targets = privateHosts + (symmetric ? [] : reflexive) + publicHosts
        if !targets.isEmpty { return .attempt(targets) }
        if symmetric && !reflexive.isEmpty { return .no("symmetric-nat") }
        return .no("no-candidates")
    }

    // MARK: the outer QUIC key

    public struct QuicKey: Equatable, Sendable {
        public let role: String
        public let nodeKeyHex: String
        public let spkiSha256: String
        public let issuedAt: Int64
        public let expiresAt: Int64
    }

    static func canonical(_ k: QuicKey) -> Data {
        Data([tagQuicKey, k.role, k.nodeKeyHex, k.spkiSha256, String(k.issuedAt), String(k.expiresAt)].joined(separator: "|").utf8)
    }

    static func isHex(_ s: String, _ n: Int) -> Bool { s.count == n && s.allSatisfy { "0123456789abcdef".contains($0) } }

    static func int64(_ v: Any?) -> Int64? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        return d == d.rounded() && abs(d) < 9_007_199_254_740_992 ? Int64(d) : nil
    }

    public static func parseQuicKey(_ v: Any?) -> QuicKey? {
        guard let o = v as? [String: Any], Set(o.keys) == ["role", "nodeKeyHex", "spkiSha256", "issuedAt", "expiresAt"],
              let role = o["role"] as? String, OverlayAddress.Role(rawValue: role) != nil,
              let node = o["nodeKeyHex"] as? String, isHex(node, 64),
              let spki = o["spkiSha256"] as? String, isHex(spki, 64),
              let i = int64(o["issuedAt"]), let e = int64(o["expiresAt"]) else { return nil }
        return QuicKey(role: role, nodeKeyHex: node, spkiSha256: spki, issuedAt: i, expiresAt: e)
    }

    /// What a dialer checks once the outer handshake showed a certificate, before the inner TLS starts.
    public static func checkQuicPeer(binding: Any?, signatureHex: String?, dialedAddress: String, role: String,
                                     trustedKeyHex: String, presentedSpkiSha256: String, now: Int64) -> String? {
        guard let k = parseQuicKey(binding), let sigHex = signatureHex, isHex(sigHex, 128) else { return "malformed" }
        return checkQuicPeer(key: k, signatureHex: sigHex, dialedAddress: dialedAddress, role: role, trustedKeyHex: trustedKeyHex,
                             presentedSpkiSha256: presentedSpkiSha256, now: now)
    }

    public static func checkQuicPeer(key k: QuicKey, signatureHex sigHex: String, dialedAddress: String, role: String,
                                     trustedKeyHex: String, presentedSpkiSha256: String, now: Int64) -> String? {
        guard isHex(sigHex, 128) else { return "malformed" }
        guard k.role == role, k.nodeKeyHex == trustedKeyHex.lowercased(), let key = LanHint.hexDecode(k.nodeKeyHex) else { return "key-mismatch" }
        if OverlayAddress.check(dialedAddress, role: OverlayAddress.Role(rawValue: k.role), publicKey: key) != nil { return "key-mismatch" }
        guard let sig = LanHint.hexDecode(sigHex), let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: key),
              pub.isValidSignature(sig, for: canonical(k)) else { return "bad-signature" }
        if k.expiresAt <= k.issuedAt || k.expiresAt - k.issuedAt > quicKeyMaxTtlMs { return "expired" }
        if now + skewMs < k.issuedAt || now >= k.expiresAt { return "expired" }
        if presentedSpkiSha256.lowercased() != k.spkiSha256 { return "spki-mismatch" }
        return nil
    }

    /// SHA-256 of a certificate's SubjectPublicKeyInfo (DER), lowercase hex.
    public static func spkiSha256(certDer: Data) -> String? {
        guard let spki = spkiOf([UInt8](certDer)) else { return nil }
        return SHA256.hash(data: Data(spki)).map { String(format: "%02x", $0) }.joined()
    }

    static func element(_ d: [UInt8], _ at: Int) -> (tag: UInt8, head: Int, len: Int)? {
        guard at + 1 < d.count else { return nil }
        let first = Int(d[at + 1])
        if first < 0x80 { return (d[at], 2, first) }
        let n = first & 0x7f
        guard n > 0, n <= 4, at + 2 + n <= d.count else { return nil }
        var len = 0
        for i in 0..<n { len = len << 8 | Int(d[at + 2 + i]) }
        return (d[at], 2 + n, len)
    }

    /// The SubjectPublicKeyInfo of an X.509 certificate (the field after subject in tbsCertificate).
    static func spkiOf(_ c: [UInt8]) -> [UInt8]? {
        guard let a = element(c, 0), a.tag == 0x30, let b = element(c, a.head), b.tag == 0x30 else { return nil }
        var at = a.head + b.head
        guard let v = element(c, at) else { return nil }
        if v.tag == 0xa0 { at += v.head + v.len }
        for _ in 0..<5 {
            guard let e = element(c, at) else { return nil }
            at += e.head + e.len
        }
        guard let s = element(c, at), s.tag == 0x30, at + s.head + s.len <= c.count else { return nil }
        return Array(c[at..<(at + s.head + s.len)])
    }

    // MARK: offers and answers

    public static func offerJson(nonce: String, candidates: [Candidate], mapping: Mapping) -> [String: Any] {
        ["v": 1, "nonce": nonce, "candidates": candidates.map(\.json), "mapping": mapping.rawValue]
    }

    static func candidates(_ v: Any?) -> [Candidate]? {
        guard let a = v as? [Any], a.count <= maxCandidates else { return nil }
        var out: [Candidate] = []
        for c in a {
            guard candidateProblem(json: c) == nil, let o = c as? [String: Any] else { return nil }
            out.append(Candidate(kind: o["kind"] as! String, address: o["address"] as! String, port: (o["port"] as! NSNumber).intValue))
        }
        return out
    }

    public static func parseOffer(_ v: Any?) -> Side? {
        guard let o = v as? [String: Any], Set(o.keys) == ["v", "nonce", "candidates", "mapping"], int64(o["v"]) == 1,
              let nonce = o["nonce"] as? String, isHex(nonce, 32),
              let m = (o["mapping"] as? String).flatMap(Mapping.init(rawValue:)), let c = candidates(o["candidates"]) else { return nil }
        return Side(candidates: c, mapping: m)
    }

    public enum Answer: Sendable {
        case refused(nonce: String, reason: String)
        case ok(nonce: String, side: Side, binding: QuicKey, signatureHex: String, windowMs: Int64)
    }

    static let refusals: Set<String> = ["not-available", "stranger-ip-hidden", "no-candidates", "symmetric-nat", "busy"]

    public static func parseAnswer(_ v: Any?) -> Answer? {
        guard let o = v as? [String: Any], int64(o["v"]) == 1, let nonce = o["nonce"] as? String, isHex(nonce, 32) else { return nil }
        if o["refused"] != nil {
            guard Set(o.keys) == ["v", "nonce", "refused"], let r = o["refused"] as? String, refusals.contains(r) else { return nil }
            return .refused(nonce: nonce, reason: r)
        }
        guard Set(o.keys) == ["v", "nonce", "candidates", "mapping", "quicKey", "windowMs"],
              let m = (o["mapping"] as? String).flatMap(Mapping.init(rawValue:)),
              let w = int64(o["windowMs"]), (0...windowMs).contains(w),
              let q = o["quicKey"] as? [String: Any], Set(q.keys) == ["binding", "signatureHex"],
              let raw = q["binding"] as? [String: Any], let k = parseQuicKey(raw),
              let sig = q["signatureHex"] as? String, isHex(sig, 128), let c = candidates(o["candidates"]) else { return nil }
        return .ok(nonce: nonce, side: Side(candidates: c, mapping: m), binding: k, signatureHex: sig, windowMs: w)
    }

    // MARK: calls (§9.5)

    public static func callIceCandidateTypes(_ policy: PeerPathPicker.Policy) -> [String] {
        PeerPathPicker.mayShowAddress(policy) ? ["host", "srflx", "relay"] : ["relay"]
    }

    /// One `candidate:` line against the allowed types (see the TS reference).
    public static func checkCallCandidate(_ line: String, allowed: [String]) -> String? {
        let body = line.hasPrefix("a=") ? String(line.dropFirst(2)) : line
        guard let re = try? NSRegularExpression(pattern: "^candidate:\\S+ \\d+ (?:udp|tcp) \\d+ (\\S+) (\\d+) typ (host|srflx|prflx|relay)(?: .*)?$", options: [.caseInsensitive]),
              let m = re.firstMatch(in: body, range: NSRange(body.startIndex..., in: body)),
              let ra = Range(m.range(at: 1), in: body), let rt = Range(m.range(at: 3), in: body) else { return "candidate-malformed" }
        let address = String(body[ra])
        let type = body[rt].lowercased()
        // The callee phone gathers only a loopback candidate behind its own TURN responder: it shows nobody an address.
        if type == "host", let c = DirectAccess.canonicalIp(address), c == "::1" || c.hasPrefix("127.") { return nil }
        if type == "prflx" || !allowed.contains(type) { return "candidate-type" }
        if type == "relay" { return nil }
        if type == "host", address.range(of: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.local$", options: [.regularExpression, .caseInsensitive]) != nil { return nil }
        guard let canon = DirectAccess.canonicalIp(address), !OverlayAddress.isOverlay(canon) else { return "candidate-address" }
        if type == "srflx" { return DirectAccess.isPublicAddress(canon) ? nil : "candidate-address" }
        return DirectAccess.isPublicAddress(canon) || LanHint.isLanAddress(canon) ? nil : "candidate-address"
    }
}
