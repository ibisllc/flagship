import Foundation
import CryptoKit

/// The overlay network, stage 1 (docs/overlay-network.md): addresses from keys in the one Flagship
/// ULA /48. Mirrors `packages/protocol/src/overlay.ts`; both run `test-vectors/overlay`.
public enum OverlayAddress {
    /// Chosen once at random (RFC 4193 §3.2, Global ID 0x214e7edae4). Never changes.
    public static let prefix = "fd21:4e7e:dae4::/48"
    static let prefixBytes: [UInt8] = [0xfd, 0x21, 0x4e, 0x7e, 0xda, 0xe4]
    private static let tag = "flagship/overlay-address/v1"

    public enum Role: String, Sendable, CaseIterable {
        case boxStk = "box-stk"
        case device
    }

    public static func bytes(role: Role, publicKey: Data) -> Data? {
        guard publicKey.count == 32 else { return nil }
        var input = Data("\(tag)|\(role.rawValue)|".utf8)
        input.append(publicKey)
        return Data(prefixBytes) + Data(SHA512.hash(data: input)).prefix(10)
    }

    public static func address(role: Role, publicKey: Data) -> String? {
        bytes(role: role, publicKey: publicKey).map(format)
    }

    /// 16 bytes from any valid IPv6 text (no zone, no IPv4 tail), or nil.
    public static func parse(_ text: String) -> Data? {
        guard !text.isEmpty, text.count <= 39, text.allSatisfy({ $0 == ":" || ($0.isASCII && $0.isHexDigit) }) else { return nil }
        let halves = text.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }
        func groups(_ s: String) -> [UInt16]? {
            if s.isEmpty { return [] }
            var out: [UInt16] = []
            for g in s.split(separator: ":", omittingEmptySubsequences: false) {
                guard (1...4).contains(g.count), let v = UInt16(g, radix: 16) else { return nil }
                out.append(v)
            }
            return out
        }
        guard let head = groups(halves[0]) else { return nil }
        var all: [UInt16]
        if halves.count == 2 {
            guard let tail = groups(halves[1]) else { return nil }
            let fill = 8 - head.count - tail.count
            guard fill >= 1 else { return nil }
            all = head + Array(repeating: 0, count: fill) + tail
        } else {
            guard head.count == 8 else { return nil }
            all = head
        }
        var out = Data()
        for g in all { out.append(UInt8(g >> 8)); out.append(UInt8(g & 0xff)) }
        return out
    }

    /// RFC 5952 text (lowercase, the longest run of 2+ zero groups as "::", leftmost on a tie).
    public static func format(_ bytes: Data) -> String {
        let b = [UInt8](bytes)
        precondition(b.count == 16)
        let g = (0..<8).map { (UInt16(b[2 * $0]) << 8) | UInt16(b[2 * $0 + 1]) }
        var bestAt = -1, bestLen = 0, i = 0
        while i < 8 {
            if g[i] != 0 { i += 1; continue }
            var j = i
            while j < 8, g[j] == 0 { j += 1 }
            if j - i > bestLen { bestAt = i; bestLen = j - i }
            i = j
        }
        func hex(_ a: ArraySlice<UInt16>) -> String { a.map { String($0, radix: 16) }.joined(separator: ":") }
        if bestLen < 2 { return hex(g[0..<8]) }
        return hex(g[0..<bestAt]) + "::" + hex(g[(bestAt + bestLen)..<8])
    }

    public static func isOverlay(_ text: String) -> Bool {
        guard let b = parse(text) else { return false }
        return Array(b.prefix(6)) == prefixBytes
    }

    /// nil when `address` is the one `publicKey` derives in `role`; else why not, in the TS order.
    public static func check(_ address: String, role: Role?, publicKey: Data) -> String? {
        guard let b = parse(address) else { return "malformed" }
        guard Array(b.prefix(6)) == prefixBytes else { return "not-overlay" }
        guard let role, let want = bytes(role: role, publicKey: publicKey) else { return "bad-key" }
        return want == b ? nil : "key-mismatch"
    }
}

/// How much the caller and the peer already trust each other; all but `.stranger` may see addresses.
public enum PeerTrust: String, Sendable {
    case own
    case coManager = "co-manager"
    case member
    case stranger
}

public enum PeerPathKind: String, Sendable {
    case lan
    /// QUIC over UDP after hole punching (§9.1); same privacy class as `lan` and `direct`.
    case udpDirect = "udp-direct"
    case direct, relay
    /// A path that shows each side the other's network address.
    public var showsAddress: Bool { self != .relay }
}

public enum PeerPathState: String, Sendable { case proven, unknown, failed }

/// The shared path picker and its privacy rule (docs/overlay-network.md §4.2).
public enum PeerPathPicker {
    public struct Path: Equatable, Sendable {
        public let id: String
        public let kind: PeerPathKind
        public let state: PeerPathState
        public init(id: String, kind: PeerPathKind, state: PeerPathState) {
            self.id = id; self.kind = kind; self.state = state
        }
    }

    public struct Policy: Sendable {
        public let trust: PeerTrust
        public let strangerDirectOptIn: Bool
        public let tryUnproven: Bool
        public init(trust: PeerTrust, strangerDirectOptIn: Bool = false, tryUnproven: Bool = false) {
            self.trust = trust; self.strangerDirectOptIn = strangerDirectOptIn; self.tryUnproven = tryUnproven
        }
    }

    public struct Pick: Equatable, Sendable {
        public var use: [String] = []
        public var probe: [String] = []
        public var refused: [String] = []
        public var skipped: [String] = []
    }

    public static func mayShowAddress(_ p: Policy) -> Bool { p.trust != .stranger || p.strangerDirectOptIn }

    public static func pick(_ paths: [Path], policy: Policy) -> Pick {
        var pick = Pick()
        var relays: [String] = []
        var proven: [PeerPathKind: [String]] = [.lan: [], .udpDirect: [], .direct: []]
        var unknown: [PeerPathKind: [String]] = [.lan: [], .udpDirect: [], .direct: []]
        for p in paths {
            if p.kind == .relay { relays.append(p.id); continue }
            if !mayShowAddress(policy) { pick.refused.append(p.id); continue }
            switch p.state {
            case .failed: pick.skipped.append(p.id)
            case .proven: proven[p.kind, default: []].append(p.id)
            case .unknown: unknown[p.kind, default: []].append(p.id)
            }
        }
        // A proven LAN path, then a punched UDP path, then TCP to a public address (§9.1).
        pick.use = proven[.lan, default: []] + proven[.udpDirect, default: []] + proven[.direct, default: []]
        let rest = unknown[.lan, default: []] + unknown[.udpDirect, default: []] + unknown[.direct, default: []]
        if policy.tryUnproven { pick.use += rest } else { pick.probe = rest }
        pick.use += relays
        return pick
    }
}
