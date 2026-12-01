import Foundation
import CryptoKit
import Security

/// One relay of `.com`'s community list.
public struct CommunityRelay: Equatable, Sendable {
    public var url: String
    public var operatorKey: String
    public var weight: Int
    public init(url: String, operatorKey: String, weight: Int) { self.url = url; self.operatorKey = operatorKey; self.weight = weight }
}

/// Community OHTTP relays (docs/outbound-proxy.md "Community relays"): the CA-signed list and this device's sticky
/// weighted pick. Swift twin of packages/protocol/src/ohttpCommunity.ts; test-vectors/ohttp/community.json pins it.
/// Every failure here only means "no community relays": the listed relays and the direct fallback are unchanged.
public enum OhttpCommunity {
    public static let listTag = "flagship/ohttp-relay-list/v1"
    public static let pickTag = "flagship/ohttp-relay-pick/v1"
    public static let listMax = 40
    public static let listTtlMs: Int64 = 48 * 3_600_000
    public static let pickMax = 2
    public static let pickEpochMs: Int64 = 7 * 86_400_000
    public static let weightMax = 10
    static let clockSkewMs: Int64 = 5 * 60_000

    static func isHex(_ s: String, chars: Int) -> Bool {
        s.utf8.count == chars && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// The URL rule of the list and registrations: https, as the URL parser writes it, no user, query or fragment,
    /// no `|`, at most 200 characters, not on a forbidden host.
    public static func relayUrlOk(_ url: String, controlApex: String) -> Bool {
        guard url.count <= 200, !url.contains("|"), !url.contains("?"), !url.contains("#"),
              !url.contains(where: { $0.isWhitespace }) else { return false }
        guard let c = URLComponents(string: url), c.scheme == "https", let host = c.host, !host.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil else { return false }
        // WHATWG serialisation: lower-case host, and a bare host ends in "/".
        guard host == host.lowercased(), !c.path.isEmpty else { return false }
        let rebuilt = "https://\(host)\(c.port.map { ":\($0)" } ?? "")\(c.percentEncodedPath)"
        guard rebuilt == url else { return false }
        return !OhttpPrivacy.isForbiddenRelayHost(host, controlApex: controlApex)
    }

    public static func listBytes(issuedAt: Int64, expiresAt: Int64, relays: [CommunityRelay]) -> [UInt8] {
        var s = "\(listTag)|\(issuedAt)|\(expiresAt)|\(relays.count)"
        for r in relays { s += "|\(r.url)|\(r.operatorKey)|\(r.weight)" }
        return Array(s.utf8)
    }

    /// The relays of a signed list, or nil (then the device ignores the community list).
    public static func verifyList(_ v: JSONValue?, caKeys: [String], now: Int64, controlApex: String) -> [CommunityRelay]? {
        guard let o = v?.object, o["v"] == .number(1), let issuedAt = o["issuedAt"]?.safeInt, let expiresAt = o["expiresAt"]?.safeInt,
              let list = o["relays"]?.array, let caKey = o["caKey"]?.string, let sig = o["sig"]?.string,
              isHex(caKey, chars: 64), isHex(sig, chars: 128) else { return nil }
        guard caKeys.map({ $0.lowercased() }).contains(caKey) else { return nil }
        guard expiresAt > issuedAt, expiresAt - issuedAt <= listTtlMs, now >= issuedAt - clockSkewMs, now < expiresAt else { return nil }
        guard list.count <= listMax else { return nil }
        var relays: [CommunityRelay] = []
        for e in list {
            guard let url = e["url"]?.string, relayUrlOk(url, controlApex: controlApex),
                  let key = e["operatorKey"]?.string, isHex(key, chars: 64),
                  case .number(let w)? = e["weight"], w == w.rounded(), w >= 1, w <= Double(weightMax) else { return nil }
            relays.append(CommunityRelay(url: url, operatorKey: key, weight: Int(w)))
        }
        guard let pub = try? CanonicalJson.hexToBytes(caKey), let sigBytes = try? CanonicalJson.hexToBytes(sig),
              let pk = try? Curve25519.Signing.PublicKey(rawRepresentation: pub),
              pk.isValidSignature(Data(sigBytes), for: Data(listBytes(issuedAt: issuedAt, expiresAt: expiresAt, relays: relays))) else { return nil }
        return relays
    }

    /// This device's pick: at most `max` relays, from different operators, weighted, fixed for the week.
    public static func pick(_ relays: [CommunityRelay], seedHex: String, now: Int64, max: Int = pickMax) -> [String] {
        guard isHex(seedHex, chars: 64) else { return [] }
        let epoch = now >= 0 ? now / pickEpochMs : (now - pickEpochMs + 1) / pickEpochMs
        var pool = relays.filter { $0.weight >= 1 }
        var out: [String] = []
        var round = 0
        while round < max, !pool.isEmpty {
            let total = UInt64(pool.reduce(0) { $0 + $1.weight })
            let h = Array(SHA256.hash(data: Array("\(pickTag)|\(seedHex)|\(epoch)|\(round)".utf8)))
            var x: UInt64 = 0
            for i in 0..<6 { x = x << 8 | UInt64(h[i]) }
            var ticket = x % total
            var chosen = pool[pool.count - 1]
            for r in pool {
                if ticket < UInt64(r.weight) { chosen = r; break }
                ticket -= UInt64(r.weight)
            }
            out.append(chosen.url)
            pool.removeAll { $0.operatorKey == chosen.operatorKey }
            round += 1
        }
        return out
    }

    /// The community URLs one private request tries first (never one of the listed relays), or [] on any failure.
    public static func relayUrls(_ config: OhttpPublicConfig, caKeys: [String], seedHex: String?, now: Int64, controlApex: String) -> [String] {
        guard let community = config.community, let seed = seedHex,
              let relays = verifyList(community, caKeys: caKeys, now: now, controlApex: controlApex) else { return [] }
        let listed = Set(config.relays.map(\.url))
        return pick(relays, seedHex: seed, now: now).filter { !listed.contains($0) }
    }

    /// This device's pick seed: 32 random bytes made once and kept on the device, never sent.
    public static func deviceSeed(_ defaults: UserDefaults = .standard) -> String? {
        let key = "flagship.ohttp.relay-seed"
        if let s = defaults.string(forKey: key), isHex(s, chars: 64) { return s }
        var b = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else { return nil }
        let s = CanonicalJson.hex(b)
        defaults.set(s, forKey: key)
        return s
    }
}
