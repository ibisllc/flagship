import Foundation

// The DNS records a custom domain needs, and how they differ from what the
// DNS host holds (docs/app-sync-and-failover.md §6 and §6a). Pure functions,
// the same in every client: no model, no network.
//
//   dnsPlan  the exact records: `www.<domain>` CNAME the app's main name; for
//            the bare domain either nothing (the registrar forwards it) or the
//            relay's A and AAAA; and `CAA 0 issue "letsencrypt.org"` when the
//            caller says the domain has no CAA.
//   dnsDiff  `create`, `update` and `conflict` lines against the records the
//            DNS host reports. It never deletes.
//
// MIRRORS: packages/protocol/src/dnsPlan.ts, src/ownZones.ts
//          packages/protocol/test-vectors/dns-plan/vectors.json (DnsPlanVectorTests)

public struct DnsRecord: Equatable, Sendable, Hashable {
    public var type: String
    /// Full lowercase name, no trailing dot.
    public var name: String
    public var content: String
    /// The DNS host's id, when it has one.
    public var id: String?
    /// True when the host answers with its own proxy instead (TLS would end there).
    public var proxied: Bool?

    public init(type: String, name: String, content: String, id: String? = nil, proxied: Bool? = nil) {
        self.type = type
        self.name = name
        self.content = content
        self.id = id
        self.proxied = proxied
    }
}

public enum DnsApexMode: String, Sendable, CaseIterable {
    /// The registrar forwards the bare domain to `https://www.<domain>`.
    case forward
    /// The bare domain's A/AAAA point at the relay, which redirects to www.
    case relay
}

public enum DnsPlanProblem: String, Error, Sendable {
    case domainInvalid = "domain-invalid"
    case domainStartsWithWww = "domain-starts-with-www"
    case domainPublicSuffix = "domain-public-suffix"
    case domainOwnZone = "domain-own-zone"
    case targetInvalid = "target-invalid"
    case relayAddressInvalid = "relay-address-invalid"
    case relayAddressesMissing = "relay-addresses-missing"
}

public struct DnsPlan: Equatable, Sendable {
    /// The domain in ASCII (punycode for an IDN).
    public let domain: String
    public let www: String
    public let apexMode: DnsApexMode
    public let records: [DnsRecord]

    public init(domain: String, www: String, apexMode: DnsApexMode, records: [DnsRecord]) {
        self.domain = domain
        self.www = www
        self.apexMode = apexMode
        self.records = records
    }
}

public struct DnsUpdate: Equatable, Sendable {
    public let from: DnsRecord
    public let to: DnsRecord
}

public enum DnsConflictReason: String, Sendable {
    case wwwHasOtherRecord = "www-has-other-record"
    case wwwCnameElsewhere = "www-cname-elsewhere"
    case apexAddressNotRelay = "apex-address-not-relay"
    case apexHasCname = "apex-has-cname"
    case caaPresent = "caa-present"
}

public struct DnsConflict: Equatable, Sendable {
    public let record: DnsRecord
    public let reason: DnsConflictReason
}

public struct DnsDiff: Equatable, Sendable {
    public var create: [DnsRecord] = []
    public var update: [DnsUpdate] = []
    public var conflict: [DnsConflict] = []
    public var isEmpty: Bool { create.isEmpty && update.isEmpty && conflict.isEmpty }
    public init(create: [DnsRecord] = [], update: [DnsUpdate] = [], conflict: [DnsConflict] = []) {
        self.create = create
        self.update = update
        self.conflict = conflict
    }
}

public enum DnsSetup {
    public static let caaLetsEncrypt = #"0 issue "letsencrypt.org""#

    /// Zones that are Flagship's own: never a user's custom domain.
    public static let ownZones = ["flagship.services", "flagshipserver.com", "voi.ci", "fshp.app", "fshp.tech"]

    /// Public suffixes that take registrations below them (the fixed list in dnsPlan.ts).
    public static let multiLabelPublicSuffixes: Set<String> = [
        "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "gr.jp", "ad.jp", "ed.jp", "lg.jp",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk",
        "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw",
        "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
        "com.my", "net.my", "org.my", "edu.my", "gov.my",
        "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "co.th", "in.th", "ac.th", "go.th", "or.th",
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
        "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "eco.br", "app.br", "dev.br",
        "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
        "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
        "com.co", "net.co", "org.co", "gov.co", "edu.co",
        "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
        "com.ve", "net.ve", "org.ve", "gob.ve",
        "cl.cl",
        "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za",
        "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
        "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
        "com.gh", "org.gh", "gov.gh", "edu.gh",
        "co.ug", "or.ug", "ac.ug", "go.ug",
        "co.tz", "or.tz", "ac.tz", "go.tz",
        "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
        "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma",
        "com.cm", "net.cm", "co.cm", "gov.cm",
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr", "info.tr",
        "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
        "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
        "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
        "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua",
        "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl", "waw.pl", "biz.pl", "info.pl",
        "co.at", "or.at", "ac.at", "gv.at",
        "com.es", "nom.es", "org.es", "gob.es", "edu.es",
        "com.pt", "org.pt", "gov.pt", "edu.pt",
        "co.it", "gov.it", "edu.it",
        "com.gr", "net.gr", "org.gr", "gov.gr", "edu.gr",
        "com.cy", "net.cy", "org.cy", "gov.cy",
        "co.hu", "org.hu", "info.hu",
        "com.ro", "org.ro", "info.ro", "nom.ro",
        "co.rs", "org.rs", "edu.rs", "in.rs",
        "com.hr", "from.hr", "iz.hr",
        "co.no", "priv.no",
        "co.uz", "com.uz",
        "com.kz", "org.kz",
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "herokuapp.com",
        "fly.dev", "appspot.com", "blogspot.com", "cloudfront.net", "azurewebsites.net", "web.app", "firebaseapp.com",
        "duckdns.org", "no-ip.org", "dyndns.org", "ngrok.io", "ngrok.app", "onrender.com", "glitch.me",
    ]

    public static func isOwnZone(_ fqdn: String) -> Bool {
        let f = trimDot(fqdn.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
        return ownZones.contains { f == $0 || f.hasSuffix("." + $0) }
    }

    /// True when `domain` (ASCII) is itself a public suffix.
    public static func isPublicSuffix(_ domain: String) -> Bool {
        let d = trimDot(domain.lowercased())
        return !d.contains(".") || multiLabelPublicSuffixes.contains(d)
    }

    // MARK: Hostnames

    /// The name in ASCII (punycode for an IDN), lowercase, no trailing dot; nil when it isn't a hostname.
    public static func asciiHostname(_ input: String) -> String? {
        var raw = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.hasSuffix(".") { raw.removeLast() }
        if raw.isEmpty { return nil }
        for u in raw.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(u) { return nil }
            if "/:@?#\\[]*%".unicodeScalars.contains(u) { return nil }
            if u.value < 0x20 || u.value == 0x7F { return nil }
        }
        // The URL host parser's mapping: compatibility forms, case folded, the ideographic full stops as dots.
        var mapped = raw.precomposedStringWithCompatibilityMapping.lowercased()
        for dot in ["\u{3002}", "\u{FF0E}", "\u{FF61}"] { mapped = mapped.replacingOccurrences(of: dot, with: ".") }
        if mapped.hasSuffix(".") { mapped.removeLast() }
        var labels: [String] = []
        for part in mapped.split(separator: ".", omittingEmptySubsequences: false) {
            let label = String(part)
            if label.unicodeScalars.allSatisfy({ $0.isASCII }) {
                labels.append(label)
            } else {
                guard let p = Punycode.encode(label) else { return nil }
                labels.append("xn--" + p)
            }
        }
        let host = labels.joined(separator: ".")
        guard !host.isEmpty, host.count <= 253, labels.count >= 2 else { return nil }
        guard labels.allSatisfy(isLdhLabel) else { return nil }
        let last = labels[labels.count - 1]
        if last.allSatisfy(\.isNumber) { return nil }
        // The URL parser reads a name ending in a number (also 0x…) as an IPv4 address.
        if last.hasPrefix("0x"), last.dropFirst(2).allSatisfy(\.isHexDigit) { return nil }
        return host
    }

    /// `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`
    static func isLdhLabel(_ l: String) -> Bool {
        guard (1...63).contains(l.utf8.count), l.first != "-", l.last != "-" else { return false }
        return l.unicodeScalars.allSatisfy { u in
            (u.value >= 0x61 && u.value <= 0x7A) || (u.value >= 0x30 && u.value <= 0x39) || u.value == 0x2D
        }
    }

    /// The domain the user typed, checked: ASCII form, or why it can't be used.
    public static func normalizeCustomDomain(_ input: String) -> Result<String, DnsPlanProblem> {
        guard let d = asciiHostname(input) else { return .failure(.domainInvalid) }
        if d.hasPrefix("www.") { return .failure(.domainStartsWithWww) }
        if isPublicSuffix(d) { return .failure(.domainPublicSuffix) }
        if isOwnZone(d) { return .failure(.domainOwnZone) }
        return .success(d)
    }

    // MARK: Addresses

    /// An IPv4 address as written in a record, or nil (no leading zeros, each part 0-255).
    public static func canonicalIpv4(_ a: String) -> String? {
        let s = a.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        for p in parts {
            guard (1...3).contains(p.count), p.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
            if p.count > 1, p.first == "0" { return nil }
            guard let v = Int(p), v <= 255 else { return nil }
        }
        return s
    }

    /// An IPv6 address in its compressed lowercase form (RFC 5952, as the URL parser writes it), or nil.
    public static func canonicalIpv6(_ a: String) -> String? {
        let s = a.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.contains(":") else { return nil }
        guard s.unicodeScalars.allSatisfy({ $0.isASCII && (Character($0).isHexDigit || $0 == ":" || $0 == ".") }) else { return nil }
        guard let pieces = parseIpv6(s.lowercased()) else { return nil }
        return serializeIpv6(pieces)
    }

    private static func parseIpv6(_ s: String) -> [UInt16]? {
        let halves = s.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }
        func groups(_ part: String, allowV4: Bool) -> [UInt16]? {
            if part.isEmpty { return [] }
            let items = part.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            var out: [UInt16] = []
            for (i, item) in items.enumerated() {
                if item.contains(".") {
                    guard allowV4, i == items.count - 1, let v4 = canonicalIpv4(item) else { return nil }
                    let b = v4.split(separator: ".").compactMap { UInt16($0) }
                    out.append(b[0] << 8 | b[1])
                    out.append(b[2] << 8 | b[3])
                } else {
                    guard (1...4).contains(item.count), let v = UInt16(item, radix: 16) else { return nil }
                    out.append(v)
                }
            }
            return out
        }
        if halves.count == 1 {
            guard let g = groups(halves[0], allowV4: true), g.count == 8 else { return nil }
            return g
        }
        guard let head = groups(halves[0], allowV4: false), let tail = groups(halves[1], allowV4: true),
              head.count + tail.count <= 7 else { return nil }
        return head + Array(repeating: 0, count: 8 - head.count - tail.count) + tail
    }

    private static func serializeIpv6(_ p: [UInt16]) -> String {
        var bestStart = -1, bestLen = 0, i = 0
        while i < 8 {
            if p[i] == 0 {
                var j = i
                while j < 8, p[j] == 0 { j += 1 }
                if j - i > bestLen { bestStart = i; bestLen = j - i }
                i = j
            } else { i += 1 }
        }
        if bestLen < 2 { bestStart = -1 }
        var out = ""
        var k = 0
        var ignore0 = false
        while k < 8 {
            if ignore0, p[k] == 0 { k += 1; continue }
            ignore0 = false
            if k == bestStart {
                out += k == 0 ? "::" : ":"
                ignore0 = true
                k += 1
                continue
            }
            out += String(p[k], radix: 16)
            if k != 7 { out += ":" }
            k += 1
        }
        return out
    }

    // MARK: The plan

    public static func plan(domain input: String, appTarget: String, relayIpv4: [String], relayIpv6: [String],
                            apexMode: DnsApexMode, domainHasNoCaa: Bool = false) -> Result<DnsPlan, DnsPlanProblem> {
        let domain: String
        switch normalizeCustomDomain(input) {
        case .failure(let p): return .failure(p)
        case .success(let d): domain = d
        }
        guard let target = asciiHostname(appTarget), target != domain, !target.hasSuffix("." + domain) else {
            return .failure(.targetInvalid)
        }
        let www = "www.\(domain)"
        var records = [DnsRecord(type: "CNAME", name: www, content: target)]
        if apexMode == .relay {
            let v4 = relayIpv4.map(canonicalIpv4)
            let v6 = relayIpv6.map(canonicalIpv6)
            if v4.contains(where: { $0 == nil }) || v6.contains(where: { $0 == nil }) { return .failure(.relayAddressInvalid) }
            if v4.count + v6.count == 0 { return .failure(.relayAddressesMissing) }
            for a in dedupe(v4.compactMap { $0 }) { records.append(DnsRecord(type: "A", name: domain, content: a)) }
            for a in dedupe(v6.compactMap { $0 }) { records.append(DnsRecord(type: "AAAA", name: domain, content: a)) }
        }
        if domainHasNoCaa { records.append(DnsRecord(type: "CAA", name: domain, content: caaLetsEncrypt)) }
        return .success(DnsPlan(domain: domain, www: www, apexMode: apexMode, records: records))
    }

    private static func dedupe(_ xs: [String]) -> [String] {
        var seen = Set<String>()
        return xs.filter { seen.insert($0).inserted }
    }

    // MARK: The diff

    static func trimDot(_ s: String) -> String { s.hasSuffix(".") ? String(s.dropLast()) : s }
    static func normName(_ n: String) -> String { trimDot(n.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) }

    static func normContent(_ type: String, _ c: String) -> String {
        let s = c.trimmingCharacters(in: .whitespacesAndNewlines)
        switch type {
        case "CNAME": return trimDot(s.lowercased())
        case "AAAA": return canonicalIpv6(s) ?? s.lowercased()
        case "CAA": return s.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ").lowercased()
        default: return s
        }
    }

    /// The zone a Flagship name lives in: the name without its first label.
    static func zoneOf(_ name: String) -> String {
        guard let i = name.firstIndex(of: ".") else { return name }
        return String(name[name.index(after: i)...])
    }

    /// Compare the plan with the records the DNS host reports (see dnsPlan.ts `dnsDiff`).
    public static func diff(_ plan: DnsPlan, existing: [DnsRecord]) -> DnsDiff {
        var out = DnsDiff()
        let domain = normName(plan.domain)
        let www = normName(plan.www)
        let ex = existing.map { r -> DnsRecord in
            var c = r
            c.type = r.type.uppercased()
            c.name = normName(r.name)
            return c
        }
        let atWww = ex.filter { $0.name == www }
        let atApex = ex.filter { $0.name == domain }
        func wanted(_ type: String, _ name: String) -> [DnsRecord] { plan.records.filter { $0.type == type && $0.name == name } }

        for want in wanted("CNAME", www) {
            let target = normContent("CNAME", want.content)
            let zone = zoneOf(target)
            var satisfied = false
            for r in atWww {
                if r.type != "CNAME" {
                    out.conflict.append(DnsConflict(record: r, reason: .wwwHasOtherRecord))
                    continue
                }
                let cur = normContent("CNAME", r.content)
                if cur == target && r.proxied != true {
                    satisfied = true
                } else if cur == target || cur == zone || cur.hasSuffix("." + zone) {
                    var to = want
                    if let id = r.id { to.id = id }
                    out.update.append(DnsUpdate(from: r, to: to))
                    satisfied = true
                } else {
                    out.conflict.append(DnsConflict(record: r, reason: .wwwCnameElsewhere))
                }
            }
            if !satisfied { out.create.append(want) }
        }

        if plan.apexMode == .relay {
            for r in atApex where r.type == "CNAME" { out.conflict.append(DnsConflict(record: r, reason: .apexHasCname)) }
            for type in ["A", "AAAA"] {
                let want = wanted(type, domain)
                let relay = Set(want.map { normContent(type, $0.content) })
                var have = Set<String>()
                for r in atApex where r.type == type {
                    let c = normContent(type, r.content)
                    if relay.contains(c) && r.proxied == true {
                        out.update.append(DnsUpdate(from: r, to: DnsRecord(type: type, name: domain, content: c, id: r.id)))
                        have.insert(c)
                    } else if relay.contains(c) {
                        have.insert(c)
                    } else {
                        out.conflict.append(DnsConflict(record: r, reason: .apexAddressNotRelay))
                    }
                }
                for r in want where !have.contains(normContent(type, r.content)) { out.create.append(r) }
            }
        }

        for want in wanted("CAA", domain) {
            let caa = atApex.filter { $0.type == "CAA" }
            if caa.contains(where: { normContent("CAA", $0.content) == normContent("CAA", want.content) }) { continue }
            if !caa.isEmpty {
                for r in caa { out.conflict.append(DnsConflict(record: r, reason: .caaPresent)) }
            } else {
                out.create.append(want)
            }
        }
        return out
    }

    // MARK: Showing it

    /// A record's name as DNS hosts ask for it: `@` for the domain itself, else the part before it.
    public static func relativeName(_ name: String, domain: String) -> String {
        if name == domain { return "@" }
        return name.hasSuffix(".\(domain)") ? String(name.dropLast(domain.count + 1)) : name
    }

    /// Every record as a zone-file line, for "Copy all".
    public static func recordsText(_ plan: DnsPlan) -> String {
        plan.records.map { r in "\(r.name). \(r.type) \(r.type == "CNAME" ? "\(r.content)." : r.content)" }
            .joined(separator: "\n")
    }

    /// The app's main name `<label>.<user>.<apex>`; empty when a part is missing.
    public static func appMainName(label: String, username: String, apex: String) -> String {
        let parts = [label, username, apex].map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        return parts.allSatisfy { !$0.isEmpty } ? parts.joined(separator: ".") : ""
    }

    /// What the owner typed, as the bare domain: no scheme, path or `www.`.
    public static func bareDomainInput(_ input: String) -> String {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let r = s.range(of: "^[a-z]+://", options: .regularExpression) { s.removeSubrange(r) }
        if let i = s.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { s = String(s[..<i]) }
        s = trimDot(s)
        if s.hasPrefix("www.") { s = String(s.dropFirst(4)) }
        return s
    }
}

/// RFC 3492 Punycode, encode only (the A-label body, without `xn--`).
enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128

    static func encode(_ label: String) -> String? {
        let input = label.unicodeScalars.map { Int($0.value) }
        var output = String(label.unicodeScalars.filter { $0.isASCII }.map(Character.init))
        let b = output.count
        var h = b
        if b > 0 { output.append("-") }
        var n = initialN, delta = 0, bias = initialBias
        while h < input.count {
            guard let m = input.filter({ $0 >= n }).min() else { return nil }
            guard (m - n) <= (Int.max - delta) / (h + 1) else { return nil }
            delta += (m - n) * (h + 1)
            n = m
            for c in input {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                        if q < t { break }
                        output.append(digit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(digit(q))
                    bias = adapt(delta, numPoints: h + 1, first: h == b)
                    delta = 0
                    h += 1
                }
            }
            delta += 1
            n += 1
        }
        return output
    }

    private static func digit(_ d: Int) -> Character {
        Character(UnicodeScalar(UInt8(d < 26 ? 97 + d : 22 + d)))
    }

    private static func adapt(_ delta: Int, numPoints: Int, first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / numPoints
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}
