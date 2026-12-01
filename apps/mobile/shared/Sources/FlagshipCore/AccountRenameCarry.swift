import Foundation
import CryptoKit
import FlagshipAPI

/// What `.com`'s rename drops or leaves signed over the old names, read before the rename while the old name still
/// opens it, and kept in the pending record so a resume after a crash can sign it again (docs/naming-recovery-and-
/// name-change.md §5). Same rules as the webapp's lib/chooseName.js `carryOf` / `carriedOrders` and Android's
/// AccountRenameCarry.kt.
public struct AccountRenameCarry: Codable, Equatable, Sendable {
    /// One server's serving setting as `.com` served it under the old name.
    public struct Policy: Codable, Equatable, Sendable {
        public var serverDomain: String
        public var box: String
        public var regGen: Int64
        public var policyGen: Int64
        public var grace: String
        public var onLapse: String
        public init(serverDomain: String, box: String, regGen: Int64, policyGen: Int64, grace: String, onLapse: String) {
            self.serverDomain = serverDomain.lowercased(); self.box = box.lowercased(); self.regGen = regGen
            self.policyGen = policyGen; self.grace = grace; self.onLapse = onLapse
        }
    }

    /// A server with direct access on.
    public struct Access: Codable, Equatable, Sendable {
        public var serverDomain: String
        public var addresses: [String]
        public var prefixes: [String]
        public var port: Int
        public init(serverDomain: String, addresses: [String], prefixes: [String], port: Int) {
            self.serverDomain = serverDomain.lowercased(); self.addresses = addresses; self.prefixes = prefixes; self.port = port
        }
    }

    /// A derived direct name (`<slug>--<old>.<apex>`) that is on.
    public struct Name: Codable, Equatable, Sendable {
        public var name: String
        public var serverDomain: String
        public var addresses: [String]
        public var caa: String
        public init(name: String, serverDomain: String, addresses: [String], caa: String) {
            self.name = name.lowercased(); self.serverDomain = serverDomain.lowercased(); self.addresses = addresses
            self.caa = caa == "off" ? "off" : "pin"
        }
    }

    public var policies: [Policy]
    public var access: [Access]
    public var names: [Name]
    /// The direct names' apex as `.com` served it (nil: the default).
    public var directApex: String?
    /// The server order this device held (STKs, leader first): `.com` drops it with the rename.
    public var serverOrder: [String]

    public init(policies: [Policy] = [], access: [Access] = [], names: [Name] = [], directApex: String? = nil, serverOrder: [String] = []) {
        self.policies = policies; self.access = access; self.names = names; self.directApex = directApex; self.serverOrder = serverOrder
    }

    /// The records to carry, from `.com`'s serving and direct-access reads under the old name.
    public static func of(serving: AccountServingResponse?, direct: DirectAccountState?, serverOrder: [String]) -> AccountRenameCarry {
        let policies = (serving?.servers ?? []).compactMap { row -> Policy? in
            guard let r = row.policy?.record else { return nil }
            return Policy(serverDomain: row.serverDomain, box: r.box, regGen: r.regGen, policyGen: r.policyGen, grace: r.grace, onLapse: r.onLapse)
        }
        let access = (direct?.servers ?? []).filter(\.on).map {
            Access(serverDomain: $0.serverDomain, addresses: $0.addresses, prefixes: $0.prefixes, port: $0.port ?? 443)
        }
        let apex = direct?.apex ?? DirectName.apex
        let names = (direct?.names ?? []).filter { n in
            guard n.enabled, let label = DirectName.labelOf(n.name.lowercased(), apex: apex), case .derived = DirectName.kind(label) else { return false }
            return true
        }.map { Name(name: $0.name, serverDomain: $0.serverDomain, addresses: $0.addresses, caa: $0.caa) }
        return AccountRenameCarry(policies: policies, access: access, names: names, directApex: direct?.apex, serverOrder: serverOrder)
    }

    /// `<slug>--<old>.<apex>` → `<slug>--<new>.<apex>`, or nil for any other name.
    public static func renamedDirectName(_ name: String, old: String, new: String) -> String? {
        let n = name.lowercased()
        guard let dot = n.firstIndex(of: ".") else { return nil }
        let label = String(n[..<dot])
        let suffix = "--\(old.lowercased())"
        guard label.hasSuffix(suffix), label.count > suffix.count else { return nil }
        return "\(label.dropLast(suffix.count))--\(new.lowercased())\(n[dot...])"
    }

    /// What to sign again under the new name. Each policy is the old setting for the server's new name (its scope
    /// recomputed, policyGen one up when signed); access and names are orders dated `now`. Anything not under the
    /// old name is left.
    public struct Orders: Equatable, Sendable {
        public var policies: [(serverDomain: String, view: ServingView)]
        public var access: [DirectAccess.Order]
        public var names: [DirectName.Order]

        public static func == (a: Orders, b: Orders) -> Bool {
            a.policies.map(\.serverDomain) == b.policies.map(\.serverDomain) && a.policies.map(\.view) == b.policies.map(\.view)
                && a.access == b.access && a.names == b.names
        }
    }

    public func orders(old: String, new: String, apex: String, now: Int64) -> Orders {
        var out = Orders(policies: [], access: [], names: [])
        for p in policies {
            guard let d = AccountRenamed.renamedServerDomain(p.serverDomain, old: old, new: new, apex: apex),
                  let scope = ServingAuthority.boxScopeSha256(serverFqdn: d, account: new) else { continue }
            out.policies.append((d, ServingView(grace: p.grace, onLapse: p.onLapse, until: nil, policyGen: p.policyGen, regGen: p.regGen,
                                                scopeSha256: scope, boxPub: p.box)))
        }
        for s in access {
            guard let d = AccountRenamed.renamedServerDomain(s.serverDomain, old: old, new: new, apex: apex) else { continue }
            out.access.append(DirectAccess.Order(serverDomain: d, enabled: true, addresses: s.addresses, prefixes: s.prefixes, port: s.port, issuedAt: now))
        }
        for n in names {
            guard let d = AccountRenamed.renamedServerDomain(n.serverDomain, old: old, new: new, apex: apex),
                  let name = Self.renamedDirectName(n.name, old: old, new: new) else { continue }
            out.names.append(DirectName.Order(name: name, serverDomain: d, enabled: true, addresses: n.addresses,
                                              caa: DirectName.Caa(rawValue: n.caa) ?? .pin, issuedAt: now))
        }
        return out
    }
}

extension ServingAuthority {
    /// The scope hash a policy signs for a box: its canonical name list (`control <box>`, `apps *.<box>`,
    /// `apps *.<account>.<apex>`, sorted, `\n`-joined). Mirrors the webapp's `boxScopeSha256` and the box's
    /// `scopeSha256Of`; nil when `serverFqdn` isn't a server of `account`.
    public static func boxScopeSha256(serverFqdn: String, account: String) -> String? {
        let fqdn = serverFqdn.lowercased(), acct = account.lowercased()
        guard let server = fqdn.split(separator: ".", omittingEmptySubsequences: false).first.map(String.init), !server.isEmpty,
              fqdn.count > server.count + acct.count + 2 else { return nil }
        let apex = String(fqdn.dropFirst(server.count + acct.count + 2))
        guard !apex.isEmpty, fqdn == "\(server).\(acct).\(apex)" else { return nil }
        let lines = ["control \(fqdn)", "apps *.\(fqdn)", "apps *.\(acct).\(apex)"].sorted()
        return HexUtil.encode(Data(SHA256.hash(data: Data(lines.joined(separator: "\n").utf8))))
    }
}
