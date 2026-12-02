import Foundation
import Observation
import FlagshipAPI
import FlagshipCore

// The custom-domain wizard's DNS step (docs/app-sync-and-failover.md §6 and
// §6a): the exact records a domain needs, from the same dnsPlan every client
// runs, shown to copy into any DNS host.
//
//   www.<domain>  CNAME  <label>.<user>.<apex>   the app's main name, held by whichever server serves the app
//   <domain>      A/AAAA the relay's addresses   (or the registrar forwards it to https://www.<domain>)
//
// Once the domain is ordered, `.com` asks the domain's DNS host whether it
// takes Flagship's Domain Connect template; if so the owner gets a button that
// opens the host's own page, where they sign in and approve the records.
// Flagship never holds a DNS account's credentials.

public enum CustomDomainCopy {
    public static let title = String(localized: "SET CUSTOM DOMAIN")
    public static let placeholder = String(localized: "mydomain.com")
    public static let showRecords = String(localized: "Show records")
    public static let footer = String(localized: "Custom domains come with Pro (one) and Pro Max (unlimited). The domain's www address points at this app's own name, so it follows the app to whichever server serves it.")
    public static let addRecords = String(localized: "Add these records at your DNS host")
    public static let apexTitle = String(localized: "The domain without www")
    public static let apexRelay = String(localized: "Point it at Flagship (A and AAAA records)")
    public static let apexForward = String(localized: "My registrar forwards it to the www address")
    public static let copyAll = String(localized: "Copy all records")
    public static let buyTitle = String(localized: "Buy a domain")
    public static let buyNote = String(localized: "No domain yet? Buy one from a registrar, then come back here. Flagship doesn't sell domains.")

    public static let use = String(localized: "Use this domain")
    public static let saved = String(localized: "Domain saved. Flagship checks its records and tells you when it works.")

    public static func setUpAt(_ provider: String) -> String { String(localized: "Set it up at \(provider)") }
    public static func apexForwardLine(_ domain: String, _ www: String) -> String {
        String(localized: "At your registrar, forward \(domain) to https://\(www).")
    }
    public static func apexRelayLine(_ domain: String, _ www: String) -> String {
        String(localized: "Visitors to \(domain) are sent on to \(www).")
    }
    public static func atMeans(_ domain: String) -> String {
        String(localized: "@ means \(domain) itself. Some DNS hosts want the full name instead.")
    }
    public static func caaLine(_ domain: String) -> String {
        String(localized: "If \(domain) has CAA records, also add CAA \(DnsSetup.caaLetsEncrypt) at \(domain).")
    }
    public static func problem(_ p: DnsPlanProblem) -> String {
        switch p {
        case .domainInvalid: return String(localized: "That isn't a domain name. Type it like mydomain.com.")
        case .domainStartsWithWww: return String(localized: "Type the domain without www, like mydomain.com.")
        case .domainPublicSuffix: return String(localized: "That's a public suffix, not a domain of your own. Type the whole domain, like mydomain.co.uk.")
        case .domainOwnZone: return String(localized: "That's one of Flagship's own domains. Use a domain you own.")
        case .targetInvalid: return String(localized: "This app has no address to point the domain at yet. Try again in a moment.")
        case .relayAddressInvalid, .relayAddressesMissing:
            return String(localized: "Flagship's addresses couldn't be read. Choose forwarding at your registrar, or try again later.")
        }
    }
}

/// Registrars to buy a domain from: plain links out, nothing is sold here.
public struct Registrar: Identifiable, Equatable, Sendable {
    public let name: String
    public let url: URL
    public var id: String { name }

    public static let all: [Registrar] = [
        Registrar(name: "Njalla", url: URL(string: "https://njal.la/")!),
        Registrar(name: "Porkbun", url: URL(string: "https://porkbun.com/")!),
        Registrar(name: "Namecheap", url: URL(string: "https://www.namecheap.com/")!),
        Registrar(name: "Gandi", url: URL(string: "https://www.gandi.net/")!),
        Registrar(name: "Cloudflare", url: URL(string: "https://www.cloudflare.com/products/registrar/")!),
    ]
}

@Observable
@MainActor
public final class CustomDomainWizard {
    public typealias RelayFetch = @Sendable () async -> (ipv4: [String], ipv6: [String])
    /// `.com`'s Domain Connect answer for the domain ordered for this app; nil when the DNS host has no
    /// one-click setup for Flagship (or `.com` couldn't tell).
    public typealias DomainConnectFetch = @MainActor (_ apex: DnsApexMode) async -> DomainConnectLink?

    /// What the owner typed.
    public var input: String = ""
    public private(set) var apexMode: DnsApexMode = .relay
    public private(set) var plan: DnsPlan?
    public private(set) var problem: String?
    public private(set) var relay: (ipv4: [String], ipv6: [String])?
    /// The DNS host's own setup page for the ordered domain, once `.com` found one.
    public private(set) var domainConnect: DomainConnectLink?
    /// The app's main name, `<label>.<user>.<apex>`.
    public private(set) var appTarget: String

    private let fetchRelay: RelayFetch
    private let fetchDomainConnect: DomainConnectFetch

    public init(appTarget: String, fetchRelay: RelayFetch? = nil, fetchDomainConnect: DomainConnectFetch? = nil) {
        self.appTarget = appTarget
        self.fetchRelay = fetchRelay ?? { await CustomDomainWizard.liveRelayAddresses() }
        self.fetchDomainConnect = fetchDomainConnect ?? { _ in nil }
    }

    public var relayAvailable: Bool { (relay?.ipv4.count ?? 0) + (relay?.ipv6.count ?? 0) > 0 }
    /// The name the custom-domain order binds: `www.<domain>`.
    public var orderFqdn: String? { plan?.www }

    public func setAppTarget(_ t: String) {
        guard t != appTarget else { return }
        appTarget = t
        if plan != nil { replan() }
    }

    /// Plan the records for what was typed and show them. The relay's addresses are read once.
    public func showRecords() async {
        guard !DnsSetup.bareDomainInput(input).isEmpty else { return }
        if relay == nil { relay = await fetchRelay() }
        if !relayAvailable { apexMode = .forward }
        replan()
    }

    public func setApexMode(_ m: DnsApexMode) {
        guard m != apexMode, m == .forward || relayAvailable else { return }
        apexMode = m
        replan()
    }

    private func replan() {
        domainConnect = nil
        let bare = DnsSetup.bareDomainInput(input)
        guard !bare.isEmpty else {
            plan = nil
            problem = nil
            return
        }
        switch DnsSetup.plan(domain: bare, appTarget: appTarget, relayIpv4: relay?.ipv4 ?? [], relayIpv6: relay?.ipv6 ?? [],
                             apexMode: apexMode) {
        case .success(let p):
            plan = p
            problem = nil
        case .failure(let p):
            plan = nil
            problem = CustomDomainCopy.problem(p)
        }
    }

    // MARK: Domain Connect

    /// After the order for `fqdn` went through: ask `.com` for the DNS host's setup page. Nothing changes when
    /// there is none; the records list stays either way.
    public func offerDomainConnect(for fqdn: String) async {
        guard let plan, plan.www == fqdn else { return }
        let mode = plan.apexMode
        let link = await fetchDomainConnect(mode)
        guard self.plan?.www == fqdn, self.plan?.apexMode == mode else { return }
        domainConnect = link
    }

    // MARK: Live relay addresses

    /// `.com`'s `GET /api/services/endpoints` (anonymous): the relay's published addresses.
    public nonisolated static func liveRelayAddresses() async -> (ipv4: [String], ipv6: [String]) {
        guard let data = await RelayAddressFetcher.fetch() else { return ([], []) }
        return relayAddresses(from: data)
    }

    public nonisolated static func relayAddresses(from data: Data) -> (ipv4: [String], ipv6: [String]) {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return ([], []) }
        let v4 = (o["passthroughIPv4"] as? String).flatMap { $0.isEmpty ? nil : [$0] } ?? []
        let v6 = (o["passthroughIPv6"] as? String).flatMap { $0.isEmpty ? nil : [$0] } ?? []
        return (v4, v6)
    }
}
