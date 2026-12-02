import Foundation
import Observation
import FlagshipAPI
import FlagshipCore

// The custom-domain wizard's DNS step (docs/app-sync-and-failover.md §6 and
// §6a): the exact records a domain needs, from the same dnsPlan every client
// runs, shown to copy into any DNS host, or set by this phone straight at
// Cloudflare with a token the owner pastes.
//
//   www.<domain>  CNAME  <label>.<user>.<apex>   the app's main name, held by whichever server serves the app
//   <domain>      A/AAAA the relay's addresses   (or the registrar forwards it to https://www.<domain>)
//
// The token lives in this object's memory only: never stored, never logged,
// sent only to api.cloudflare.com (never to Flagship's services), and cleared
// once the records are in or the page goes away.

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
    public static let cloudflareNote = String(localized: "Using Cloudflare? This phone can add these records for you. Paste an API token that can edit DNS for this domain: it goes to Cloudflare only, never to Flagship, and is forgotten when you leave this page.")
    public static let createToken = String(localized: "Create a token")
    public static let tokenPlaceholder = String(localized: "Cloudflare API token")
    public static let preview = String(localized: "Show what will change")
    public static let asking = String(localized: "Asking Cloudflare…")
    public static let apply = String(localized: "Make these changes")
    public static let nothingToDo = String(localized: "Nothing to change: the records are already there.")
    public static let done = String(localized: "Done: Cloudflare has the records. Now tap the button below.")
    public static let changedSince = String(localized: "The records at Cloudflare changed since you looked. Check the new list.")
    public static let zoneNotFound = String(localized: "This token can't see that domain at Cloudflare. Check that the domain is in your Cloudflare account and the token covers it.")
    public static let buyTitle = String(localized: "Buy a domain")
    public static let buyNote = String(localized: "No domain yet? Buy one from a registrar, then come back here. Flagship doesn't sell domains.")

    public static func use(_ www: String) -> String { String(localized: "I've added them: use \(www)") }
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
    public static func willAdd(_ r: DnsRecord) -> String { String(localized: "Will add: \(line(r))") }
    public static func willChange(_ r: DnsRecord) -> String { String(localized: "Will change: \(line(r))") }
    public static func fixFirst(_ r: DnsRecord) -> String {
        String(localized: "Fix this first (Flagship never overwrites it): \(line(r))")
    }
    public static func cloudflareSaid(_ m: String) -> String { String(localized: "Cloudflare said: \(m)") }

    static func line(_ r: DnsRecord) -> String { "\(r.type) \(r.name) → \(r.content)" }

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

    public static func cloudflareError(_ error: Error) -> String {
        if let e = error as? CloudflareDnsError {
            switch e.code {
            case .zoneNotFound: return zoneNotFound
            case .conflicts: return String(localized: "Fix the records listed above first.")
            case .cloudflare, .unexpectedAnswer: return cloudflareSaid(e.message)
            }
        }
        return String(localized: "Couldn't reach Cloudflare. Check your connection and try again.")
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
    public enum CloudflarePhase: Equatable {
        case idle
        case asking
        /// What applying would do, as read from Cloudflare.
        case preview(zoneId: String, diff: DnsDiff)
        case applying
        case done
        case failed(String)
    }

    public typealias RelayFetch = @Sendable () async -> (ipv4: [String], ipv6: [String])
    public typealias CloudflareFactory = @MainActor (_ token: String) -> CloudflareDns

    /// What the owner typed.
    public var input: String = ""
    public private(set) var apexMode: DnsApexMode = .relay
    public private(set) var plan: DnsPlan?
    public private(set) var problem: String?
    public private(set) var relay: (ipv4: [String], ipv6: [String])?
    /// The pasted Cloudflare token. Memory only.
    public var cloudflareToken: String = ""
    public private(set) var cloudflare: CloudflarePhase = .idle
    /// The app's main name, `<label>.<user>.<apex>`.
    public private(set) var appTarget: String

    private let fetchRelay: RelayFetch
    private let makeCloudflare: CloudflareFactory

    public init(appTarget: String, fetchRelay: RelayFetch? = nil, makeCloudflare: CloudflareFactory? = nil) {
        self.appTarget = appTarget
        self.fetchRelay = fetchRelay ?? { await CustomDomainWizard.liveRelayAddresses() }
        self.makeCloudflare = makeCloudflare ?? { CloudflareDns(token: $0) }
    }

    public var relayAvailable: Bool { (relay?.ipv4.count ?? 0) + (relay?.ipv6.count ?? 0) > 0 }
    /// The name the custom-domain order binds: `www.<domain>`.
    public var orderFqdn: String? { plan?.www }
    public var canPreview: Bool {
        guard plan != nil, !cloudflareToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        return cloudflare != .asking && cloudflare != .applying
    }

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
        cloudflare = .idle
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

    // MARK: Cloudflare

    /// Read the zone and its records, and show what applying would change.
    public func previewCloudflare() async {
        guard canPreview, let plan else { return }
        cloudflare = .asking
        do {
            let r = try await makeCloudflare(cloudflareToken).diffPlan(plan)
            cloudflare = .preview(zoneId: r.zone.id, diff: r.diff)
        } catch {
            cloudflare = .failed(CustomDomainCopy.cloudflareError(error))
        }
    }

    /// Apply exactly the diff the owner was shown: read again first, and if Cloudflare's records moved, show the
    /// new list instead of applying.
    public func applyCloudflare() async {
        guard let plan, case let .preview(zoneId, shown) = cloudflare, shown.conflict.isEmpty,
              !(shown.create.isEmpty && shown.update.isEmpty) else { return }
        let cf = makeCloudflare(cloudflareToken)
        cloudflare = .applying
        do {
            let fresh = try await cf.diffPlan(plan)
            guard fresh.zone.id == zoneId, fresh.diff == shown else {
                cloudflare = .preview(zoneId: fresh.zone.id, diff: fresh.diff)
                problem = CustomDomainCopy.changedSince
                return
            }
            try await cf.applyDiff(zoneId: zoneId, shown)
            forgetToken()
            cloudflare = .done
            problem = nil
        } catch {
            cloudflare = .failed(CustomDomainCopy.cloudflareError(error))
        }
    }

    /// Drop the token (the page went away, or the records are in).
    public func forgetToken() {
        cloudflareToken = ""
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
