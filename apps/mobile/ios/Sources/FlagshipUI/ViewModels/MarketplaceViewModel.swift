import Foundation
import Observation
import CryptoKit
import Flagship
import FlagshipAPI
import FlagshipCore

@Observable
@MainActor
public final class MarketplaceViewModel {
    public private(set) var state: LoadingState<[MarketplaceListing]> = .idle
    public var searchQuery: String = ""

    private let client: any ScreensClient
    /// Signing seam — production derives the OWNER IRK from the Keystore
    /// (biometric on every install). Tests inject a fixed key so the recorded
    /// signature is verifiable. Mirror of FrontPageViewModel.signer + Android
    /// MarketplaceViewModel.signer.
    private let signer: @MainActor (String) async throws -> Curve25519.Signing.PrivateKey
    private let now: () -> Int64

    public init(
        client: any ScreensClient,
        signer: (@MainActor (String) async throws -> Curve25519.Signing.PrivateKey)? = nil,
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.client = client
        self.now = now
        self.signer = signer ?? { reason in try await Keystore.deriveIRK(reason: reason) }
    }

    public var filtered: [MarketplaceListing] {
        guard let listings = state.value else { return [] }
        if searchQuery.isEmpty { return listings }
        let q = searchQuery.lowercased()
        return listings.filter {
            $0.title.lowercased().contains(q)
                || $0.summary.lowercased().contains(q)
                || $0.creator.lowercased().contains(q)
        }
    }

    public func load() async {
        state = .loading
        do {
            let resp = try await client.marketplaceBrowse()
            state = .loaded(resp.listings)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    // MARK: - Install (docs/marketplace.md; parity with Android and the webapp's installFromMarketplace)

    public enum InstallState: Equatable, Sendable {
        case idle
        case installing
        case succeeded(serviceId: String)
        /// The listing failed its scan (or `.com` blocks it): servers refuse it, nothing was sent.
        case blockedByScan
        case failed(String)
    }

    public private(set) var installState: InstallState = .idle
    public func resetInstall() { installState = .idle }

    /// Sign the owner's order for the bundle `listing` names and send it to the server at `serverId`, which downloads
    /// that exact bundle, checks it and builds it as the owner's own app.
    public func install(listing: MarketplaceListing, serverId: String) async {
        if listing.installBlocked {
            installState = .blockedByScan
            return
        }
        guard let bundle = listing.bundleSha256, bundle.count == 64 else {
            installState = .failed(String(localized: "This listing has no code to install."))
            return
        }
        installState = .installing
        let order = MarketplaceInstallOrder(
            serverId: serverId,
            creator: listing.creator,
            slug: listing.slug,
            bundleSha256Hex: bundle,
            issuedAt: now()
        )
        let key: Curve25519.Signing.PrivateKey
        do {
            key = try await signer(String(localized: "Install \(listing.creator)/\(listing.slug)"))
        } catch {
            installState = .failed(String(localized: "Couldn't access your account key: \(error.localizedDescription)"))
            return
        }
        let signature: Data
        do {
            signature = try key.signature(for: marketplaceInstallCanonicalBytes(order))
        } catch {
            installState = .failed(String(localized: "Couldn't sign the install order: \(error.localizedDescription)"))
            return
        }
        do {
            let resp = try await client.installFromMarketplace(
                MarketplaceInstallEnvelope(request: order, signature: HexUtil.encode(signature))
            )
            installState = .succeeded(serviceId: resp.serviceId)
        } catch let e as ScreensClientError {
            installState = .failed(boxSentence(e) ?? e.errorDescription ?? String(localized: "That install didn't take. Try again in a moment."))
        } catch {
            installState = .failed(String(localized: "Couldn't reach the box."))
        }
    }

    /// The server's own sentence from an error body (`{"error": "..."}`), when it sent one.
    private func boxSentence(_ e: ScreensClientError) -> String? {
        guard case .http(_, let message) = e,
              let data = message.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let sentence = obj["error"] as? String, !sentence.isEmpty else { return nil }
        return sentence
    }

    // MARK: - Report

    public enum ReportState: Equatable, Sendable { case idle, sending, sent, failed }
    public private(set) var reportState: ReportState = .idle

    public func report(creator: String, slug: String, reason: String) async {
        guard marketplaceReportReasons.contains(reason) else { return }
        reportState = .sending
        do {
            try await client.reportMarketplaceListing(creator: creator, slug: slug, reason: reason)
            reportState = .sent
        } catch {
            reportState = .failed
        }
    }
}
