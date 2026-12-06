import Foundation
import FlagshipAPI
import FlagshipCore

/// What the leases this phone deposited were made for (the head and share generation), kept so it deposits again only
/// when they move or little time is left.
public final class DefaultsLeaseMarks: BootUnlockV3Flow.LeaseMarks, @unchecked Sendable {
    private let defaults: UserDefaults
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    private func key(_ serverId: String) -> String { "flagship.lease-v4.\(serverId)" }

    public func get(_ serverId: String) -> BootUnlockV3Flow.LeaseMark? {
        guard let v = defaults.string(forKey: key(serverId))?.split(separator: ":").map(String.init), v.count == 3,
              let a = Int64(v[0]), let g = Int64(v[1]), let e = Int64(v[2]) else { return nil }
        return .init(authVersion: a, shareGen: g, expiresAt: e)
    }

    public func put(_ serverId: String, _ mark: BootUnlockV3Flow.LeaseMark) {
        defaults.set("\(mark.authVersion):\(mark.shareGen):\(mark.expiresAt)", forKey: key(serverId))
    }
}

public extension BootUnlockV3Flow {
    /// The start-up approval of this phone's own credential (Q01 P19): its chain, its signer, its unlock wrap, its lease marks.
    static func phone(mailbox: any SecretMailboxClient, client: AuthStateClient = AuthStateClient(), store: PhoneCredentialStore = .shared) -> BootUnlockV3Flow {
        BootUnlockV3Flow(
            mailbox: mailbox,
            session: { try store.session() },
            signer: { reason in try await store.signer(reason: reason) },
            unlockSeed: { reason in try await store.kemUnlockSeed(reason: reason) },
            client: client,
            persist: { chain in try? store.saveChain(chain) },
            marks: DefaultsLeaseMarks(),
            isOpen: { store.isOpen() })
    }
}
