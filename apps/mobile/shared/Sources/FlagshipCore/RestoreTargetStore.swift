import Foundation

/// Which server this phone made for which backup (archive id → server name). A new server is told to wait for its
/// backup only once it has joined the account, so the phone remembers the pairing until the restore is done
/// (docs/server-backup-and-clone.md).
public struct RestoreTargetStore: @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "flagship.restore-targets"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    public func all() -> [String: String] { defaults.dictionary(forKey: key) as? [String: String] ?? [:] }

    public func remember(archiveId: String, fqdn: String?) {
        var m = all()
        if let fqdn { m[archiveId] = fqdn.lowercased() } else { m[archiveId] = nil }
        defaults.set(m, forKey: key)
    }

    /// The remembered targets that are still servers of this account.
    public func targets(among fqdns: [String]) -> [String: String] {
        let live = Set(fqdns.map { $0.lowercased() })
        return all().filter { live.contains($0.value) }
    }
}
