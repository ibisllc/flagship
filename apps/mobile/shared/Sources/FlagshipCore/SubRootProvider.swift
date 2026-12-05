import Foundation

/// This device's sub-roots for the unlocked app session (pq-suites.md §26.3.1, §34.5; Q01 P15). The stored enrolment
/// secrets are opened once (the credential's kemBackup seed needs the device unlock), reduced to the sub-roots and
/// wallet key (`SubRoots.held`: from the SRK on an admin phone, as delivered on a member device) and kept in memory
/// until `clear()` (lock, sign-out, wipe, profile switch). The UMK and SRK never stay here.
///
/// `cached` never prompts: background work reads it and waits when it is nil. `subRoot(_:reason:)` may prompt once.
public final class SubRootProvider: @unchecked Sendable {
    /// The delivered secrets without a prompt (nil while the session holds no unlocked credential).
    public typealias SilentOpener = () -> [String: [UInt8]]?
    /// The delivered secrets, prompting with `reason` when needed.
    public typealias Opener = (_ reason: String) async throws -> [String: [UInt8]]

    private let lock = NSLock()
    private var held: [String: [UInt8]]?
    private let openSilently: SilentOpener
    private let open: Opener

    public init(openSilently: @escaping SilentOpener, open: @escaping Opener) {
        self.openSilently = openSilently
        self.open = open
    }

    private func keep(_ delivered: [String: [UInt8]]) throws -> [String: [UInt8]] {
        let h = try SubRoots.held(delivered)
        lock.lock(); defer { lock.unlock() }
        held = h
        return h
    }

    private var current: [String: [UInt8]]? {
        lock.lock(); defer { lock.unlock() }
        return held
    }

    /// The named sub-root if this session already holds it (or can open it with no prompt), else nil.
    public func cached(_ name: String) -> [UInt8]? {
        if let h = current { return h[name] }
        guard let d = openSilently(), let h = try? keep(d) else { return nil }
        return h[name]
    }

    /// Whether this device holds `name` at all, as far as the open session knows (nil: not opened yet).
    public func holds(_ name: String) -> Bool? { current.map { $0[name] != nil } }

    /// The named sub-root, opening the session's secrets with one prompt if needed; `SubRootError` `needs-approval`
    /// naming the permission when this credential was not granted it.
    public func subRoot(_ name: String, reason: String) async throws -> [UInt8] {
        if let h = current { return try SubRoots.require(h, name) }
        if let d = openSilently() { return try SubRoots.require(try keep(d), name) }
        return try SubRoots.require(try keep(try await open(reason)), name)
    }

    /// Erases the held sub-roots.
    public func clear() {
        lock.lock(); defer { lock.unlock() }
        held = nil
    }
}
