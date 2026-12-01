import Foundation

/// One read of `GET /api/recovery/by-username/<u>` per session. Home asks when it appears and again when
/// a server comes online; a recovery or a re-escrow then reuses the answer instead of asking `.com` again.
/// `.com` meters that read, so asking once matters on a shared network. A record this device writes,
/// signing out and switching profiles forget it.
public final class RecoveryStatusCache: @unchecked Sendable {
    public static let shared = RecoveryStatusCache()

    private let lock = NSLock()
    private var inFlight: [String: Task<RecoveryRecordState?, Error>] = [:]
    private var values: [String: RecoveryRecordState?] = [:]

    public init() {}

    /// The record's state (nil = no cloud recovery), read at most once per session. Calls made while
    /// a read is under way share it; a failed read is not kept.
    public func state(username: String, client: any FlagshipServerClient) async throws -> RecoveryRecordState? {
        let key = username.lowercased()
        let (cached, task): (RecoveryRecordState??, Task<RecoveryRecordState?, Error>?) = lock.withLock {
            if let v = values[key] { return (v, nil) }
            if let t = inFlight[key] { return (nil, t) }
            let t = Task { try await client.recoveryRecordState(username: username) }
            inFlight[key] = t
            return (nil, t)
        }
        if let cached { return cached }
        guard let task else { return nil }
        do {
            let v = try await task.value
            lock.withLock {
                if inFlight[key] == task {
                    inFlight[key] = nil
                    values[key] = .some(v)
                }
            }
            return v
        } catch {
            lock.withLock { if inFlight[key] == task { inFlight[key] = nil } }
            throw error
        }
    }

    /// The state already read this session, if a record was found.
    public func known(username: String) -> RecoveryRecordState? {
        lock.withLock { values[username.lowercased()] ?? nil }
    }

    public func invalidate(username: String) {
        let key = username.lowercased()
        lock.withLock {
            values[key] = nil
            inFlight[key] = nil
        }
    }

    public func clear() {
        lock.withLock {
            values.removeAll()
            inFlight.removeAll()
        }
    }
}
