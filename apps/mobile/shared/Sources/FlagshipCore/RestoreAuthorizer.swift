import Foundation
import FlagshipAPI

/// Lets a box restore one backup (pq-suites.md §31.4, §31.8): the content key sealed to that box's receive key, and the
/// `server.restore` command naming that exact envelope. Returns the envelope, handed over at commit.
public protocol RestoreAuthorizing: Sendable {
    func authorize(serverDomain: String, backup: ServerBackupV3.Opened, into: RestoreInto) async throws -> String
}

public enum RestoreInto: String, Sendable {
    case newServer = "new-server"
    case runningServer = "running-server"
}

public struct LiveRestoreAuthorizer: RestoreAuthorizing {
    private let commander: any BoxCommanding
    /// This phone's (accountId, credId); nil when it holds no credential.
    private let me: @Sendable () -> (accountId: String, credId: String)?
    /// The box's receive key, verified under the STK the account's head lists for it.
    private let boxKemPub: @Sendable (_ serverDomain: String, _ stkEdHex: String) async throws -> [UInt8]
    private let now: @Sendable () -> Int64

    public init(commander: any BoxCommanding,
                me: @escaping @Sendable () -> (accountId: String, credId: String)?,
                boxKemPub: @escaping @Sendable (String, String) async throws -> [UInt8],
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.commander = commander; self.me = me; self.boxKemPub = boxKemPub; self.now = now
    }

    public func authorize(serverDomain: String, backup: ServerBackupV3.Opened, into: RestoreInto) async throws -> String {
        let domain = serverDomain.lowercased()
        let reason = String(localized: "Restore a backup on \(String(domain.prefix { $0 != "." }))")
        guard let me = me() else { throw BoxCommandRefusal(code: "no-credential") }
        guard let box = await commander.lookUp(domain: domain, reason: reason) else { throw BoxCommandRefusal(code: "not-in-account") }
        let data = backup.body.data
        let envelope = try ServerBackupV3.sealRestoreEnvelope(
            ServerBackupV3.RestoreBinding(accountId: me.accountId, destinationServerId: box.serverId, archiveId: backup.file.archiveId,
                                          archiveDigest: data.sha256),
            boxKemPub: try await boxKemPub(domain, box.stkEd), senderId: me.credId, contentKey: backup.contentKey, issuedAt: now())
        _ = try await commander.send(BoxCommandRequest(
            op: "server.restore", serverDomain: domain,
            payload: ["archiveId": .string(backup.file.archiveId), "archiveDigest": .string(data.sha256), "bytes": .int(data.bytes),
                      "keyEnvelopeDigest": .string(try ServerBackupV3.restoreEnvelopeDigest(envelope)), "into": .string(into.rawValue)],
            delivery: .box, reason: reason))
        return envelope
    }
}

#if DEBUG
/// The mock gym's: records the request and answers a fixed envelope, refusing like the box when told to.
public final class MockRestoreAuthorizer: RestoreAuthorizing, @unchecked Sendable {
    public struct Call: Equatable, Sendable {
        public let serverDomain: String, archiveId: String, into: RestoreInto
        public init(serverDomain: String, archiveId: String, into: RestoreInto) { self.serverDomain = serverDomain; self.archiveId = archiveId; self.into = into }
    }
    private let lock = NSLock()
    private var _calls: [Call] = []
    private var _refusals: [Error] = []
    public var calls: [Call] { lock.withLock { _calls } }
    public func refuse(with e: Error) { lock.withLock { _refusals.append(e) } }
    public init() {}
    public func authorize(serverDomain: String, backup: ServerBackupV3.Opened, into: RestoreInto) async throws -> String {
        if let e = lock.withLock({ _refusals.isEmpty ? nil : _refusals.removeFirst() }) { throw e }
        lock.withLock { _calls.append(Call(serverDomain: serverDomain.lowercased(), archiveId: backup.file.archiveId, into: into)) }
        MockOrderSigners.shared.recordCommand(op: "server.restore")
        return "ee" + backup.file.archiveId
    }
}
#endif
