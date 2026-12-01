import Foundation
import Observation
import FlagshipAPI
import FlagshipCore

/// Restore from backup → "From my other servers" (cluster backup) and "From Flagship Vault"
/// (docs/plans-and-backup-offer.md §10.3-§10.4): find the copies, fetch the one picked into a file on this phone, then
/// the ordinary import takes it (a vault copy is padded; the import trims it to the size its metadata names).
/// MIRRORS the webapp's openRestoreFromCopies and Android's RestoreCopiesViewModel.
@Observable
@MainActor
public final class RestoreCopiesModel {
    public struct Copy: Identifiable, Equatable {
        public let id: String
        /// The server the copy is of (nil: a vault slot of a server no longer on this account).
        public let server: String?
        /// Cluster: the server keeping it.
        public let holder: String?
        public let createdAt: Int64
        public let bytes: Int64
        let vaultSlot: String?
        let vaultObject: String?
        let source: String?
        let archiveId: String?
    }

    public let vault: Bool
    public private(set) var copies: [Copy]?
    public private(set) var error: String?
    /// The copy being fetched, and how far (0...1).
    public private(set) var fetching: (id: String, fraction: Double)?

    private let servers: () async -> [String]
    private let clients: PodScreensClientFactory
    private let service: VaultService?
    private let umk: () async throws -> [UInt8]
    private let fetchURL: @Sendable (URL, URL, @escaping @Sendable (Int64) -> Void) async throws -> Void
    private let directory: URL

    public init(vault: Bool, servers: @escaping () async -> [String], clients: PodScreensClientFactory, service: VaultService?,
                umk: @escaping () async throws -> [UInt8],
                fetchURL: (@Sendable (URL, URL, @escaping @Sendable (Int64) -> Void) async throws -> Void)? = nil,
                directory: URL = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("restore-copies", isDirectory: true)) {
        self.vault = vault
        self.servers = servers
        self.clients = clients
        self.service = service
        self.umk = umk
        self.fetchURL = fetchURL ?? { url, into, progress in
            let (tmp, res) = try await URLSession.shared.download(from: url)
            guard (res as? HTTPURLResponse)?.statusCode == 200 else { throw VaultError("download-failed") }
            try? FileManager.default.removeItem(at: into)
            try FileManager.default.moveItem(at: tmp, to: into)
            progress((try? FileManager.default.attributesOfItem(atPath: into.path)[.size] as? Int64) ?? 0)
        }
        self.directory = directory
    }

    public func load() async {
        error = nil
        do {
            copies = vault ? try await vaultCopies() : await clusterCopies()
        } catch let e as VaultError {
            copies = []
            error = VaultText.error(e.code)
        } catch {
            copies = []
            self.error = String(localized: "The copies couldn't be listed. Try again later.")
        }
    }

    private func clusterCopies() async -> [Copy] {
        var out: [Copy] = []
        for fqdn in await servers() {
            let c = await clients.client(forFqdn: fqdn)
            // A server that doesn't answer keeps its copies for later.
            guard let held = try? await c.clusterHeld() else { continue }
            for h in held.copies {
                out.append(Copy(id: "\(fqdn)/\(h.source)/\(h.archiveId)", server: h.source, holder: fqdn, createdAt: h.createdAt, bytes: h.bytes,
                                vaultSlot: nil, vaultObject: nil, source: h.source, archiveId: h.archiveId))
            }
        }
        return out.sorted { $0.createdAt > $1.createdAt }
    }

    private func vaultCopies() async throws -> [Copy] {
        guard let service else { throw VaultError("vault-off") }
        let list = try await service.list(umk: try await umk(), servers: await servers())
        return list.map { c in
            Copy(id: "\(c.slot)/\(c.object)", server: c.server, holder: nil, createdAt: c.createdAt, bytes: c.bytes,
                 vaultSlot: c.slot, vaultObject: c.object, source: nil, archiveId: nil)
        }
    }

    /// Fetch `c` into a file and return it (nil after a failure, with `error` set).
    public func fetch(_ c: Copy) async -> URL? {
        guard fetching == nil else { return nil }
        error = nil
        fetching = (c.id, 0)
        defer { fetching = nil }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let name = c.id.replacingOccurrences(of: "[^A-Za-z0-9.-]", with: "_", options: .regularExpression)
        let target = directory.appendingPathComponent("copy-\(name).flagship")
        let total = max(1, c.bytes)
        do {
            if let slot = c.vaultSlot, let object = c.vaultObject {
                guard let service else { throw VaultError("vault-off") }
                let (url, _) = try await service.download(umk: try await umk(), slot: slot, object: object)
                try await fetchURL(url, target) { n in Task { @MainActor [weak self] in self?.fetching = (c.id, Double(n) / Double(total)) } }
            } else if let holder = c.holder, let source = c.source, let archiveId = c.archiveId {
                let client = await clients.client(forFqdn: holder)
                FileManager.default.createFile(atPath: target.path, contents: nil)
                let fh = try FileHandle(forWritingTo: target)
                defer { try? fh.close() }
                var offset: Int64 = 0
                while offset < c.bytes {
                    let chunk = try await client.clusterHeldChunk(source: source, archiveId: archiveId, offset: offset)
                    if chunk.isEmpty { break }
                    try fh.write(contentsOf: chunk)
                    offset += Int64(chunk.count)
                    fetching = (c.id, Double(offset) / Double(total))
                }
            }
            return target
        } catch let e as VaultError {
            try? FileManager.default.removeItem(at: target)
            error = VaultText.error(e.code)
        } catch {
            try? FileManager.default.removeItem(at: target)
            self.error = String(localized: "The copy couldn't be fetched. Try again.")
        }
        return nil
    }

    /// "home, kept on home2" / "home" / "A server no longer on this account".
    public func label(_ c: Copy) -> String {
        func short(_ s: String) -> String { String(s.split(separator: ".").first ?? Substring(s)) }
        guard let server = c.server else { return String(localized: "A server no longer on this account") }
        guard let holder = c.holder else { return short(server) }
        return String(localized: "\(short(server)), kept on \(short(holder))")
    }
}
