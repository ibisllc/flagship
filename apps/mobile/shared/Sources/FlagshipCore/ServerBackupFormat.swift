import Foundation
import CryptoKit
import Security
import FlagshipAPI

/// A server backup as this phone reads it (docs/server-backup-and-clone.md): passcodes, the body and the one `.flagship`
/// file of packages/protocol/src/serverBackup.ts, opened with the v3 format (`ServerBackupV3`). The box makes backups
/// and their keys; this device only opens them, with its account key, its own credential or the passcode (Argon2id,
/// which lives in the iOS package: `ServerBackupPasscode`).
public enum ServerBackupFormat {
    public static let magic = "flagship-backup"
    public static let dataMagic = ServerBackupV3.dataMagic
    public static let backupExtension = "flagship-backup"
    public static let dataExtension = "flagship-data"
    public static let backupFileMaxBytes = 256 * 1024
    public static let passcodeAlphabet = Array("abcdefghijkmnpqrstuvwxyz23456789")
    /// The keyfile's Argon2id cost (memory KiB, passes, lanes).
    public static let defaultArgon = (m: 65536, t: 3, p: 4)

    public enum FormatError: Error, Equatable, LocalizedError {
        case notABackup
        case newerVersion
        case olderVersion
        case damaged
        case changed
        case wrongPasscode
        case noPasscode
        public var errorDescription: String? {
            switch self {
            case .notABackup: return "That isn't a Flagship backup file."
            case .newerVersion: return "This backup is from a newer version of Flagship. Update the app and try again."
            case .olderVersion: return "This backup is from an older version of Flagship and can't be restored."
            case .damaged: return "This backup file is damaged."
            case .changed: return "This backup file was changed or is damaged."
            case .wrongPasscode: return "That passcode doesn't open this backup."
            case .noPasscode: return "This backup has no passcode: open it on a device of the account that made it."
            }
        }
    }

    // MARK: - Types

    public struct ServerSettings: Equatable, Sendable {
        public let name: String
        public let domain: String
        /// `auto` | `approve`
        public let bootUnlockMode: String
        /// `luks` | `none`
        public let diskEncryption: String
    }

    public struct App: Equatable, Sendable {
        public let serviceId: String
        public let name: String
        public let reason: String?
    }

    public struct DataInfo: Equatable, Sendable {
        public let fileName: String
        public let bytes: Int64
        public let sha256: String
        public let frameBytes: Int
    }

    public struct Body: Equatable, Sendable {
        public let createdAt: Int64
        public let server: ServerSettings
        public let apps: [App]
        public let left: [App]
        public let data: DataInfo
    }

    /// What this device can open a backup with: its account keys (current, then retired) and its own credential.
    public struct AccountKeys: Sendable {
        public var umks: [[UInt8]]
        public var credId: String?
        public var kemBackupSeed: [UInt8]?
        /// This account's id, when this device knows it: a backup of another account is refused.
        public var accountId: String?
        public init(umks: [[UInt8]], credId: String? = nil, kemBackupSeed: [UInt8]? = nil, accountId: String? = nil) {
            self.umks = umks; self.credId = credId; self.kemBackupSeed = kemBackupSeed; self.accountId = accountId
        }
    }

    // MARK: - Passcodes

    public static func normalizePasscode(_ p: String) -> String {
        p.precomposedStringWithCanonicalMapping.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Why a passcode the user chose is too weak, or nil.
    public static func passcodeProblem(_ passcode: String) -> String? {
        let p = normalizePasscode(passcode)
        let len = p.unicodeScalars.count
        if len >= 20 { return nil }
        if len < 12 { return String(localized: "Use at least 12 characters (or 20 if it's all one kind, like words).") }
        var kinds = 0
        if p.unicodeScalars.contains(where: { ("a"..."z").contains($0) }) { kinds += 1 }
        if p.unicodeScalars.contains(where: { ("A"..."Z").contains($0) }) { kinds += 1 }
        if p.unicodeScalars.contains(where: { ("0"..."9").contains($0) }) { kinds += 1 }
        if p.unicodeScalars.contains(where: { !(("a"..."z").contains($0) || ("A"..."Z").contains($0) || ("0"..."9").contains($0)) }) { kinds += 1 }
        return kinds >= 3 ? nil : String(localized: "Mix at least three of: lowercase, uppercase, digits, symbols (or use 20 characters).")
    }

    /// A suggested passcode: five groups of four, 100 bits.
    public static func generatePasscode(rng: (Int) -> Data = randomBytes) -> String {
        (0..<5).map { _ in String(rng(4).map { passcodeAlphabet[Int($0 & 31)] }) }.joined(separator: "-")
    }

    public static func randomBytes(_ n: Int) -> Data {
        var b = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
        return Data(b)
    }

    // MARK: - The backup file

    static func isHex(_ s: String, length: Int? = nil) -> Bool {
        if let length, s.count != length { return false }
        return !s.isEmpty && s.count % 2 == 0 && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }

    static func int(_ v: Any?) -> Int64? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d == d.rounded(), abs(d) <= 9_007_199_254_740_991 else { return nil }
        return n.int64Value
    }

    /// The outer layer of a backup file. Throws a readable `FormatError`.
    public static func parse(_ data: Data) throws -> ServerBackupV3.File {
        do {
            return try ServerBackupV3.parse(data)
        } catch let e as ServerBackupV3.Failure {
            switch e.code {
            case "unsupported-version":
                let v = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]).flatMap { int($0["v"]) }
                throw (v.map { $0 < Int64(ServerBackupV3.formatVersion) } ?? false) ? FormatError.olderVersion : FormatError.newerVersion
            case "damaged": throw FormatError.damaged
            default: throw FormatError.notABackup
            }
        }
    }

    public static func parseBody(_ data: Data) -> Body? {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let createdAt = int(o["createdAt"]),
              let s = o["server"] as? [String: Any], let name = s["name"] as? String, let domain = s["domain"] as? String,
              let unlock = s["bootUnlockMode"] as? String, ["auto", "approve"].contains(unlock),
              let disk = s["diskEncryption"] as? String, ["luks", "none"].contains(disk),
              let d = o["data"] as? [String: Any], let fileName = d["fileName"] as? String,
              let sha = d["sha256"] as? String, isHex(sha, length: 64),
              let bytes = int(d["bytes"]), bytes >= Int64(dataMagic.utf8.count),
              let frame = int(d["frameBytes"]), (1024...16 * 1024 * 1024).contains(frame),
              let rawApps = o["apps"] as? [[String: Any]]
        else { return nil }
        let apps = rawApps.compactMap { a -> App? in
            guard let id = a["serviceId"] as? String, let n = a["name"] as? String else { return nil }
            return App(serviceId: id, name: n, reason: nil)
        }
        guard apps.count == rawApps.count else { return nil }
        let rawLeft = o["left"] as? [[String: Any]] ?? []
        let left = rawLeft.compactMap { a -> App? in
            guard let id = a["serviceId"] as? String, let n = a["name"] as? String, let r = a["reason"] as? String else { return nil }
            return App(serviceId: id, name: n, reason: r)
        }
        guard left.count == rawLeft.count else { return nil }
        return Body(
            createdAt: createdAt,
            server: ServerSettings(name: name, domain: domain, bootUnlockMode: unlock, diskEncryption: disk),
            apps: apps,
            left: left,
            data: DataInfo(fileName: fileName, bytes: bytes, sha256: sha, frameBytes: Int(frame))
        )
    }

    /// Open with this account's key (and the retired ones), else this device's own credential wrap; nil when none opens
    /// it (it isn't this account's backup, or this device was not granted it).
    public static func openWithAccountKeys(_ f: ServerBackupV3.File, keys: AccountKeys) throws -> ServerBackupV3.Opened? {
        if let id = keys.accountId, id != f.accountId { return nil }
        for umk in keys.umks {
            if let o = try? ServerBackupV3.openWithUmk(f, umk: umk, accountId: f.accountId) { return o }
        }
        if let cred = keys.credId, let seed = keys.kemBackupSeed,
           let o = try? ServerBackupV3.openWithCredential(f, credId: cred, kemBackupSeed: seed, accountId: f.accountId) { return o }
        return nil
    }

    /// How opening with this account's key went: the passcode step says why it is asked.
    public enum AccountOpen: Sendable {
        case opened(ServerBackupV3.Opened)
        /// The backup has no account or device wrap.
        case noAccountSlot
        /// This account's key doesn't open it.
        case notThisAccount
        /// The account key couldn't be read (the prompt failed or was cancelled, e.g. right after the app locked).
        case keyUnavailable
    }

    /// Open with the account's keys, asking `accountKeys` again once if it fails: right after the app lock the first
    /// prompt can fail although the backup is this account's.
    public static func openWithAccountSlot(_ f: ServerBackupV3.File, accountKeys: () async throws -> AccountKeys,
                                           retryDelayNs: UInt64 = 400_000_000) async throws -> AccountOpen {
        guard f.slots.contains(where: { $0.kind != "passcode" }) else { return .noAccountSlot }
        for attempt in 0..<2 {
            if attempt > 0 { try await Task.sleep(nanoseconds: retryDelayNs) }
            guard let keys = try? await accountKeys() else { continue }
            if let o = try? openWithAccountKeys(f, keys: keys) { return .opened(o) }
            return .notThisAccount
        }
        return .keyUnavailable
    }

    /// Open with the passcode slot's key (Argon2id of the passcode under `file.passcodeSlot.kdf`).
    public static func openWithPasscode(_ f: ServerBackupV3.File, kek: (ServerBackupKdf) throws -> [UInt8]) throws -> ServerBackupV3.Opened {
        do {
            let o = try ServerBackupV3.openWithPasscode(f, kek: kek)
            return o
        } catch let e as ServerBackupV3.Failure {
            throw e.code == "no-wrap" ? FormatError.noPasscode : FormatError.wrongPasscode
        }
    }

    // MARK: - Picked files

    public enum PickedKind: Equatable, Sendable { case backup, data }

    /// Which of the two files `head` (the first bytes of a picked file) is.
    public static func classify(head: Data, size: Int64) -> PickedKind? {
        if head.starts(with: Data(dataMagic.utf8)) { return .data }
        if head.first == UInt8(ascii: "{"), size <= Int64(backupFileMaxBytes) { return .backup }
        return nil
    }

    public enum DataCheckError: Error, Equatable, LocalizedError {
        case wrongSize(expected: String)
        case notData
        case mismatch
        case unreadable
        public var errorDescription: String? {
            switch self {
            case .wrongSize(let name): return "That data file isn't this backup's (it should be \(name))."
            case .notData: return "That isn't a Flagship backup's data file."
            case .mismatch: return "The data file doesn't match the backup file: it was changed or is damaged."
            case .unreadable: return "The data file can't be read any more (was its drive removed?)."
            }
        }
    }

    /// Check the data file against the backup file without holding it: its
    /// size, its first line and its SHA-256, read in slices.
    public static func checkDataFile(
        _ url: URL,
        against info: DataInfo,
        sliceBytes: Int = 8 * 1024 * 1024,
        progress: (Int64) async -> Void = { _ in }
    ) async throws {
        let size = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.int64Value ?? -1
        guard size == info.bytes else { throw DataCheckError.wrongSize(expected: info.fileName) }
        guard let fh = try? FileHandle(forReadingFrom: url) else { throw DataCheckError.unreadable }
        defer { try? fh.close() }
        var h = SHA256()
        var read: Int64 = 0
        while read < size {
            try Task.checkCancellation()
            guard let part = try? fh.read(upToCount: sliceBytes), !part.isEmpty else { throw DataCheckError.unreadable }
            if read == 0, !part.starts(with: Data(dataMagic.utf8)) { throw DataCheckError.notData }
            h.update(data: part)
            read += Int64(part.count)
            await progress(read)
        }
        guard HexUtil.encode(Data(h.finalize())) == info.sha256 else { throw DataCheckError.mismatch }
    }
}

extension ServerBackupKdf {
    public var isValid: Bool {
        algo == "argon2id" && (1...16).contains(p) && (1...16).contains(t) && (8...1_048_576).contains(m) && m >= 8 * p
            && ServerBackupFormat.isHex(saltHex, length: 32)
    }
}
