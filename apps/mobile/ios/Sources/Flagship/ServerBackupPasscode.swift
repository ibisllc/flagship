import Foundation
import FlagshipAPI
import FlagshipCore
import FlagshipArgon2

/// The passcode side of a server backup (docs/server-backup-and-clone.md):
/// the key of a backup file's passcode slot is Argon2id v1.3 of the passcode
/// (NFC, surrounding spaces dropped) under the slot's salt and cost. Pinned by
/// packages/protocol/test-vectors/server-backup/vectors.json.
public enum ServerBackupPasscode {
    /// Argon2id of the normalized passcode. Slow on purpose (about a second at
    /// the default cost): call it off the main actor.
    public static func kek(passcode: String, kdf: ServerBackupKdf) throws -> Data {
        guard kdf.isValid, let salt = HexUtil.decode(kdf.saltHex) else { throw ServerBackupFormat.FormatError.damaged }
        let digest = try Argon2.hash(
            password: Data(ServerBackupFormat.normalizePasscode(passcode).utf8),
            salt: salt,
            iterations: UInt32(kdf.t),
            memory: UInt32(kdf.m),
            threads: UInt32(kdf.p),
            length: 32,
            type: .id,
            version: .v13
        )
        return digest.rawData
    }

    /// Open a backup file with its passcode (off the main actor).
    public static func open(_ file: ServerBackupV3.File, passcode: String) async throws -> ServerBackupV3.Opened {
        try await Task.detached(priority: .userInitiated) {
            try ServerBackupFormat.openWithPasscode(file) { kdf in
                try [UInt8](Self.kek(passcode: passcode, kdf: kdf))
            }
        }.value
    }
}
