import Foundation
import FlagshipCore

/// This credential's purpose sub-roots (pq-suites.md §26.3.1, §34.5; Q01 P15). A member phone holds only the
/// sub-roots its credential was delivered; an admin phone derives them from its SRK. Opened once per unlocked session
/// through `PhoneCredentialStore` and erased with it.
extension Keystore {
    /// The named sub-root (`SubRoots.visitorRoot`, ...), one prompt unless the session is unlocked. `SubRootError`
    /// `needs-approval` when this credential was not granted the permission.
    public static func subRoot(_ name: String, reason: String) async throws -> [UInt8] {
        #if DEBUG
        if let h = gymSubRoots() { return try SubRoots.require(h, name) }
        #endif
        return try await PhoneCredentialStore.shared.subRoots.subRoot(name, reason: reason)
    }

    /// The named sub-root if this unlocked session holds it, else nil. Never prompts.
    public static func subRootIfCached(_ name: String) -> [UInt8]? {
        #if DEBUG
        if let h = gymSubRoots() { return h[name] }
        #endif
        return PhoneCredentialStore.shared.subRoots.cached(name)
    }

    /// The UMK this session holds, for the account device key only (the gym's fixed root in the gym). Never prompts.
    public static func accountDeviceUMKIfCached() -> Data? {
        #if DEBUG
        if let seed = GymSeams.accountRootSeed { return seed }
        #endif
        return sessionUMKIfCached()
    }

    #if DEBUG
    /// The gym's fixed account root stands in for the SRK (and UMK), so every seam reaches the same sub-roots.
    public static func gymSubRoots() -> [String: [UInt8]]? {
        guard let seed = GymSeams.accountRootSeed else { return nil }
        return try? SubRoots.held(["srk": [UInt8](seed), "umk": [UInt8](seed)])
    }
    #endif
}

extension PhoneCredentialStore {
    /// The account's directory as this credential reads and writes it (display name, device labels, push token), or nil
    /// when this phone holds no credential. `reason` is the prompt if the session is not unlocked yet.
    public func directory(reason: String, client: AuthStateClient = AuthStateClient()) -> CredentialDirectory? {
        let profile = Keystore.activeProfileId
        guard let s = try? session() else { return nil }
        let requireProfile = {
            guard Keystore.activeProfileId == profile else { throw CredentialError("profile-changed") }
        }
        var dir = CredentialDirectory(session: s, client: client, signer: { [unowned self] in
            try requireProfile()
            let signer = try await self.signer(reason: reason)
            try requireProfile()
            return signer
        }, subRoot: { name in
            try requireProfile()
            let root = try await Keystore.subRoot(name, reason: reason)
            try requireProfile()
            return root
        })
        dir.rootSecret = { [unowned self] name in
            try requireProfile()
            guard let v = try await self.enrolSecrets(reason: reason)[name] else { throw SubRootError("needs-approval", need: "admin") }
            try requireProfile()
            return v
        }
        return dir
    }

    /// Whether the session's sub-roots are open (a read of them needs no prompt).
    public var subRootsOpen: Bool { subRoots.holds(SubRoots.directoryKey) != nil || enrolSecretsIfOpen() != nil }
}
