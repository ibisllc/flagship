import Foundation

/// Commit-hash checks for the "Update this server" flow (docs/server-update-mechanism.md). The order itself is a
/// `server.update` command v1 (`BoxCommand.swift`; `UpdateServerViewModel`, Q01 P31).
public enum ServerUpdateFlow {
    /// A full lowercase git commit SHA — the only commit form this phase
    /// accepts (the maintainer-endorsement check is box-side).
    public static func isValidCommit(_ s: String) -> Bool {
        s.count == 40 && s.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
    }
}
