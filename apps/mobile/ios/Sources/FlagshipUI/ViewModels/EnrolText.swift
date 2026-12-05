import Foundation
import FlagshipCore

/// The words Join and Add a device show for QR pipe v3 and enrolment v3 (Q01 P07): one plain line per permission
/// (pq-suites.md §28.4, §34.5; the same lines as the recovery window), the device kind and custody, and a sentence per
/// refusal.
enum EnrolText {
    static func permission(_ p: String) -> String {
        switch p {
        case "admin": return String(localized: "Add and remove devices, and change who can do what")
        case "order:apps": return String(localized: "Install, change and remove apps")
        case "order:lifecycle": return String(localized: "Update, restart, move and delete servers")
        case "order:members": return String(localized: "Invite people to apps as members")
        case "order:debug": return String(localized: "Turn on debug access to a server")
        case "restore-unlock": return String(localized: "Unlock a server's disk after a restore")
        case "unlock:*": return String(localized: "Start your servers after a restart")
        case "use:apps": return String(localized: "Sign in to your apps as you")
        case "use:directory": return String(localized: "See your devices' names")
        case "use:household": return String(localized: "Use your household's shared key")
        case "use:calls": return String(localized: "Make and receive voi.ci calls and messages")
        case "use:vault": return String(localized: "Open your Vault")
        case "wallet": return String(localized: "Spend from your voucher wallet")
        default:
            if p.hasPrefix("unlock:") { return String(localized: "Start one of your servers after a restart") }
            if p.hasPrefix("lease:") { return String(localized: "Let one of your servers start on its own") }
            if p.hasPrefix("backup-open:") { return String(localized: "Open your server backups") }
            if p.hasPrefix("restore-to:") { return String(localized: "Restore a backup onto a server") }
            return p
        }
    }

    static func kind(_ k: String) -> String {
        switch k {
        case "phone": return String(localized: "Phone or tablet")
        case "browser": return String(localized: "Browser")
        case "watch": return String(localized: "Watch")
        case "key-surface": return String(localized: "Recovery window")
        default: return k
        }
    }

    static func custody(_ c: String) -> String {
        switch c {
        case "hardware": return String(localized: "Keys held in this device's secure hardware")
        case "hardware-wrapped": return String(localized: "Keys protected by this device's secure hardware")
        default: return String(localized: "Keys held in software")
        }
    }

    /// The sentence for a failed Join or Add a device.
    static func refusal(_ error: Error) -> String {
        let code: String
        switch error {
        case let e as QrPipeError: code = e.code
        case let e as EnrolError: code = e.code
        case let e as CredentialSessionError: code = e.code
        case let e as AuthStateClient.Refused: code = e.code
        case let e as CredentialError: code = e.code
        default: return HumanError.humanize(error)
        }
        switch code {
        case "session-closed":
            return String(localized: "The other device ended the pairing, or the connection dropped. Show a new code to try again.")
        case "expired":
            return String(localized: "The code expired. Show a new code to try again.")
        case "qr-commit-mismatch", "decrypt-failed", "bad-public-key", "pop-bad-signature", "kem-confirm-failed", "replayed":
            return String(localized: "This pairing didn't check out, so it was stopped. Don't continue; show a new code.")
        case "enrol-mismatch", "receipt-bad", "auth-state-chain", "auth-state-fork", "auth-state-rollback", "auth-state-unknown", "signer-unknown":
            return String(localized: "The account's records didn't verify, so nothing was added. Try again with a new code.")
        case "permission-denied":
            return String(localized: "No permissions were kept, so nothing was added.")
        case "needs-admin-device":
            return String(localized: "Only an admin phone of this account can add devices. Add this phone from your recovery window or another admin phone first.")
        case "auth-state-stale", "auth-state-conflict":
            return String(localized: "Waiting for the latest account state. Check your connection and try again.")
        case "bad-encoding", "unsupported-version":
            return String(localized: "This isn't a Flagship pairing code. Ask for a new code on the admin device.")
        case "credential-revoked":
            return String(localized: "This phone was removed from the account.")
        default:
            return String(localized: "Pairing didn't complete. Show a new code to try again.")
        }
    }
}
