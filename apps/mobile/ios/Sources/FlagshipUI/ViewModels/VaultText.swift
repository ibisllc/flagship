import Foundation
import FlagshipAPI
import FlagshipCore

/// The wording for cluster backup and Flagship Vault (docs/plans-and-backup-offer.md §10), the same as the webapp's
/// lib/backupPolicy.js clusterLines / vaultLines and views/plan.js vaultStatusLines, and Android's VaultText.
public enum VaultText {
    public static var clusterTitle: String { String(localized: "My servers back each other up") }
    public static var clusterBody: String {
        String(localized: "Your other servers each keep an encrypted copy of this server's newest backup, and this one keeps theirs. Your apps can use up to a third of this server's disk. Servers in one house can burn together: add Flagship Vault for a copy elsewhere. How many servers take part depends on your plan.")
    }
    public static var clusterNeedsPro: String {
        String(localized: "Your plan doesn't include cluster backup for this server yet. See Settings → Plan.")
    }
    public static var vaultOption: String { String(localized: "Also keep a copy in Flagship Vault") }
    public static var vaultOptionBody: String {
        String(localized: "An encrypted copy of the newest backup, kept off-site by Flagship. Only your account's keys open it. Space comes with Pro and Pro Max, or in 50 GB blocks.")
    }

    public static func size(_ b: Int64) -> String { ServerArchive.formatBytes(b) }
    public static func when(_ ms: Int64) -> String { Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .shortened) }
    public static func day(_ ms: Int64) -> String { Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .omitted) }

    public static func clusterState(_ s: String?) -> String? {
        switch s {
        case "needs-pro": return clusterNeedsPro
        case "outside-plan":
            return String(localized: "Pro covers 3 servers backing each other up; this one is past the third in your server order. Pro Max covers any number.")
        case "needs-another-server": return String(localized: "Add another server: a server can't keep its own only copy.")
        case "waiting-for-backup": return String(localized: "Waiting for this server's first saved backup.")
        case "sending": return String(localized: "Sending this server's backup to another of your servers")
        case "ok": return String(localized: "Protected")
        case "failing": return String(localized: "The last copy didn't get through")
        default: return nil
        }
    }

    /// Cluster backup's status from the box.
    public static func clusterLines(_ c: ClusterBackupStatus?, formatTime: (Int64) -> String = when) -> [String] {
        guard let c else { return [] }
        var out: [String] = []
        if let s = clusterState(c.state) {
            let why = (c.lastError ?? "").trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "."))
            out.append(c.state == "failing" && !why.isEmpty ? String(localized: "\(s): \(why).") : s)
        }
        if let h = c.holder { out.append(String(localized: "Copy kept on \(String(h.split(separator: ".").first ?? Substring(h)))")) }
        if let t = c.lastOkAt, t > 0 { out.append(String(localized: "Last copy: \(formatTime(t))")) }
        return out
    }

    public static func vaultState(_ s: String?) -> String? {
        switch s {
        case "not-set-up": return String(localized: "Setting up the vault for this server…")
        case "waiting-for-backup": return String(localized: "Waiting for this server's first saved backup.")
        case "uploading": return String(localized: "Sending a copy to the vault")
        case "ok": return String(localized: "Copy in the vault")
        case "full": return String(localized: "Your vault is full. Add space or remove old copies.")
        case "read-only": return String(localized: "Your vault is not paid, so nothing new goes there.")
        case "failing": return String(localized: "The last copy to the vault didn't get through")
        case "vault-off": return String(localized: "Flagship Vault isn't open yet.")
        default: return nil
        }
    }

    /// The vault's status from the box.
    public static func vaultLines(_ v: VaultBoxStatus?, formatTime: (Int64) -> String = when) -> [String] {
        guard let v else { return [] }
        var out: [String] = []
        if let s = vaultState(v.state) { out.append(s) }
        if let r = v.remote {
            if let cap = r.capacityBytes { out.append(String(localized: "Vault: \(size(r.usedBytes ?? 0)) of \(size(cap)) used")) }
            if r.state == "read-only", let t = r.restoreUntil { out.append(String(localized: "You can restore from it until \(formatTime(t)).")) }
            if let s = r.state, s != "active", let t = r.deleteAt { out.append(String(localized: "Its copies are deleted on \(formatTime(t)) unless it is paid.")) }
        }
        if let t = v.lastUpload?.at { out.append(String(localized: "Last copy: \(formatTime(t))")) }
        return out
    }

    /// The Plan page's lines for the vault (`.com`'s view): space, then the paid and included time, or the lapse.
    public static func planLines(_ v: VaultView, blockGb: Int64, now: Int64, formatDate: (Int64) -> String = day) -> [String] {
        var out = [String(localized: "\(size(v.usedBytes)) of \(size(v.capacityBytes)) used")]
        switch v.state {
        case "read-only":
            out.append(String(localized: "Not paid: nothing new goes in. You can restore until \(formatDate(v.restoreUntil ?? 0)); every copy is deleted on \(formatDate(v.deleteAt ?? 0))."))
        case "held":
            out.append(String(localized: "Not paid: pay for space to restore again. Every copy is deleted on \(formatDate(v.deleteAt ?? 0))."))
        default:
            if v.paidBlocks > 0, v.paidUntil > now {
                out.append(String(localized: "\(String(v.paidBlocks * blockGb)) GB paid until \(formatDate(v.paidUntil))"))
            }
            if v.includedBlocks > 0, v.includedUntil > now {
                out.append(String(localized: "\(String(v.includedBlocks * blockGb)) GB included with your plan until \(formatDate(v.includedUntil))"))
            }
            if v.capacityBytes == 0 { out.append(String(localized: "No space yet: add space below.")) }
        }
        return out
    }

    /// The sentence for a vault refusal or a refused purchase.
    public static func error(_ code: String) -> String {
        switch code {
        case "locked": return String(localized: "Unlock Flagship to use the vault.")
        case "not-enough-vouchers": return String(localized: "Your prepaid balance is too small for that.")
        case "plan-paid-ahead": return String(localized: "That would pay too far ahead. Add space nearer the end of what you have.")
        case "vault-blocks": return String(localized: "That is more space than one vault can hold.")
        case "vault-not-found": return String(localized: "Turn the vault on in a server's backup settings first.")
        case "relay-waiting": return String(localized: "The private relay isn't answering. Nothing was spent; try again later.")
        case "vault-off": return String(localized: "Flagship Vault isn't open yet.")
        case "vault-full": return String(localized: "Your vault is full. Add space or remove old copies.")
        case "vault-read-only": return String(localized: "Your vault is not paid, so nothing new goes there.")
        case "vault-held": return String(localized: "Your vault is not paid. Pay for it to restore from it again.")
        case "vault-taken": return String(localized: "This vault is already open under another key.")
        case "no-included-space": return String(localized: "Your plan has no vault space included.")
        case "already-issued": return String(localized: "This month's included vault space was already taken.")
        case "rate-limited": return String(localized: "Too many tries. Try again in a few minutes.")
        case "voucher-key-exhausted": return String(localized: "Flagship paused spending these vouchers for a safety check. They stay in your balance; try again later.")
        default: return String(localized: "The vault couldn't do that (\(code)).")
        }
    }

    /// "1 month" / "6 months".
    public static func months(_ n: Int) -> String {
        n == 1 ? String(localized: "1 month") : String(localized: "\(String(n)) months")
    }
}
