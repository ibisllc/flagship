import Foundation
import FlagshipCore

/// The signed feature rights in words (docs/payments-privacy-and-rails.md "Client contract for the rights UI"): one
/// label per capability, its value as the plan cards say it, the plan's dates and the states that aren't a plan.
/// The same sentences as the webapp (lib/rightsText.js) and Android (RightsText.kt).
public enum RightsText {
    /// The order rights are listed in, per subject; ids this build doesn't list are never shown.
    public static let accountOrder = ["egress.monthly-bytes", "sync.apps", "cluster-backup.servers", "custom-domains.count", "co-manager.shares",
                                      "vault.included-blocks", "access-lists.per-server", "outbound-proxy", "voici.names", "ai.monthly-tokens"]
    public static let orgOrder = ["org.seats", "egress.monthly-bytes-per-seat", "sync.apps", "cluster-backup.servers", "org.directory-connectors"]

    public static func label(_ id: String) -> String {
        switch id {
        case "egress.monthly-bytes": return String(localized: "Data each month")
        case "egress.monthly-bytes-per-seat": return String(localized: "Data each month per seat")
        case "sync.apps": return String(localized: "Apps with live sync")
        case "cluster-backup.servers": return String(localized: "Servers in cluster backup")
        case "custom-domains.count": return String(localized: "Custom domains")
        case "co-manager.shares": return String(localized: "People to share servers with")
        case "vault.included-blocks": return String(localized: "Vault space included")
        case "access-lists.per-server": return String(localized: "Separate access lists per server")
        case "outbound-proxy": return String(localized: "Outbound proxy")
        case "voici.names": return String(localized: "Custom voi.ci names")
        case "voici.name-claims": return String(localized: "voi.ci name changes every 30 days")
        case "ai.monthly-tokens": return String(localized: "Free AI tokens each month")
        case "org.seats": return String(localized: "Seats")
        case "org.directory-connectors": return String(localized: "Directory connectors")
        default: return id
        }
    }

    /// A value as the plan cards say it; `vaultBlockGb` is one vault block's size.
    public static func value(_ id: String, _ v: FeatureRights.Value?, vaultBlockGb: Int64 = 50) -> String {
        switch v {
        case nil, .flag(false)?: return String(localized: "Not included")
        case .flag(true)?: return String(localized: "Included")
        case .unlimited?:
            if id == "sync.apps" { return String(localized: "Every app") }
            if id == "cluster-backup.servers" { return String(localized: "Every server") }
            return String(localized: "Unlimited")
        case .limit(let n)?:
            if id == "egress.monthly-bytes" || id == "egress.monthly-bytes-per-seat" {
                return String(localized: "\(Int((Double(n) / 1_073_741_824).rounded())) GB a month")
            }
            if id == "vault.included-blocks" { return n == 0 ? String(localized: "Not included") : String(localized: "\(String(n * vaultBlockGb)) GB") }
            return n.formatted()
        }
    }

    /// "Label: value".
    public static func line(_ id: String, _ v: FeatureRights.Value?, vaultBlockGb: Int64 = 50) -> String {
        String(localized: "\(label(id)): \(value(id, v, vaultBlockGb: vaultBlockGb))")
    }

    static func date(_ ms: Int64) -> String { Date(timeIntervalSince1970: TimeInterval(ms) / 1000).formatted(date: .abbreviated, time: .omitted) }

    /// "Paid until …", "Plan kept until …" in the grace after it, nil for Free or a state that isn't a plan.
    public static func paidLine(_ status: RightsStatus, now: Int64) -> String? {
        guard let d = status.document, d.paidThrough > 0 else { return nil }
        if status.inGrace(now: now) { return String(localized: "Plan kept until \(date(d.graceUntil))") }
        return String(localized: "Paid until \(date(d.paidThrough))")
    }

    /// The line for a state that isn't a known plan, nil for a known one.
    public static func stateLine(_ status: RightsStatus) -> String? {
        switch status {
        case .checking: return String(localized: "Checking your plan…")
        case .update: return String(localized: "Update the app to see your plan.")
        case .unknown: return String(localized: "Can't check your plan right now")
        case .known: return nil
        }
    }

    /// The notice of a reduction: a heading with the date, one line per lowered right.
    public static func reduction(_ p: FeatureRights.PendingChange, vaultBlockGb: Int64 = 50) -> (title: String, lines: [String]) {
        (String(localized: "On \(date(p.activatesAt)) your plan changes"),
         p.rights.map { String(localized: "\(label($0.id)): \(value($0.id, $0.from, vaultBlockGb: vaultBlockGb)) → \(value($0.id, $0.to, vaultBlockGb: vaultBlockGb))") })
    }

    /// A feature screen's line for its right from the account's held document: the value on the plan, or the state.
    public static func planLine(_ id: String, status: RightsStatus?, vaultBlockGb: Int64 = 50) -> String? {
        guard let status else { return nil }
        if let d = status.document { return String(localized: "On your plan: \(line(id, d.rights[id], vaultBlockGb: vaultBlockGb))") }
        if case .checking = status { return nil }
        return stateLine(status)
    }

    /// The plan's name for a document's plan label.
    public static func planName(_ plan: String) -> String {
        switch plan {
        case "pro": return String(localized: "Pro")
        case "pro-max": return String(localized: "Pro Max")
        case "business": return String(localized: "Business")
        case "business-lapsed": return String(localized: "Business has lapsed")
        default: return String(localized: "Free")
        }
    }
}
