import Foundation
import FlagshipAPI
import FlagshipCore

/// "Connect to an existing account": one field takes an account name or a
/// pairing link. A name signs in (resolve → recovery / demo); a pairing link
/// or bare `sid=…&pk=…` code joins through the pairing relay. Same rules as
/// the webapp's `lib/connectAccount.js` and Android's `ConnectInput`. Pure: no
/// UI, no network.
public enum ConnectInput: Equatable, Sendable {
    case empty
    /// A `/join` link (https or legacy `flagship://`) or a bare `sid=…&pk=…` code.
    case pairing(String)
    case name(String)
    /// A link, but not a pairing link (or one missing its session).
    case badLink

    public static let badLinkMessage = String(localized: "That link isn't a pairing link. Ask the other device to show a new code.")

    public static func classify(_ text: String) -> ConnectInput {
        let raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty { return .empty }
        if (try? PairingQr.parseJoinUrl(raw)) != nil { return .pairing(raw) }
        if looksLikeLink(raw) { return .badLink }
        var name = raw.lowercased()
        if name.hasPrefix("@") { name.removeFirst() }
        return .name(name)
    }

    public enum Field: Equatable, Sendable {
        case none
        case signIn(String)
        case join(String)
        case error(String)
    }

    /// The one field: a name signs in, a pairing link or code joins.
    public static func readField(_ text: String) -> Field {
        switch classify(text) {
        case .empty: return .none
        case .pairing(let link): return .join(link)
        case .badLink: return .error(badLinkMessage)
        case .name(let n):
            // The account-name format (D12): the specific line for what is wrong with it.
            if let p = VoiciName.problem(n) { return .error(NameRuleText.problem(p)) }
            return .signIn(n)
        }
    }

    private static func looksLikeLink(_ raw: String) -> Bool {
        raw.range(of: #"^[A-Za-z][A-Za-z0-9+.-]*://"#, options: .regularExpression) != nil
            || raw.contains("/join")
            || raw.range(of: #"(^|[?&])(sid|pk)="#, options: .regularExpression) != nil
    }
}
