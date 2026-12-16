import SwiftUI
import Flagship
import FlagshipCore
import FlagshipAPI

/// Adding a server to the account (create one, co-manage someone's running
/// server, take over a box, import a backup) is for the account's admin
/// devices only (owner rule 2026-10-15; docs/service-access-gating.md
/// "Account members"): the device that holds the account's admin root. Every
/// account is opened with one, so an account never lacks an admin device. A
/// demo account's device stands in for its owner (it holds no keys; the
/// operator runs the account). Home's button, every link into those flows and
/// recipe minting all ask this one rule. Mirrors the webapp's
/// lib/addServerGate.js and Android's AddServerGate.
public enum AddServerGate {
    public static let adminOnlyMessage = AddServerRefusal.message

    public static func allows(holdsAdminRoot: Bool, isDemoAccount: Bool) -> Bool {
        holdsAdminRoot || isDemoAccount
    }

    @MainActor
    public static func allows(_ app: AppState) -> Bool {
        allows(holdsAdminRoot: Keystore.isAdminDevice, isDemoAccount: app.isDemoAccount)
    }

    /// The admin root a new server's recipe pins. Only opening the account
    /// mints one: a device without it is refused, never handed a fresh root
    /// the account's admins don't hold. A demo account pins none.
    public static func recipeAdminRootPin(adminRootPubHex: String?, isDemoAccount: Bool) throws -> String? {
        if let adminRootPubHex { return adminRootPubHex }
        if isDemoAccount { return nil }
        throw AddServerRefused()
    }
}

/// Adding a device over the pairing relay is admin-only too (owner rule
/// 2026-10-16): a device without the admin root shows the line instead of a
/// button that opens a code. Same rule as adding servers.
public enum AddDeviceGate {
    public static let adminOnlyLine = DeviceCapabilityGrantEnvelope.addDeviceAdminOnlyLine

    public static func allows(holdsAdminRoot: Bool, isDemoAccount: Bool) -> Bool {
        AddServerGate.allows(holdsAdminRoot: holdsAdminRoot, isDemoAccount: isDemoAccount)
    }

    /// An admin device of the old kind, or (Q01 P07) a phone whose own credential holds `admin` in the account's state.
    @MainActor
    public static func allows(_ app: AppState) -> Bool { AddServerGate.allows(app) || PhoneCredentialStore.shared.holdsAdminCredential() }
}

/// Orders a box checks under the account's admin root once the box pins one
/// (docs/service-access-gating.md "Account members"): removing an app, ticking
/// or unticking "Runs on", answering or saving an access list, creating or
/// revoking API keys and changing an app's data. Same rule as adding servers;
/// any other device sees the control read-only with the sentence below, so it
/// never signs an order the box refuses. Mirrors the webapp's
/// lib/addServerGate.js rule.
public enum AdminOrderGate {
    @MainActor
    public static func allows(_ app: AppState) -> Bool {
        AddServerGate.allows(app) || PhoneCredentialStore.shared.holdsAdminCredential()
    }

    public static let removeApp = String(localized: "Only an admin device can remove an app.")
    public static let runsOn = String(localized: "Only an admin device can change where this app runs.")
    public static let accessList = String(localized: "Only an admin device can change this app's internet access.")
    public static let apiKeys = String(localized: "Only an admin device can create or revoke API keys.")
    public static let dataWrite = String(localized: "Only an admin device can change this app's data.")
    public static let watchQuickApprove = String(localized: "Only an admin device can turn on Approve from watch.")
    public static let deleteAccount = String(localized: "Only an admin device can delete this account.")
    /// Sharing a server and changing who it is shared with (.com and the box
    /// take the grant, revoke and offer only under the admin root).
    public static let share = String(localized: "Only an admin device can share this server.")
    /// Every order on the server page (power, lock-down, front page, update,
    /// backup, migrate, Make leader, transfer, revoke, un-revoke, delete):
    /// the page is read-only on any other device. Same line as the webapp.
    public static let server = String(localized: "Only an admin device can change this server. This device can see it.")
    /// A demo account's server page: the device holds no account keys (the
    /// operator runs the account), so the admin tools give way to this line.
    public static let sampleAccountServer = String(localized: "This is a sample account. Its server's admin tools are only for the real owner.")

    /// What the server page offers: every admin tool on an admin device,
    /// read-only cards on any other device of the account, and on a demo
    /// account one line instead of the cards that need the account's keys
    /// (journal, lock and power, the watch start-up key, chat requests, the
    /// stack switch and every other admin order).
    public enum ServerPageTools: Equatable, Sendable {
        case full
        case readOnly
        case sampleAccount

        public var line: String? {
            switch self {
            case .full: return nil
            case .readOnly: return AdminOrderGate.server
            case .sampleAccount: return AdminOrderGate.sampleAccountServer
            }
        }

        /// The admin cards show at all (read-only on a non-admin device).
        public var showsCards: Bool { self != .sampleAccount }
    }

    public static func serverPage(holdsAdminRoot: Bool, isDemoAccount: Bool) -> ServerPageTools {
        if isDemoAccount { return .sampleAccount }
        return holdsAdminRoot ? .full : .readOnly
    }

    @MainActor
    public static func serverPage(_ app: AppState) -> ServerPageTools {
        serverPage(holdsAdminRoot: Keystore.isAdminDevice || PhoneCredentialStore.shared.holdsAdminCredential(), isDemoAccount: app.isDemoAccount)
    }
}

/// A device without the admin root was asked to sign an admin-only order.
public struct AdminOrderRefused: LocalizedError, Equatable {
    public init() {}
    public var errorDescription: String? { AdminOrderGate.server }
}

/// `.com` attested nothing for the recipe (it holds no CA hybrid key yet), so no installer would take it.
public struct RecipeNotSigned: LocalizedError, Equatable {
    public init() {}
    public var errorDescription: String? { String(localized: "Your setup file couldn’t be signed yet. Try again later.") }
}

public struct AddServerRefused: LocalizedError, Equatable {
    public init() {}
    public var errorDescription: String? { AddServerGate.adminOnlyMessage }
}

/// Where a link or button into one of those flows lands on a device that
/// isn't an admin device of the account.
struct AddServerAdminOnlyScreen: View {
    @Environment(\.colorScheme) private var scheme
    /// A share link says why in its own words (docs/share-a-server.md §5.1).
    var message: String = AddServerGate.adminOnlyMessage

    var body: some View {
        let c = FSColors.scheme(scheme)
        ZStack {
            c.bg.ignoresSafeArea()
            VStack(spacing: FS.space.s3) {
                Image(systemName: "lock.shield")
                    .font(FS.font.scaled(36))
                    .foregroundColor(c.textMuted)
                Text("Admin devices only")
                    .font(FS.font.h3())
                    .foregroundColor(c.text)
                Text(message)
                    .font(FS.font.body())
                    .foregroundColor(c.textMuted)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(FS.space.s6)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("add-server-admin-only")
        }
    }
}
