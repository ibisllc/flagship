// What a build type adds to the app. A release build adds nothing: it is
// always live, with no fixtures, mock clients, developer mode or gym seams
// (src/release/…/Variant.kt). A debug build adds the UI gym's launch seams and
// the mock clients its no-backend scenarios run on (src/debug/…/Variant.kt).
// Main code reaches them only through [Variant], which each build type defines.

package com.flagshipserver.app.core

import com.flagshipserver.app.R
import android.content.Intent
import com.flagshipserver.app.api.BuildClient
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.NameDibsClient
import com.flagshipserver.app.api.VoiciNameClient
import com.flagshipserver.app.api.DirectNamesClient
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.api.ServerTransferClient
import com.flagshipserver.app.api.ServiceAccessClient
import com.flagshipserver.app.viewmodels.ServerShareRuntime

interface AppVariant {
    /** Launch-intent overrides applied before any client is built (debug:
     *  the gym's backend apex). */
    fun applyLaunchOverrides(context: android.content.Context, intent: Intent?)

    /** True for a debug gym launch (the release build never is). */
    fun isGymLaunch(intent: Intent?): Boolean

    /** A gym launch (debug only): seeds [appState] and returns the tab to open
     *  and, unless the run keeps the live clients, the mock clients. Null for a
     *  normal launch, and always in release. */
    fun gymLaunch(
        context: android.content.Context,
        intent: Intent?,
        appState: AppState,
        operations: ActiveOperationsCenter,
        trust: TrustCenter,
    ): GymLaunch?

    /** Gym: Offline control against the in-process box of the scenario the launch named; null otherwise (always in release). */
    fun rescueEnvironment(context: android.content.Context, username: String): com.flagshipserver.app.viewmodels.OfflineControlEnvironment?

    /** Gym: "Set up a box from a store" on a scripted box; null for the real radio (always in release). */
    fun retailClaimGym(): RetailClaimGym?

    /** Gym live e2e (debug only): adopt a real box's owner identity when the
     *  launch carries `flagship.gymAdoptSeed`. Nothing in release. */
    fun adoptLiveIdentity(
        intent: Intent?,
        appState: AppState,
        store: com.flagshipserver.app.api.SessionStoring,
        client: okhttp3.OkHttpClient,
        scope: kotlinx.coroutines.CoroutineScope,
    )

    /** True while the app runs on mock clients (a debug gym run). */
    val usesMockClients: Boolean

    /** Gym: treat this device as holding the admin root. */
    val forceAdminRoot: Boolean

    /** Gym: the file Import a backup hands over instead of the system picker. */
    /** Debug/gym only: screens that arm FLAG_SECURE stay capturable so a gym can screenshot them. */
    val allowScreenCapture: Boolean

    /** Debug/gym only: the QR scanner draws a still frame instead of opening the camera. */
    val stubCamera: Boolean

    val gymImportBackupFile: java.io.File?

    /** Gym: pass the biometric prompts (an emulator has no screen lock). */
    val bypassBiometricGates: Boolean

    /** Gym: end every biometric prompt as if the person dismissed it. */
    val refuseBiometricGates: Boolean

    /** Clients for composables that run without a provider (previews and
     *  JVM tests). The app always provides the live ones. */
    fun defaultScreens(): ScreensClient
    fun defaultBuild(): BuildClient
    fun defaultFlagshipServer(): FlagshipServerClient
    fun defaultQrRelay(): QrRelayClient
    fun defaultMailbox(): SecretMailboxClient
    fun defaultTransfer(): ServerTransferClient
    fun defaultNameDibs(): NameDibsClient
    fun defaultVoiciName(): VoiciNameClient
    fun defaultDirectNames(): DirectNamesClient

    /** Gym: the mock box's access-control fixture for a mock [screens]. */
    fun serviceAccessFixture(screens: ScreensClient): ServiceAccessFixture?

    /** Gym: the free-AI client of a mock run. */
    fun freeAiClient(): FreeAiClient?

    /** Gym: the relay to reuse when [shared] is the mock one. */
    fun reuseRelay(shared: QrRelayClient): QrRelayClient?

    /** Gym: a fake passkey app in place of Credential Manager. */
    fun credentialCalls(): com.flagshipserver.app.keystore.CredentialCalls?

    /** The maintainer mandate pin a security notice is judged against: the baked
     *  one. A debug gym run may stand in a throwaway authority's. */
    val noticePin: String

    /** The release PQ key ids a notice must carry a companion for: the pinned ones. A debug gym run that stands in
     *  a throwaway authority (classical notices) runs unpinned. */
    val noticePqKeyIds: List<String>

    /** May a signed "update required" notice lock the app? Off in release until the lock is fit to
     *  ship (docs/security-notices.md); the gym keeps it on in debug. */
    fun noticeLockEnabled(): Boolean

    /** The clock a security notice is judged by. */
    fun noticeNowMs(): Long

    /** Gym: a stand-in for the notice fetch (null: the real, anonymous one). */
    fun noticeFetcher(): NoticeFetcher?

    /** May this copy sell vouchers through Google Play? Release: only the Play-installed copy (a sideloaded one has
     *  no Play Billing for this app). Debug: yes (Play answers BILLING_UNAVAILABLE where it can't). */
    fun storeSales(context: android.content.Context): Boolean

    /** The phone-to-phone pairing relay. Null only for a variant with no
     *  transport at all: the pairing screens then say it isn't available. */
    fun devicePairingRelays(): DevicePairingRelays?
}

/** The retail claim's gym stand-ins: a scripted box, the key the gym's `.com` lists, its TLS check. */
class RetailClaimGym(
    val radio: BoxClaimRadio,
    val registeredStk: suspend (serverDomain: String) -> String?,
    val tlsCheck: suspend (serverDomain: String) -> Boolean?,
)

/** A gym launch: the tab to open and the mock clients (null: live clients). */
class GymLaunch(
    val initialTab: RootDestination,
    val mocks: GymMocks?,
)

class GymMocks(
    val screens: ScreensClient,
    val build: BuildClient,
    val flagshipServer: FlagshipServerClient,
    val relay: QrRelayClient,
    val transfer: ServerTransferClient,
    val nameDibs: NameDibsClient,
    val voiciName: VoiciNameClient,
    /** Direct access on `.com` (docs/direct-access-and-domains.md §8). */
    val directNames: DirectNamesClient,
    val mailbox: SecretMailboxClient,
    val podClients: PodClients,
    val shares: ServerShareRuntime?,
    /** The boxes the app-wide access dialogs ask, when the run raises them. */
    val accessBoxes: ((AppState) -> List<AccessBox>)?,
    /** The boxes app-chat requests are read from (the mock box). */
    val chatBoxes: ((AppState) -> List<AccessBox>)? = null,
    /** voi.ci pages and Messages: the mock `.com` (docs/voici-and-messages.md). */
    val voici: com.flagshipserver.app.api.VoiciClient? = null,
    /** The CA keys the mock `.com`'s attestations verify under. */
    val voiciCaKeys: (suspend () -> List<String>)? = null,
    /** A scripted voi.ci sign-in pipe (the browser's side played in process). */
    val voiciSignInPipe: (() -> com.flagshipserver.app.core.voici.VoiciSignInPipe)? = null,
    /** Vouchers and the plan: the mock `.com` (docs/payments-privacy-and-rails.md). */
    val payments: com.flagshipserver.app.api.PaymentsClient? = null,
    /** Flagship Vault's `.com` routes: the mock world's vault (docs/plans-and-backup-offer.md §10.4). */
    val vault: com.flagshipserver.app.core.vault.VaultTransport? = null,
    /** Google Play Billing: a scripted store (the gym buys packs without Play). */
    val billing: com.flagshipserver.app.core.payments.PlayBilling? = null,
    /** Organizations: a scripted seat store and `.com` (the org Plan scenarios). */
    val orgs: com.flagshipserver.app.viewmodels.OrgRuntime? = null,
    /** Each org seat's plan and wallet against the mock `.com`. */
    val orgPlans: ((com.flagshipserver.app.keystore.OrgSeatRecord) -> com.flagshipserver.app.core.payments.OrgPaymentsCenter)? = null,
)

/** The mock box's access-control fixture (fixed device keys and names). */
class ServiceAccessFixture(
    val client: ServiceAccessClient,
    val selfDeviceId: String,
    val selfDevicePub: String,
    val deviceNames: Map<String, String>,
)

class DevicePairingRelays(
    val admin: AdminPairingRelay,
    val incoming: IncomingPairingRelay,
)

/** Shown where device pairing would start while no live relay exists. */
val DEVICE_PAIRING_UNAVAILABLE get() = FSStrings.get(R.string.adding_a_device_from_this_phone)

/** The same, for the new phone's side. */
val DEVICE_JOIN_UNAVAILABLE get() = FSStrings.get(R.string.joining_an_account_from_this_phone)
