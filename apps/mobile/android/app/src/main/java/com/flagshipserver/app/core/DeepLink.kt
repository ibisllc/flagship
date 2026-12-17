// Kotlin mirror of FlagshipCore/DeepLink.swift.
//
// Out-of-band navigation events triggered by push-notification taps,
// `flagship://` intents, or app-link openings. Shell observes
// DeepLinker.pending and dispatches the right destination on the right
// tab; consumers must call consume() to clear it.

package com.flagshipserver.app.core

import android.net.Uri
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

sealed interface DeepLink {
    /** Phone-as-unlock-endpoint RELAY approval list (the sealed-key flow).
     *  Fired by the `secret-request` push when a box is finishing setup /
     *  rebooting in "approve" mode and needs the phone to release its boot
     *  secret. (The legacy plaintext unlock-approval flow has been removed.) */
    data object SecretRequests : DeepLink
    data class ServerDetail(val podId: String) : DeepLink
    /** An app's page. [podId] (internal-only) opens it on that server,
     *  e.g. from a server's list of apps; null is the current server. */
    data class AppDetail(val appId: String, val podId: String? = null) : DeepLink
    /** An app's access list editor, from an internet-access alert's "View
     *  access list", or with its suggested list ([draft]) from a draft
     *  alert's Review, on the box that raised it ([podId]). Internal-only —
     *  not parsed from a URI. */
    data class AccessList(val serviceId: String, val draft: Boolean = false, val podId: String? = null) : DeepLink
    /** "Create app here" on a server's page: the creation flow pinned to
     *  that server (docs/app-placement.md §3). Internal-only. */
    data class CreateApp(val podId: String) : DeepLink
    data object Marketplace : DeepLink
    data object CreateServer : DeepLink
    /** Home's "Build a service": the Services tab's build chooser, on no
     *  particular server. Internal-only — not parsed from a URI. */
    data object StartBuild : DeepLink
    /** Open the recovery-setup flow on the Settings tab. Triggered
     *  in-app from the Home nudge (C9). Internal-only — not parsed
     *  from a URI. */
    data object RecoverySetup : DeepLink
    /** W10 — vibe-code chat surface for the given session id. Fired
     *  by the `vibecode-needs-you` push when the AI is awaiting an
     *  env-var or talkToUser response. */
    data class VibeCodeChat(
        val sessionId: String,
        /** The server (fqdn) the session lives on, so the chat opens there
         *  even after the owner switched servers; null: the current one. */
        val server: String? = null,
    ) : DeepLink

    /** A git/mcp build's own surface — its journal timeline. Used as the
     *  global-operations-sliver tap target for a non-scratch build (which,
     *  unlike scratch, has no vibe-code session/chat). Internal-only — not
     *  parsed from a URI (like [RecoverySetup]). */
    data class BuildJournal(val buildId: String) : DeepLink

    /** Phase 3b — cross-device pairing. Opened when the collaborator's
     *  NATIVE camera (or the in-app scanner) follows the admin's pairing
     *  QR / App-Links URL (https://flagshipserver.com/join#sid=…&pk=…; before 0.5 the query).
     *  Routes into the incoming add-profile join flow. Carries the raw
     *  join params; the host re-parses them into a [JoinLink]. */
    data class JoinDevice(val link: String) : DeepLink {
        override fun toString(): String = "JoinDevice"
    }

    /** #92 — friend redeem of a service-access capability invite
     *  (docs/service-access-gating.md). Carries the BOX host the `/invite` link
     *  was served from + the 32-byte capability secret (64-hex). The secret is
     *  POSTed to that box's OWN redeem endpoint, never to `.com`. Reachable via
     *  the box /invite page's "Open in the Flagship app" App Link
     *  `https://flagshipserver.com/invite#server=<host>&k=<secret>&a=&i=&s=`
     *  (older pages: `flagship://invite?…` with the same params as a query), and
     *  the box's own universal link
     *  `https://<server>.<user>.flagship.services/invite#<secret>`.
     *  v2: [authorAidHex] (optional, from `a=<64hex>` in the fragment/query) lets
     *  the friend derive a PER-AUTHOR contact AID for the redeem; absent ⇒ the
     *  friend falls back to the global AID (legacy links are grandfathered).
     *  [inviteIdHex] (optional, from `i=<64hex>`) is required for a manual-approve
     *  invite — the friend's acceptance is signed over it; harmless for auto/group.
     *  The canonical fragment is the BARE secret then `&a=`/`&i=` (identical across
     *  webapp/iOS/Android). */
    data class RedeemInvite(
        val serverDomain: String,
        val secretHex: String,
        val authorAidHex: String? = null,
        val inviteIdHex: String? = null,
        /** The app the invite is for (`s=`); null for a link made before per-app ids. */
        val serviceRef: String? = null,
    ) : DeepLink

    /** Web-experience gating (docs/service-access-gating.md, "Web-experience
     *  gating") — the visitor's phone authorizes a SEPARATE browser's QR-login
     *  for a restricted service's website. Carried by the knock page's
     *  `https://flagshipserver.com/access#server=<serverFqdn>&svc=<urlLabel>&ref=<serviceRef>&page=<pageId>`
     *  App Link (in the fragment so a browser without the app never sends them;
     *  links minted earlier carry a `?query`, older pages `flagship://access?…`; also a QR for cross-device,
     *  and a copyable "Get link" string).
     *  All four params are required; a malformed link is NOT routed. */
    data class AuthorizeKnock(
        val serverId: String,
        val svc: String,
        val serviceRef: String,
        val pageId: String,
    ) : DeepLink

    /** A backup's browser download page (`https://<apex>/app/backup-download#s=&a=&r=`):
     *  approve downloading that server's backup in that browser (biometric + signature). */
    data class ApproveBackupDownload(val serverFqdn: String, val archiveId: String, val requestId: String) : DeepLink

    /** A browser asking to become a remote: the QR on remote.<apex>, naming
     *  only a relay session and the browser's key (see [RemoteApprovalLink]),
     *  or the Flagship Firefox extension's pairing code ([ExtensionPairLink]);
     *  the Remote screen tells them apart. */
    data class CompanionDockApproval(val rawLink: String) : DeepLink

    /** Flagship Studio's pairing QR, `https://flagshipserver.com/builder?c=<code>&k=<pk>`
     *  (older Studio: `flagship://builder?…`), scanned with the phone's camera.
     *  Opens Create server, which pairs with that Studio once the server is designed. */
    data class BuilderPair(val rawLink: String) : DeepLink

    /** A friend's acceptance of a manual-approve invite (see [InviteLink.buildAcceptReply]),
     *  `https://flagshipserver.com/invite-accept#server=&iid=&ref=&aid=&sig=&at=`
     *  (earlier: the same as a `?query`; older apps: `flagship://invite-accept?…`). Opens the owner's approve screen,
     *  which submits it to the box named by `server`. */
    data class AcceptInvite(val rawLink: String) : DeepLink

    /** Transfer-a-box take-over (docs/device-admin-entitlements.md Slice C). The
     *  giver's box-detail page renders the IRK-signed transfer offer as a QR /
     *  universal link: `https://flagshipserver.com/transfer?o=<b64url>` (or the
     *  `flagship://transfer?o=…` twin) where `<b64url>` = base64url(UTF8(offerJSON)).
     *  The offer is a SIGNED non-secret, so it rides a QUERY param (Android/webapp
     *  strip the `#fragment`). [offerJson] is the decoded offer JSON; the acquirer
     *  VM re-parses it and MUST Ed25519-verify the signature + expiry BEFORE the
     *  claim biometric (it's attacker-supplied). Keep in sync with iOS + webapp. */
    data class TransferOffer(val offerJson: String) : DeepLink

    /** Share this server (docs/share-a-server.md): `https://flagshipserver.com/share#s=<shareId>&k=<secret>`
     *  or `flagship://share?s=…&k=…`. The secret opens the offer and must stay out of logs. */
    data class ShareOffer(val shareId: String, val secretHex: String) : DeepLink {
        override fun toString(): String = "ShareOffer(shareId=$shareId)"
    }

    /** An admin's "add a rep phone" code; [link] names the helpdesk and grants nothing. */

    data class DeskJoin(val link: String) : DeepLink


    /** An org seat invitation (docs/enterprise-accounts.md §7):
     *  `https://flagshipserver.com/org-join#o=<orgId>&s=<seatId>&k=<link key>`, all in the fragment
     *  (the key never reaches a server and must stay out of logs). */
    data class OrgJoin(val orgId: String, val seatId: String, val keyHex: String) : DeepLink {
        override fun toString(): String = "OrgJoin(orgId=$orgId)"
    }

    /** A server's install progress (`…/app/install-progress[?serial=]`), from a
     *  `provision-status` push. Without a serial (or an order this phone doesn't
     *  know) it lands on Home, whose pending server cards show the progress. */
    data class InstallProgress(val serial: String? = null) : DeepLink

    /** Account pushes (`…/app/account/<page>?u=`, `…/app/settings/<page>`).
     *  The `u=` is not carried: the screens show the active account. */
    data object AccountSecurity : DeepLink
    /** Trusted devices, which also shows a pending re-pair (account recovery). */
    data object TrustedDevices : DeepLink
    /** The account activity (audit log), from an `invite-created` push. */
    data object AccountActivity : DeepLink
    /** An account/settings page this app has no screen for: the Settings tab. */
    data object Settings : DeepLink

    /** voi.ci "Sign in with Flagship" (docs/voici-and-messages.md §6.5): the visitor's app approves a browser key. */
    data class VoiciSignIn(val rawLink: String) : DeepLink

    /** The Messages tab (a `messages` push), or one conversation in it. */
    data class Messages(val conv: String? = null) : DeepLink

    /** The page editor (a `page-drafts` push on an admin device). */
    data object PageEditor : DeepLink

    /** Vouchers bought elsewhere, handed over as `https://<control host>/app/vouchers#v=<payload>` (docs/anonymous-vouchers.md
     *  "Voucher links"). The vouchers are bearer secrets riding only in the fragment: keep them out of logs. This app only
     *  receives such a link; it never links or points to the web shop (Play's payments policy). */
    data class VoucherLink(val rawLink: String) : DeepLink {
        override fun toString(): String = "VoucherLink"
    }

    /** A name the owner set aside for this person (`/app/choose-name#n=…&g=…&e=…`): "Choose your own account name"
     *  at sign-up, filled in. [grant] is null when the fragment is damaged. The code is a bearer secret. */
    data class ChooseName(val grant: NameGrant?) : DeepLink {
        override fun toString(): String = "ChooseName"
    }

    /** A repost or quote from voi.ci (`/app/voici-repost#u=&p=&i=&c=&h=&k=`, docs/voici-and-messages.md §15.7). */
    data class VoiciRepost(val quote: Boolean, val ref: com.flagshipserver.app.core.voici.VoiciPostRef) : DeepLink {
        override fun toString(): String = "VoiciRepost"
    }

    companion object {
        /// Parse a `flagship://...` URI, its `https://<control host>/app/...`
        /// twin, a control-host App Link (/join, /remote, …) OR a box
        /// `/invite#<secret>` universal link. Keep in sync with iOS
        /// DeepLink.parse and the webapp router.
        /// Returns null when the host/scheme is not one we route.
        fun parse(uri: Uri): DeepLink? {
            if ((uri.scheme == "https" || uri.scheme == "http") && Endpoints.isControlHost(uri.host) &&
                uri.path?.trimEnd('/') == com.flagshipserver.app.core.payments.VoucherLink.PATH
            ) {
                return VoucherLink(uri.toString())
            }
            appRouteTwin(uri)?.let { return parse(it) }
            // Universal link: a service-access invite served from a BOX —
            // `https://<server>.<user>.flagship.services/invite#<secret>`.
            if (uri.scheme == "https") {
                val host = uri.host
                if (host != null && host.endsWith(".${Endpoints.dataApex}") &&
                    (uri.path == "/invite" || uri.path == "/invite/")
                ) {
                    val secret = secretFromFragment(uri.fragment)
                    val author = InviteLink.authorAidFromFragment(uri.fragment)
                    val invite = InviteLink.inviteIdFromFragment(uri.fragment)
                    val ref = InviteLink.serviceRefFromLink(uri.fragment)
                    return if (secret != null) RedeemInvite(host, secret, author, invite, ref) else null
                }
                // Transfer take-over universal link served from the control apex:
                // `https://flagshipserver.com/transfer?o=<b64url>`.
                if (host == Endpoints.controlHost &&
                    (uri.path == "/transfer" || uri.path == "/transfer/")
                ) {
                    val json = uri.getQueryParameter("o")?.let { ServerTransferFlow.decodeOfferParam(it) }
                    return if (json != null) TransferOffer(json) else null
                }
                if (Endpoints.isControlHost(host) && (uri.path == "/org-join" || uri.path == "/org-join/")) {
                    return orgJoinLink(uri.encodedFragment)
                }
                if (Endpoints.isControlHost(host) && (uri.path == "/desk-join" || uri.path == "/desk-join/")) {
                    val link = uri.toString().replaceFirst("/desk-join/#", "/desk-join#")
                    return link.takeIf { com.flagshipserver.app.desk.DeskInviteCode.parse(it) != null }?.let { DeskJoin(it) }
                }
                if (host == Endpoints.controlHost && (uri.path == "/share" || uri.path == "/share/")) {
                    // The App Link also claims `/share/`; the link format itself is `/share`.
                    val link = uri.toString().replaceFirst("/share/#", "/share#")
                    return ServerShare.parseShareLink(link)?.let { ShareOffer(it.shareId, it.secretHex) }
                }
                // The App Link twins of flagship://join, remote, builder, access,
                // invite and invite-accept: same params, same validation.
                if (Endpoints.isControlHost(host)) {
                    val path = uri.path?.trimEnd('/')
                    val twin = APP_LINK_PATHS.firstOrNull { "/$it" == path }
                    if (twin != null) return parseHost(twin, uri)
                }
                return null
            }
            if (uri.scheme != "flagship") return null
            val host = uri.host ?: return null
            return parseHost(host, uri)
        }

        /** `u=&p=&i=&c=&h=&k=repost|quote`, as the webapp's parseRepostLink. */
        fun voiciRepostLink(fragment: String?): DeepLink? {
            val p = (fragment ?: return null).split('&').mapNotNull { kv ->
                val i = kv.indexOf('=')
                if (i <= 0) null else kv.substring(0, i) to Uri.decode(kv.substring(i + 1))
            }.toMap()
            val k = p["k"]
            if (k != "repost" && k != "quote") return null
            val ref = com.flagshipserver.app.core.voici.VoiciPage.parseVoiciPostRef(
                kotlinx.serialization.json.JsonObject(
                    mapOf(
                        "u" to kotlinx.serialization.json.JsonPrimitive(p["u"] ?: ""),
                        "pageId" to kotlinx.serialization.json.JsonPrimitive(p["p"] ?: ""),
                        "postId" to kotlinx.serialization.json.JsonPrimitive(p["i"] ?: ""),
                        "chunk" to kotlinx.serialization.json.JsonPrimitive(p["c"]?.toLongOrNull() ?: -1L),
                        "sha256" to kotlinx.serialization.json.JsonPrimitive(p["h"] ?: ""),
                    ),
                ),
            ) ?: return null
            return VoiciRepost(k == "quote", ref)
        }

        /** `o=<32 hex>&s=<32 hex>&k=<64 hex>`, as iOS DeepLink.orgJoinLink. */
        fun orgJoinLink(fragment: String?): DeepLink? {
            val p = (fragment ?: return null).split('&').mapNotNull { kv ->
                val i = kv.indexOf('=')
                if (i <= 0) null else kv.substring(0, i) to kv.substring(i + 1)
            }.toMap()
            fun hex(v: String?, n: Int) = v?.takeIf { it.length == n && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
            val o = hex(p["o"], 32) ?: return null
            val s = hex(p["s"], 32) ?: return null
            val k = hex(p["k"], 64) ?: return null
            return OrgJoin(o, s, k)
        }

        private val APP_LINK_PATHS = listOf("join", "remote", "pair-extension", "builder", "access", "invite", "invite-accept", "voici-sign-in")

        /** `http(s)://<control host>/app/<route>[/<more>][?q]` ≡ `flagship://<route>[/<more>][?q]`. */
        private fun appRouteTwin(uri: Uri): Uri? {
            if (uri.scheme != "https" && uri.scheme != "http") return null
            if (!Endpoints.isControlHost(uri.host)) return null
            val segments = uri.pathSegments
            if (segments.size < 2 || segments[0] != "app") return null
            return Uri.Builder()
                .scheme("flagship")
                .authority(segments[1])
                .apply { segments.drop(2).forEach { appendPath(it) } }
                .encodedQuery(uri.encodedQuery)
                .encodedFragment(uri.encodedFragment)
                .build()
        }

        /** [uri] with its fragment params moved into the query, or null when the
         *  fragment carries none (a link in the older `?query` form). */
        private fun fragmentAsQuery(uri: Uri): Uri? {
            val fragment = uri.encodedFragment?.takeIf { '=' in it } ?: return null
            return uri.buildUpon().encodedQuery(fragment).encodedFragment(null).build()
        }

        private fun parseHost(host: String, uri: Uri): DeepLink? {
            if (host == "access" || host == "invite" || host == "backup-download" || host == "join") {
                fragmentAsQuery(uri)?.let { return parseHost(host, it) }
            }
            val params = uri.queryParameterNames.associateWith { uri.getQueryParameter(it) ?: "" }
            return when (host) {
                // Back-compat: legacy `unlock-approve(s)` links (old pushes /
                // cached shortcuts) now land on the relay approval list.
                "secret-requests", "secret-request", "unlock-approve", "unlock-approvals" -> SecretRequests
                "server" -> params["podId"]?.let { ServerDetail(it) }
                "app" -> params["appId"]?.let { AppDetail(it) }
                // Off in 0.4 (release/version.json "marketplace"): the link does nothing.
                "marketplace" -> Marketplace.takeIf { com.flagshipserver.app.BuildConfig.MARKETPLACE }
                "create-server" -> CreateServer
                "choose-name" -> ChooseName(NameGrant.parseFragment(uri.encodedFragment))
                // Off while release/version.json "voiciComments" is false: the link does nothing.
                "voici-repost" -> voiciRepostLink(uri.encodedFragment).takeIf { com.flagshipserver.app.BuildConfig.VOICI_COMMENTS }
                "share" -> ServerShare.parseShareLink(uri.toString())?.let { ShareOffer(it.shareId, it.secretHex) }
                "backup-download" -> {
                    val s = (params["s"] ?: "").lowercase()
                    val a = params["a"] ?: ""
                    val r = params["r"] ?: ""
                    if (s.endsWith(".${Endpoints.dataApex}") &&
                        com.flagshipserver.app.api.ArchiveDownloadApproval.isId(a) &&
                        com.flagshipserver.app.api.ArchiveDownloadApproval.isId(r)
                    ) ApproveBackupDownload(s, a, r) else null
                }
                "transfer" -> {
                    // flagship://transfer?o=<b64url> — the custom-scheme twin of
                    // the /transfer universal link (Slice C take-over).
                    val json = params["o"]?.let { ServerTransferFlow.decodeOfferParam(it) }
                    if (json != null) TransferOffer(json) else null
                }
                "invite" -> {
                    // The box /invite page's "open in app" hand-off:
                    // https://<control host>/invite#server=<host>&k=<64hex>&a=&i=&s=
                    // (older pages: flagship://invite?… with the same params as a query).
                    // The secret is POSTed to `server`, so it must be a box on the data apex.
                    val server = (params["server"] ?: params["host"] ?: "").lowercase()
                    if (!server.endsWith(".${Endpoints.dataApex}")) return null
                    val pathSecret = if (uri.scheme == "flagship") uri.path?.trim('/').orEmpty() else ""
                    val candidate = params["k"] ?: params["secret"] ?: pathSecret
                    val secret = secretFromFragment(candidate)
                    val hex64 = Regex("^[0-9a-fA-F]{64}$")
                    val author = params["a"]?.takeIf { hex64.matches(it) }?.lowercase()
                    val invite = params["i"]?.takeIf { hex64.matches(it) }?.lowercase()
                    val ref = params["s"]?.takeIf { ServerKeys.isAppRef(it) }
                    if (secret != null) RedeemInvite(server, secret, author, invite, ref) else null
                }
                "join" -> {
                    // `/join#v=3&c=enrol&s=…&k=…` (QR pipe v3, Q01 P08): the fragment moved into the query above; carried
                    // as the bare fragment the join screen parses. Anything else is not routed.
                    val fragment = "#" + uri.encodedQuery.orEmpty()
                    if (com.flagshipserver.app.core.pq.EnrolJoinV3.parseLink(fragment) != null) JoinDevice(fragment) else null
                }
                "access" -> {
                    // flagship://access?server=<serverFqdn>&svc=<urlLabel>
                    //   &ref=<serviceRef>&page=<pageId> — the knock page's
                    // "Access site" hand-off (same-device deeplink + QR + "Get
                    // link"). server/ref/page are load-bearing (page is IN the
                    // signature); svc is display-only and may be empty.
                    val server = params["server"].orEmpty()
                    val svc = params["svc"].orEmpty()
                    val ref = params["ref"].orEmpty()
                    val page = params["page"].orEmpty()
                    if (server.isEmpty() || ref.isEmpty() || page.isEmpty()) null
                    else AuthorizeKnock(serverId = server, svc = svc, serviceRef = ref, pageId = page)
                }
                // flagship://remote?s=<sid>&k=<pk> — the QR on remote.<apex>.
                "remote" -> {
                    if (RemoteApprovalLink.parse(uri.toString()) != null) CompanionDockApproval(uri.toString()) else null
                }
                // flagship://pair-extension?s=<sid>&k=<pk> — the Firefox extension's code.
                "pair-extension" -> {
                    if (ExtensionPairLink.parse(uri.toString()) != null) CompanionDockApproval(uri.toString()) else null
                }
                "builder" -> {
                    if (params["c"].isNullOrEmpty() || BuilderPairing.parse(uri.toString()) == null) null
                    else BuilderPair(uri.toString())
                }
                "voici-sign-in" -> if (com.flagshipserver.app.core.voici.VoiciSignInLink.parse(uri.toString()) != null) VoiciSignIn(uri.toString()) else null
                "messages" -> Messages(params["conv"]?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) })
                "page-editor" -> PageEditor
                "invite-accept" -> {
                    val acceptance = InviteLink.decodeAcceptance(uri.toString())
                    if (acceptance?.serverDomain == null) null else AcceptInvite(uri.toString())
                }
                "vibecode" -> {
                    // Accept either path form `flagship://vibecode/<id>`
                    // or query form `flagship://vibecode?sessionId=<id>`.
                    val pathId = uri.path?.trim('/').orEmpty()
                    val queryId = params["sessionId"].orEmpty()
                    val id = if (pathId.isNotEmpty()) pathId else queryId
                    if (id.isEmpty()) null else VibeCodeChat(id, params["server"]?.takeIf { it.isNotEmpty() })
                }
                "install-progress" -> InstallProgress(params["serial"]?.takeIf { it.isNotEmpty() })
                "account" -> when (uri.pathSegments.firstOrNull()) {
                    "security" -> AccountSecurity
                    "devices", "re-pair" -> TrustedDevices
                    "activity" -> AccountActivity
                    else -> Settings
                }
                "settings" -> when (uri.pathSegments.firstOrNull()) {
                    "two-factor" -> AccountSecurity
                    else -> Settings
                }
                else -> null
            }
        }

        /** Pull a 64-hex capability secret from a fragment / candidate string.
         *  Accepts a bare `<64hex>`, the `k=<64hex>` form, or a LEADING bare
         *  `<64hex>` followed by other params (v2: `#<secret>&a=<authorAID>`).
         *  Mirrors the webapp's inviteSecretFromLocation + iOS secretFromFragment. */
        fun secretFromFragment(raw: String?): String? {
            var s = raw?.takeIf { it.isNotEmpty() } ?: return null
            if (s.startsWith("#")) s = s.substring(1)
            Regex("(?:^|[?&])k=([0-9a-fA-F]{64})").find(s)?.let { return it.groupValues[1].lowercase() }
            if (Regex("^[0-9a-fA-F]{64}$").matches(s)) return s.lowercase()
            // Leading bare secret with trailing params (e.g. `<secret>&a=<author>`).
            Regex("^([0-9a-fA-F]{64})(?:[&?]|$)").find(s)?.let { return it.groupValues[1].lowercase() }
            return null
        }
    }
}

class DeepLinker {
    private val _pending = MutableStateFlow<DeepLink?>(null)
    val pending: StateFlow<DeepLink?> = _pending.asStateFlow()

    fun enqueue(link: DeepLink) { _pending.value = link }

    fun consume(): DeepLink? {
        val v = _pending.value
        _pending.value = null
        return v
    }
}
