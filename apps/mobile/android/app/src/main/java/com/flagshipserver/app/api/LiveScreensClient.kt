// OkHttp-backed ScreensClient. Talks to a paired pod at
// `<server>.<user>.flagship.services` and signs every request with the
// 32-byte hex session token in the `x-flagship-session` header.
//
// MIRRORS: apps/mobile/ios/Sources/FlagshipAPI/Client/LiveScreensClient.swift
// Wire format mirrors apps/web/public/webapp/lib/api.js + the daemon
// contract in packages/server-daemon/src/screens/types.ts.

package com.flagshipserver.app.api

import com.flagshipserver.app.core.HttpException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.serialization.KSerializer
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.BufferedSource
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

class LiveScreensClient(
    private val client: OkHttpClient,
    private val store: SessionStoring,
    private val json: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
        // W10 — vibe-code pendingRequest + (legacy) VibeCodeFrame use
        // `kind` as the polymorphic discriminator; the daemon shapes
        // its JSON the same way. Default kotlinx-serialization uses
        // `type`, so we explicitly opt into `kind` here.
        classDiscriminator = "kind"
    },
) : ScreensClient {

    private val jsonMt = "application/json; charset=utf-8".toMediaType()

    private suspend fun base(): String = store.podBaseUrl.first()
        ?.trimEnd('/')
        ?: throw ScreensError.NotPaired

    private suspend fun token(): String = store.sessionToken.first()
        ?: throw ScreensError.NoSessionToken

    private val octetMt = "application/octet-stream".toMediaType()

    private suspend fun <R> request(
        path: String,
        deserializer: DeserializationStrategy<R>?,
        method: String = "GET",
        body: ByteArray? = null,
        readTimeoutSeconds: Long? = null,
        binaryBody: Boolean = false,
    ): R {
        val base = base()
        val token = token()
        val req = Request.Builder()
            .url(base + path)
            .header("x-flagship-session", token)
            .apply {
                if (body != null) {
                    val mt = if (binaryBody) octetMt else jsonMt
                    method(method, body.toRequestBody(mt))
                    header("content-type", mt.toString())
                } else {
                    method(method, null)
                }
            }
            .build()
        // Run the blocking call + body read on IO and RETURN to the caller's
        // dispatcher. The old enqueue()+suspendCoroutine resumed the
        // continuation on OkHttp's background thread, so anything the caller did
        // next on the main thread (nav.navigate / Lifecycle addObserver / a
        // Compose state write) threw "must be called on the main thread". With
        // withContext(IO) the suspend point returns on the caller's dispatcher
        // (Main, from a Compose scope.launch) — main-thread work after the call
        // is safe again.
        val (status, bytes) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val c = readTimeoutSeconds?.let {
                client.newBuilder().readTimeout(it, java.util.concurrent.TimeUnit.SECONDS).build()
            } ?: client
            c.newCall(req).execute().use { resp ->
                resp.code to (resp.body?.bytes() ?: ByteArray(0))
            }
        }
        if (status !in 200..299) throw ScreensError.Http(status, String(bytes, Charsets.UTF_8))
        // Empty-body responses (DELETE / approve / etc) map to Unit.
        @Suppress("UNCHECKED_CAST")
        if (deserializer == null) return Unit as R
        return try {
            json.decodeFromString(deserializer, String(bytes, Charsets.UTF_8))
        } catch (t: Throwable) {
            throw ScreensError.Decoding(t.message ?: "decode failed")
        }
    }

    /** A GET whose body is not JSON (a CSV download). */
    private suspend fun requestBytes(path: String, readTimeoutSeconds: Long? = null): ByteArray {
        val req = Request.Builder()
            .url(base() + path)
            .header("x-flagship-session", token())
            .get()
            .build()
        val (status, bytes) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val c = readTimeoutSeconds?.let {
                client.newBuilder().readTimeout(it, java.util.concurrent.TimeUnit.SECONDS).build()
            } ?: client
            c.newCall(req).execute().use { resp -> resp.code to (resp.body?.bytes() ?: ByteArray(0)) }
        }
        if (status !in 200..299) throw ScreensError.Http(status, String(bytes, Charsets.UTF_8))
        return bytes
    }

    /** The box's STK-signed LAN hint, or null (204: it has none to offer). */
    suspend fun lanHint(): com.flagshipserver.app.core.LanHint.Envelope? {
        val req = Request.Builder()
            .url(base() + "/api/screens/lan-hint")
            .header("x-flagship-session", token())
            .get()
            .build()
        val body = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            client.newCall(req).execute().use { resp -> if (resp.code == 200) resp.body?.string() else null }
        } ?: return null
        return json.decodeFromString(com.flagshipserver.app.core.LanHint.Envelope.serializer(), body)
    }

    /** The v2 hint with direct-access endpoints (docs/direct-access-and-domains.md), or null from a box without it. */
    suspend fun lanHintV2(): com.flagshipserver.app.core.DirectAccess.HintV2Envelope? {
        val req = Request.Builder()
            .url(base() + "/api/screens/lan-hint/v2")
            .header("x-flagship-session", token())
            .get()
            .build()
        val body = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            client.newCall(req).execute().use { resp -> if (resp.code == 200) resp.body?.string() else null }
        } ?: return null
        return json.decodeFromString(com.flagshipserver.app.core.DirectAccess.HintV2Envelope.serializer(), body)
    }

    /** `GET /api/screens/direct-access`. */
    override suspend fun directAccess(): com.flagshipserver.app.core.DirectAccess.View =
        request("/api/screens/direct-access", com.flagshipserver.app.core.DirectAccess.View.serializer())

    /** `POST /api/screens/direct-access` with an order signed by `DirectAccess.sign` behind the biometric prompt. */
    override suspend fun setDirectAccess(signed: com.flagshipserver.app.core.DirectAccess.SignedOrder): com.flagshipserver.app.core.DirectAccess.Change =
        request(
            "/api/screens/direct-access",
            com.flagshipserver.app.core.DirectAccess.Change.serializer(),
            "POST",
            json.encodeToString(com.flagshipserver.app.core.DirectAccess.SignedOrder.serializer(), signed).toByteArray(),
        )

    override suspend fun overlayPunch(offer: kotlinx.serialization.json.JsonObject): kotlinx.serialization.json.JsonElement? =
        request(
            com.flagshipserver.app.core.overlay.OverlayPunch.PATH,
            kotlinx.serialization.json.JsonElement.serializer(),
            "POST",
            kotlinx.serialization.json.JsonObject(mapOf("offer" to offer)).toString().toByteArray(),
        )

    override suspend fun strangerDirect(): com.flagshipserver.app.core.overlay.OverlayStranger.View =
        request(com.flagshipserver.app.core.overlay.OverlayStranger.PATH, com.flagshipserver.app.core.overlay.OverlayStranger.View.serializer())

    override suspend fun setStrangerDirect(signed: com.flagshipserver.app.core.overlay.OverlayStranger.SignedOrder): com.flagshipserver.app.core.overlay.OverlayStranger.Change =
        request(
            com.flagshipserver.app.core.overlay.OverlayStranger.PATH,
            com.flagshipserver.app.core.overlay.OverlayStranger.Change.serializer(),
            "POST",
            json.encodeToString(com.flagshipserver.app.core.overlay.OverlayStranger.SignedOrder.serializer(), signed).toByteArray(),
        )

    override suspend fun serverDetail(): ServerDetailResponse =
        request("/api/screens/server-detail", ServerDetailResponse.serializer())

    override suspend fun outboundProxy(): OutboundProxySummary =
        request(com.flagshipserver.app.core.BoxProxyProtocol.PATH, OutboundProxySummary.serializer())

    override suspend fun outboundProxySet(req: OutboundProxySetRequest): OutboundProxySetResponse {
        val body = json.encodeToString(OutboundProxySetRequest.serializer(), req).toByteArray()
        // The box tests the proxy before it answers, which can take a while.
        return request(
            com.flagshipserver.app.core.BoxProxyProtocol.PATH, OutboundProxySetResponse.serializer(), "POST", body,
            readTimeoutSeconds = 60,
        )
    }

    override suspend fun serverUpdates(refresh: Boolean): ReleaseCatalogResponse =
        request(
            if (refresh) "/api/screens/updates?refresh=1" else "/api/screens/updates",
            ReleaseCatalogResponse.serializer(),
        )

    override suspend fun appsList(): AppsListResponse =
        request("/api/screens/apps-list", AppsListResponse.serializer())

    override suspend fun appDetail(serviceId: String): AppDetailResponse =
        request("/api/screens/app-detail/$serviceId", AppDetailResponse.serializer())

    override suspend fun marketplaceBrowse(): MarketplaceBrowseResponse =
        request("/api/screens/marketplace-browse", MarketplaceBrowseResponse.serializer())

    /** Public-listing fetch from `.com` (no auth, cross-origin from the pod).
     *  Mirrors the iOS Live impl + the webapp's `fetchListing`; returns the
     *  full `manifestJson` the daemon needs to install. */
    override suspend fun marketplaceFetchListing(creator: String, slug: String): MarketplaceListingDetail {
        val encCreator = java.net.URLEncoder.encode(creator, "UTF-8")
        val encSlug = java.net.URLEncoder.encode(slug, "UTF-8")
        val req = Request.Builder()
            .url("https://flagshipserver.com/api/marketplace/$encCreator/$encSlug")
            .get()
            .build()
        val resp = suspendCoroutine<okhttp3.Response> { cont ->
            client.newCall(req).enqueue(object : okhttp3.Callback {
                override fun onFailure(call: okhttp3.Call, e: IOException) { cont.resumeWithException(e) }
                override fun onResponse(call: okhttp3.Call, response: okhttp3.Response) { cont.resume(response) }
            })
        }
        val status = resp.code
        val bytes = resp.body?.bytes() ?: ByteArray(0)
        resp.close()
        if (status !in 200..299) throw ScreensError.Http(status, String(bytes, Charsets.UTF_8))
        return try {
            // .com wraps the listing under `listing` with snake_case keys; map
            // it into the flat detail the VM consumes.
            val env = json.decodeFromString(ComListingEnvelope.serializer(), String(bytes, Charsets.UTF_8))
            val l = env.listing
            MarketplaceListingDetail(
                creator = l.creator,
                slug = l.slug,
                title = l.name,
                summary = l.tagline,
                manifestJson = l.manifestJson,
                manifestHash = l.manifestHash,
            )
        } catch (t: Throwable) {
            throw ScreensError.Decoding(t.message ?: "decode failed")
        }
    }

    /** POST `<podBaseUrl>/api/services` with the IRK-signed install envelope.
     *  Mirrors the iOS `installFromMarketplace` byte-for-byte: same path, same
     *  `{request, signature}` shape, same response keys. */
    override suspend fun installFromMarketplace(envelope: InstallServiceEnvelope): InstallServiceResponse {
        val body = json.encodeToString(InstallServiceEnvelope.serializer(), envelope).toByteArray()
        return request("/api/services", InstallServiceResponse.serializer(), "POST", body)
    }

    override suspend fun vibeCodeStart(req: VibeCodeStartRequest): VibeCodeStartResponse {
        val body = json.encodeToString(VibeCodeStartRequest.serializer(), req).toByteArray()
        return request("/api/screens/vibe-code/start", VibeCodeStartResponse.serializer(), "POST", body)
    }

    override suspend fun vibeCodeStatus(sessionId: String): VibeCodeStatusResponse =
        request("/api/screens/vibe-code/$sessionId", VibeCodeStatusResponse.serializer())

    override suspend fun browserTabsList(serviceId: String): BrowserTabsListResponse =
        request("/api/screens/browser-tabs/list/$serviceId", BrowserTabsListResponse.serializer())

    override suspend fun pairedSessionsList(): PairedSessionsListResponse =
        request("/api/screens/paired-sessions/list", PairedSessionsListResponse.serializer())

    override suspend fun revokePairedSession(tokenPrefix: String) {
        request<Unit>("/api/screens/paired-sessions/$tokenPrefix", null, "DELETE")
    }

    override suspend fun ordersSend(req: OrdersSendRequest): OrdersSendResponse {
        val body = json.encodeToString(OrdersSendRequest.serializer(), req).toByteArray()
        return request("/api/screens/orders/send", OrdersSendResponse.serializer(), "POST", body)
    }

    override suspend fun urlControllerOwned(): UrlControllerOwnedResponse =
        request("/api/screens/url-controller/owned", UrlControllerOwnedResponse.serializer())

    override suspend fun urlControllerClaim(req: UrlControllerClaimRequest): UrlControllerClaimResponse {
        val body = json.encodeToString(UrlControllerClaimRequest.serializer(), req).toByteArray()
        return request("/api/screens/url-controller/claim", UrlControllerClaimResponse.serializer(), "POST", body)
    }

    override suspend fun appBackupStart(req: AppBackupStartRequest): AppBackupStartResponse {
        val body = json.encodeToString(AppBackupStartRequest.serializer(), req).toByteArray()
        return request("/api/screens/app-backup/start", AppBackupStartResponse.serializer(), "POST", body)
    }

    override suspend fun appBackupFetch(fetchPath: String): ByteArray {
        if (!fetchPath.startsWith("/api/backups/")) throw ScreensError.Decoding("unexpected backup path")
        return requestBytes(fetchPath, readTimeoutSeconds = 300)
    }

    override suspend fun serverMetrics(podId: String): ServerMetricsResponse =
        request("/api/screens/server-metrics/$podId", ServerMetricsResponse.serializer())

    override suspend fun verifyCustomDomain(req: VerifyCustomDomainRequest): VerifyCustomDomainResponse {
        val body = json.encodeToString(VerifyCustomDomainRequest.serializer(), req).toByteArray()
        return request("/api/screens/url-controller/verify", VerifyCustomDomainResponse.serializer(), "POST", body)
    }

    override suspend fun postRecoveryStatus(): PostRecoveryStatusResponse =
        request("/api/screens/post-recovery/status", PostRecoveryStatusResponse.serializer())

    override suspend fun accountKeyStatus(): AccountKeyStatusResponse =
        request("/api/screens/account-key/status", AccountKeyStatusResponse.serializer())

    override suspend fun serviceEnvList(appId: String): ServiceEnvListResponse =
        request("/api/screens/services/$appId/env", ServiceEnvListResponse.serializer())

    override suspend fun serviceEnvSet(appId: String, req: ServiceEnvSetRequest): ServiceEnvOpResponse {
        val body = json.encodeToString(ServiceEnvSetRequest.serializer(), req).toByteArray()
        return request("/api/screens/services/$appId/env/set", ServiceEnvOpResponse.serializer(), "POST", body)
    }

    override suspend fun serviceEnvUnset(appId: String, req: ServiceEnvUnsetRequest): ServiceEnvOpResponse {
        val body = json.encodeToString(ServiceEnvUnsetRequest.serializer(), req).toByteArray()
        return request("/api/screens/services/$appId/env/unset", ServiceEnvOpResponse.serializer(), "POST", body)
    }

    override suspend fun vibeCodeSessionState(sessionId: String): VibeCodeSessionPublicState =
        request("/api/screens/llm/sessions/$sessionId", VibeCodeSessionPublicState.serializer())

    override suspend fun aiModels(credential: BuildCredential?): AiModelsResponse {
        val body = json.encodeToString(AiModelsRequest.serializer(), AiModelsRequest(credential)).toByteArray()
        return request("/api/screens/ai/models", AiModelsResponse.serializer(), "POST", body)
    }

    override suspend fun vibeCodeSessionReply(sessionId: String, req: VibeCodeReplyRequest): VibeCodeReplyResponse {
        val body = json.encodeToString(VibeCodeReplyRequest.serializer(), req).toByteArray()
        return request("/api/screens/llm/sessions/$sessionId/reply", VibeCodeReplyResponse.serializer(), "POST", body)
    }

    override suspend fun vibeCodeDeploy(sessionId: String): BuildDeployResponse {
        // The scratch deploy trigger is the daemon's legacy
        // `/api/llm/sessions/<id>/deploy` (paired-session gated, same
        // `x-flagship-session` auth the `request` helper applies) — the screens
        // BFF has no deploy route, and the WS stream is a pure relay. The vibe
        // session registry is shared between the screens-BFF start and this
        // legacy handler, so a session started via /api/screens/vibe-code/start
        // is deployable here. The server answers only once `docker build` and the
        // install finish, which takes minutes, not the client's 60 s default.
        return request(
            "/api/llm/sessions/$sessionId/deploy", BuildDeployResponse.serializer(), "POST", "{}".toByteArray(),
            readTimeoutSeconds = 15 * 60,
        )
    }

    override suspend fun vibeCodeDeployStart(sessionId: String, credential: BuildCredential?): VibeCodeDeployReply =
        // A current box answers 202 at once; an older one ignores `background`
        // and answers when the install is done, hence the long read timeout.
        request(
            "/api/llm/sessions/$sessionId/deploy", VibeCodeDeployReply.serializer(), "POST",
            json.encodeToString(VibeCodeDeployBody.serializer(), VibeCodeDeployBody(true, credential)).toByteArray(),
            readTimeoutSeconds = 15 * 60,
        )

    @kotlinx.serialization.Serializable
    private data class VibeCodeDeployBody(val background: Boolean, val credential: BuildCredential? = null)

    private fun servicePath(serviceId: String): String =
        "/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}"

    override suspend fun serviceAccess(serviceId: String): AppAccessState =
        request("${servicePath(serviceId)}/access", AppAccessState.serializer())

    override suspend fun serviceAccessSet(serviceId: String, req: AppAccessSetRequest): AppAccessSetResponse {
        val body = json.encodeToString(AppAccessSetRequest.serializer(), req).toByteArray()
        return request("${servicePath(serviceId)}/access", AppAccessSetResponse.serializer(), "POST", body)
    }

    override suspend fun serviceAccessDismiss(serviceId: String, host: String) {
        val body = json.encodeToString(AppAccessDismissRequest.serializer(), AppAccessDismissRequest(host)).toByteArray()
        request<Unit>("${servicePath(serviceId)}/access/dismiss", null, "POST", body)
    }

    override suspend fun serviceAccessDraftDismiss(serviceId: String) {
        request<Unit>("${servicePath(serviceId)}/access/draft/dismiss", null, "POST", "{}".toByteArray())
    }

    /** A path segment for a store or table name: percent-encoded, spaces as %20
     *  (the box decodes with decodeURIComponent, which keeps a `+`). */
    private fun segment(s: String): String = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun dbPath(serviceId: String, store: String): String = "${servicePath(serviceId)}/db/${segment(store)}"

    override suspend fun serviceDb(serviceId: String): AppDbOverview =
        request("${servicePath(serviceId)}/db", AppDbOverview.serializer())

    override suspend fun serviceDbTable(serviceId: String, store: String, table: String, offset: Int, limit: Int): AppDbRows =
        request("${dbPath(serviceId, store)}/tables/${segment(table)}?offset=$offset&limit=$limit", AppDbRows.serializer())

    override suspend fun serviceDbExportCsv(serviceId: String, store: String, table: String): ByteArray =
        requestBytes("${dbPath(serviceId, store)}/tables/${segment(table)}/export.csv", readTimeoutSeconds = 120)

    override suspend fun serviceDbQuery(serviceId: String, store: String, req: AppDbQueryRequest): AppDbQueryResult {
        val body = json.encodeToString(AppDbQueryRequest.serializer(), req).toByteArray()
        return request("${dbPath(serviceId, store)}/query", AppDbQueryResult.serializer(), "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun appMembers(serviceId: String): AppMembersResponse =
        request("${servicePath(serviceId)}/members", AppMembersResponse.serializer())

    override suspend fun setAppRank(serviceId: String, req: AppRankRequest): AppRankResponse {
        val body = json.encodeToString(AppRankRequest.serializer(), req).toByteArray()
        return request("${servicePath(serviceId)}/members/rank", AppRankResponse.serializer(), "POST", body)
    }

    override suspend fun appListScope(serviceId: String): AppListScopeState =
        request("${servicePath(serviceId)}/list-scope", AppListScopeState.serializer())

    override suspend fun setAppListScope(serviceId: String, req: AppListScopeRequest): AppListScopeState {
        val body = json.encodeToString(AppListScopeRequest.serializer(), req).toByteArray()
        return request("${servicePath(serviceId)}/list-scope", AppListScopeState.serializer(), "POST", body)
    }

    override suspend fun accessListsSummary(): AccessListsSummary =
        request("/api/screens/access-lists/summary", AccessListsSummary.serializer())

    override suspend fun serviceApiKeys(serviceId: String): AppApiKeysResponse =
        request("${servicePath(serviceId)}/api-keys", AppApiKeysResponse.serializer())

    override suspend fun serviceApiKeyCreate(serviceId: String, req: AppApiKeyCreateRequest): AppApiKeyCreateResponse {
        val body = json.encodeToString(AppApiKeyCreateRequest.serializer(), req).toByteArray()
        return request("${servicePath(serviceId)}/api-keys", AppApiKeyCreateResponse.serializer(), "POST", body)
    }

    override suspend fun serviceApiKeyRevoke(serviceId: String, keyId: String) {
        request<Unit>(
            "${servicePath(serviceId)}/api-keys/${java.net.URLEncoder.encode(keyId, "UTF-8")}",
            null,
            "DELETE",
        )
    }

    override suspend fun accessRequests(): AccessRequestsResponse =
        request("/api/screens/access-requests", AccessRequestsResponse.serializer())

    override suspend fun chatRequests(): ChatRequestsResponse =
        request("/api/screens/chat/requests", ChatRequestsResponse.serializer())

    override suspend fun chatAnswer(body: ChatAnswerBody) {
        val bytes = json.encodeToString(ChatAnswerBody.serializer(), body).toByteArray()
        request<Unit>("/api/screens/chat/answer", null, "POST", bytes)
    }

    override suspend fun chatAlwaysRevoke(app: ChatAppIdentity, sender: ChatAppIdentity?): ChatAlwaysRevokeResponse {
        val bytes = json.encodeToString(ChatAlwaysRevokeBody.serializer(), ChatAlwaysRevokeBody(app.author, app.slug, sender)).toByteArray()
        return request("/api/screens/chat/always/revoke", ChatAlwaysRevokeResponse.serializer(), "POST", bytes)
    }

    override suspend fun browserGrantRequests(): BrowserGrantRequestsResponse =
        request("/api/browser/owner/grant-requests", BrowserGrantRequestsResponse.serializer())

    override suspend fun browserGrantAnswer(body: BrowserGrantAnswerBody) {
        val bytes = json.encodeToString(BrowserGrantAnswerBody.serializer(), body).toByteArray()
        request<Unit>("/api/browser/owner/grant-requests/answer", null, "POST", bytes)
    }

    override suspend fun browserGrants(serviceId: String?): OwnerBrowserGrantsResponse =
        request(
            "/api/browser/owner/grants" + (serviceId?.let { "?serviceId=" + java.net.URLEncoder.encode(it, "UTF-8") } ?: ""),
            OwnerBrowserGrantsResponse.serializer(),
        )

    override suspend fun browserGrantRevoke(body: BrowserGrantRevokeBody) {
        val bytes = json.encodeToString(BrowserGrantRevokeBody.serializer(), body).toByteArray()
        request<Unit>("/api/browser/owner/grants/revoke", null, "POST", bytes)
    }

    override suspend fun accessAlerts(): AccessAlertsSetting =
        request("/api/screens/settings/access-alerts", AccessAlertsSetting.serializer())

    override suspend fun accessAlertsSet(enabled: Boolean): AccessAlertsSetting {
        val body = json.encodeToString(AccessAlertsBody.serializer(), AccessAlertsBody(enabled)).toByteArray()
        return request("/api/screens/settings/access-alerts", AccessAlertsSetting.serializer(), "POST", body)
    }

    @kotlinx.serialization.Serializable
    private data class AccessAlertsBody(val enabled: Boolean)

    override suspend fun updateReports(): UpdateReportsSetting =
        request("/api/update-reports", UpdateReportsSetting.serializer())

    override suspend fun updateReportsSet(share: Boolean): UpdateReportsSetting {
        val body = json.encodeToString(UpdateReportsBody.serializer(), UpdateReportsBody(share)).toByteArray()
        return request("/api/update-reports", UpdateReportsSetting.serializer(), "POST", body)
    }

    @kotlinx.serialization.Serializable
    private data class UpdateReportsBody(val share: Boolean)

    override suspend fun serviceEgressSet(serviceId: String, req: AppEgressRequest): AppEgressResponse {
        val body = json.encodeToString(AppEgressRequest.serializer(), req).toByteArray()
        return request(
            "/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/egress",
            AppEgressResponse.serializer(), "POST", body,
        )
    }

    override suspend fun boxFqdn(): String? =
        store.podBaseUrl.first()?.toHttpUrlOrNull()?.host

    override suspend fun deliverServerOrder(wire: com.flagshipserver.app.core.ServerOrderWire): ServerOrderDeliveryResponse {
        val body = json.encodeToString(com.flagshipserver.app.core.ServerOrderWire.serializer(), wire).toByteArray()
        return request("/api/screens/server-order", ServerOrderDeliveryResponse.serializer(), "POST", body)
    }

    override suspend fun postServing(body: BoxServingPost): BoxServingAck =
        request("/api/screens/serving", BoxServingAck.serializer(), "POST", json.encodeToString(BoxServingPost.serializer(), body).toByteArray())

    override suspend fun serverWildcardGrantGranted(): Boolean =
        request("/api/screens/server-wildcard-grant", WildcardGrantStatus.serializer()).granted

    override suspend fun postServerWildcardGrant(issuedAt: Long, signatureHex: String) {
        val body = json.encodeToString(WildcardGrantBody.serializer(), WildcardGrantBody(issuedAt, signatureHex)).toByteArray()
        request("/api/screens/server-wildcard-grant", WildcardGrantAck.serializer(), "POST", body)
    }

    @kotlinx.serialization.Serializable
    private data class WildcardGrantStatus(val granted: Boolean = false)

    @kotlinx.serialization.Serializable
    private data class WildcardGrantBody(val issuedAt: Long, val signature: String)

    @kotlinx.serialization.Serializable
    private data class WildcardGrantAck(val ok: Boolean = false, val restarting: Boolean = false)

    override suspend fun debugAccessGrant(bodyJson: String): DebugAccessChangeResponse =
        request("/api/screens/debug-access", DebugAccessChangeResponse.serializer(), "POST", bodyJson.toByteArray())

    override suspend fun stackStatus(): StackStatus = request("/api/stack", StackStatus.serializer())

    override suspend fun stackSwitch(body: StackSwitchBody): StackSwitchReply =
        request("/api/stack/switch", StackSwitchReply.serializer(), "POST", json.encodeToString(StackSwitchBody.serializer(), body).toByteArray())

    override suspend fun accelerators(): AcceleratorsView = request("/api/screens/accelerators", AcceleratorsView.serializer())

    override suspend fun stopAccelerator(allocationId: String) {
        val body = kotlinx.serialization.json.buildJsonObject { put("allocationId", kotlinx.serialization.json.JsonPrimitive(allocationId)) }
        request<Unit>("/api/screens/accelerators/stop", null, "POST", body.toString().toByteArray())
    }

    override suspend fun approveGpu(body: GpuApprovalBody) {
        // trustDomain and ownerConsent go as null, never left out: the box reads the exact terms it listed.
        val withNulls = kotlinx.serialization.json.Json { encodeDefaults = true }
        request<Unit>("/api/screens/accelerators/approvals", null, "POST", withNulls.encodeToString(GpuApprovalBody.serializer(), body).toByteArray())
    }

    override suspend fun withdrawGpuApproval(body: GpuApprovalWithdrawBody) {
        request<Unit>("/api/screens/accelerators/approvals/withdraw", null, "POST", json.encodeToString(GpuApprovalWithdrawBody.serializer(), body).toByteArray())
    }

    override suspend fun localAi(): LocalAiView = request("/api/screens/local-ai", LocalAiView.serializer())

    override suspend fun localAiJob(jobId: String): LocalAiJobDetail =
        request("/api/screens/local-ai/jobs/${segment(jobId)}", LocalAiJobDetail.serializer())

    override suspend fun localAiSettings(useGpu: Boolean?, serveModel: String?, clearServeModel: Boolean) {
        val body = kotlinx.serialization.json.buildJsonObject {
            if (useGpu != null) put("useGpu", kotlinx.serialization.json.JsonPrimitive(useGpu))
            if (clearServeModel) put("serveModel", kotlinx.serialization.json.JsonNull)
            else if (serveModel != null) put("serveModel", kotlinx.serialization.json.JsonPrimitive(serveModel))
        }
        request<Unit>("/api/screens/local-ai/settings", null, "POST", body.toString().toByteArray())
    }

    override suspend fun localAiModel(action: String, modelId: String) {
        require(action in setOf("download", "cancel", "delete"))
        val body = kotlinx.serialization.json.buildJsonObject { put("modelId", kotlinx.serialization.json.JsonPrimitive(modelId)) }
        request<Unit>("/api/screens/local-ai/models/$action", null, "POST", body.toString().toByteArray())
    }

    override suspend fun localAiService(start: Boolean, modelId: String?) {
        val body = kotlinx.serialization.json.buildJsonObject { if (start && modelId != null) put("modelId", kotlinx.serialization.json.JsonPrimitive(modelId)) }
        request<Unit>("/api/screens/local-ai/service/${if (start) "start" else "stop"}", null, "POST", body.toString().toByteArray())
    }

    override suspend fun localAiTrain(body: LocalAiTrainBody) {
        request<Unit>("/api/screens/local-ai/train", null, "POST", json.encodeToString(LocalAiTrainBody.serializer(), body).toByteArray())
    }

    override suspend fun localAiJobAction(action: String, jobId: String) {
        require(action in setOf("cancel", "resume", "delete"))
        val body = kotlinx.serialization.json.buildJsonObject { put("jobId", kotlinx.serialization.json.JsonPrimitive(jobId)) }
        request<Unit>("/api/screens/local-ai/jobs/$action", null, "POST", body.toString().toByteArray())
    }

    override suspend fun localAiGrant(body: LocalAiGrantBody) {
        request<Unit>("/api/screens/local-ai/apps/grant", null, "POST", json.encodeToString(LocalAiGrantBody.serializer(), body).toByteArray())
    }

    override suspend fun servicePermissions(serviceId: String): com.flagshipserver.app.core.ServicePermissions =
        request("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/permissions", com.flagshipserver.app.core.ServicePermissions.serializer())

    override suspend fun revokeServicePermission(serviceId: String, grantId: String?): com.flagshipserver.app.core.PermissionRevokeResult {
        val body = json.encodeToString(com.flagshipserver.app.core.PermissionRevokeBody.serializer(), com.flagshipserver.app.core.PermissionRevokeBody(grantId)).toByteArray()
        return request("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/permissions/revoke", com.flagshipserver.app.core.PermissionRevokeResult.serializer(), "POST", body)
    }

    override suspend fun restoredAccessDrafts(): com.flagshipserver.app.core.RestoredAccessList =
        request("/api/screens/restored-access", com.flagshipserver.app.core.RestoredAccessList.serializer())

    override suspend fun approveRestoredAccess(body: com.flagshipserver.app.core.RestoredAccessApproveBody) {
        request<Unit>("/api/service-access/restored", null, "POST", json.encodeToString(com.flagshipserver.app.core.RestoredAccessApproveBody.serializer(), body).toByteArray())
    }

    override suspend fun discardRestoredAccess(serviceRef: String) {
        request<Unit>("/api/screens/restored-access/discard", null, "POST", json.encodeToString(com.flagshipserver.app.core.RestoredDiscardBody.serializer(), com.flagshipserver.app.core.RestoredDiscardBody(serviceRef)).toByteArray())
    }

    override suspend fun updateMode(serviceId: String): com.flagshipserver.app.core.UpdateModeState =
        request("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/update-mode", com.flagshipserver.app.core.UpdateModeState.serializer())

    override suspend fun setUpdateMode(serviceId: String, mode: String) {
        request<Unit>("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/update-mode", null, "POST", json.encodeToString(com.flagshipserver.app.core.UpdateModeBody.serializer(), com.flagshipserver.app.core.UpdateModeBody(mode)).toByteArray())
    }

    override suspend fun companionDelegations(sessionId: String): com.flagshipserver.app.core.CompanionDelegationList =
        request("/api/screens/companion-delegation?sessionId=${java.net.URLEncoder.encode(sessionId, "UTF-8")}", com.flagshipserver.app.core.CompanionDelegationList.serializer())

    override suspend fun allowCompanionBuild(body: com.flagshipserver.app.core.CompanionDelegationBody) {
        request<Unit>("/api/screens/companion-delegation", null, "POST", json.encodeToString(com.flagshipserver.app.core.CompanionDelegationBody.serializer(), body).toByteArray())
    }

    override suspend fun endCompanionDelegation(sessionId: String, serviceRef: String) {
        request<Unit>("/api/screens/companion-delegation", null, "DELETE", json.encodeToString(com.flagshipserver.app.core.CompanionDelegationEnd.serializer(), com.flagshipserver.app.core.CompanionDelegationEnd(sessionId, serviceRef)).toByteArray())
    }

    override suspend fun securitySliver(): com.flagshipserver.app.core.SecuritySliverResponse =
        request("/api/screens/security-sliver", com.flagshipserver.app.core.SecuritySliverResponse.serializer())

    override suspend fun publisherState(serviceId: String): com.flagshipserver.app.core.WaitingPublisherResponse =
        request("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/publisher", com.flagshipserver.app.core.WaitingPublisherResponse.serializer())

    override suspend fun trustPublisher(serviceId: String, trust: com.flagshipserver.app.core.PublisherTrust, signatureHex: String) {
        val body = json.encodeToString(com.flagshipserver.app.core.PublisherTrustBody.serializer(), com.flagshipserver.app.core.PublisherTrustBody(trust, signatureHex)).toByteArray()
        request<Unit>("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/publisher/trust", null, "POST", body)
    }

    override suspend fun rejectPublisher(serviceId: String) {
        request<Unit>("/api/screens/services/${java.net.URLEncoder.encode(serviceId, "UTF-8")}/publisher/reject", null, "POST", "{}".toByteArray())
    }

    override suspend fun debugAccessRevoke(bodyJson: String): DebugAccessChangeResponse =
        request("/api/screens/debug-access/revoke", DebugAccessChangeResponse.serializer(), "POST", bodyJson.toByteArray())

    override suspend fun releaseBox(bodyJson: String) {
        request<Unit>("/api/screens/box-release", null, "POST", bodyJson.toByteArray())
    }

    override suspend fun serviceCopy(req: AppCopyRequest): AppCopyResponse {
        val body = json.encodeToString(AppCopyRequest.serializer(), req).toByteArray()
        return request("/api/screens/services/copy", AppCopyResponse.serializer(), "POST", body)
    }

    override suspend fun serviceCopies(): AppCopiesResponse =
        request("/api/screens/services/copies", AppCopiesResponse.serializer())

    override suspend fun serverArchiveStart(req: ServerArchiveStartRequest) {
        val body = json.encodeToString(ServerArchiveStartRequest.serializer(), req).toByteArray()
        request<Unit>("/api/screens/server-archive/start", null, "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun serverArchiveStatus(): ServerArchiveStatus? =
        request("/api/screens/server-archive", ServerArchiveStatusResponse.serializer()).archive

    override suspend fun serverArchiveBundleChunk(offset: Long): ByteArray =
        requestBytes("/api/screens/server-archive/bundle?offset=$offset", readTimeoutSeconds = 300)

    override suspend fun serverArchiveForget() {
        request<Unit>("/api/screens/server-archive", null, "DELETE", null, readTimeoutSeconds = 30)
    }

    override suspend fun serverArchiveApprove(req: ServerArchiveApproveRequest) {
        val body = json.encodeToString(ServerArchiveApproveRequest.serializer(), req).toByteArray()
        request<Unit>("/api/screens/server-archive/approve", null, "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun serverRestoreStart(req: ServerRestoreStartRequest): ServerRestoreStartResponse {
        val body = json.encodeToString(ServerRestoreStartRequest.serializer(), req).toByteArray()
        return request("/api/screens/server-restore/start", ServerRestoreStartResponse.serializer(), "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun serverRestoreChunk(offset: Long, data: ByteArray) {
        request<Unit>("/api/screens/server-restore/chunk?offset=$offset", null, "POST", data, readTimeoutSeconds = 300, binaryBody = true)
    }

    override suspend fun serverRestoreCommit(req: ServerRestoreCommitRequest) {
        val body = json.encodeToString(ServerRestoreCommitRequest.serializer(), req).toByteArray()
        request<Unit>("/api/screens/server-restore/commit", null, "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun serverRestoreStatus(): ServerRestoreStatusResponse =
        request("/api/screens/server-restore", ServerRestoreStatusResponse.serializer())

    private val savedPath = "/api/screens/server-archive/backups"

    private val mergePath = "/api/screens/server-restore-merge"

    override suspend fun restoreMergeStatus(): RestoreMergeView =
        request(mergePath, RestoreMergeView.serializer())

    override suspend fun restoreMergeStage(req: RestoreMergeStageRequest): RestoreMergeStarted {
        val body = json.encodeToString(RestoreMergeStageRequest.serializer(), req).toByteArray()
        return request("$mergePath/stage", RestoreMergeStarted.serializer(), "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun restoreMergeChunk(offset: Long, data: ByteArray) {
        request<Unit>("$mergePath/chunk?offset=$offset", null, "POST", data, readTimeoutSeconds = 300, binaryBody = true)
    }

    override suspend fun restoreMergeCommit(keyHex: String) {
        val body = json.encodeToString(ServerRestoreCommitRequest.serializer(), ServerRestoreCommitRequest(keyHex)).toByteArray()
        request<Unit>("$mergePath/commit", null, "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun restoreMergePlan(req: RestoreMergePlanRequest) {
        val body = json.encodeToString(RestoreMergePlanRequest.serializer(), req).toByteArray()
        request<Unit>("$mergePath/plan", null, "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun restoreMergeCancel() {
        request<Unit>("$mergePath/cancel", null, "POST", "{}".toByteArray(), readTimeoutSeconds = 30)
    }

    override suspend fun restoreMergeUndo(req: RestoreMergeUndoRequest) {
        val body = json.encodeToString(RestoreMergeUndoRequest.serializer(), req).toByteArray()
        request<Unit>("$mergePath/undo", null, "POST", body, readTimeoutSeconds = 120)
    }

    override suspend fun savedBackupFile(archiveId: String): ByteArray =
        requestBytes("$savedPath/$archiveId/backup-file", readTimeoutSeconds = 60)


    override suspend fun savedBackups(): SavedBackupsView =
        request(savedPath, SavedBackupsView.serializer())

    override suspend fun putBackupSchedule(schedule: BackupSchedule): SavedBackupsView {
        val body = json.encodeToString(BackupSchedule.serializer(), schedule).toByteArray()
        return request("$savedPath/schedule", SavedBackupsView.serializer(), "PUT", body, readTimeoutSeconds = 30)
    }

    override suspend fun depositBackupKeys(req: BackupKeysRequest): SavedBackupsView {
        val body = json.encodeToString(BackupKeysRequest.serializer(), req).toByteArray()
        return request("$savedPath/keys", SavedBackupsView.serializer(), "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun runBackupNow(): BackupRunResponse =
        request("$savedPath/run", BackupRunResponse.serializer(), "POST", ByteArray(0), readTimeoutSeconds = 30)

    override suspend fun savedBackupBundleChunk(archiveId: String, offset: Long): ByteArray =
        requestBytes("$savedPath/$archiveId/bundle?offset=$offset", readTimeoutSeconds = 300)

    override suspend fun savedBackupLink(archiveId: String): SavedBackupLink =
        request("$savedPath/$archiveId/link", SavedBackupLink.serializer(), "POST", ByteArray(0), readTimeoutSeconds = 30)

    override suspend fun deleteSavedBackup(archiveId: String): SavedBackupsView =
        request("$savedPath/$archiveId", SavedBackupsView.serializer(), "DELETE", null, readTimeoutSeconds = 30)

    override suspend fun backupPolicy(): BackupPolicyView =
        request("/api/screens/backup-policy", BackupPolicyView.serializer())

    override suspend fun setBackupPolicy(req: BackupPolicyRequest): BackupPolicyView {
        val body = json.encodeToString(BackupPolicyRequest.serializer(), req).toByteArray()
        return request("/api/screens/backup-policy", BackupPolicyView.serializer(), "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun boxVault(): kotlinx.serialization.json.JsonObject =
        request("/api/screens/vault", kotlinx.serialization.json.JsonObject.serializer())

    override suspend fun setBoxVault(vaultId: String, slot: String): kotlinx.serialization.json.JsonObject {
        val body = kotlinx.serialization.json.buildJsonObject {
            put("vaultId", kotlinx.serialization.json.JsonPrimitive(vaultId))
            put("slot", kotlinx.serialization.json.JsonPrimitive(slot))
        }.toString().toByteArray()
        return request("/api/screens/vault/config", kotlinx.serialization.json.JsonObject.serializer(), "POST", body, readTimeoutSeconds = 30)
    }

    override suspend fun clusterHeld(): ClusterHeldCopies =
        request("/api/screens/cluster-backup/held", ClusterHeldCopies.serializer())

    override suspend fun clusterHeldChunk(source: String, archiveId: String, offset: Long): ByteArray =
        requestBytes("/api/screens/cluster-backup/held/${segment(source)}/${segment(archiveId)}/bundle?offset=$offset", readTimeoutSeconds = 300)

    override suspend fun boxActivity(limit: Int, before: Int?): List<BoxActivityEntry> {
        val q = if (before != null) "&before=$before" else ""
        return request("/api/screens/activity?limit=$limit$q", BoxActivityResponse.serializer()).entries
    }

    override suspend fun uninstallService(serviceId: String, body: UninstallServiceBody) {
        val bytes = json.encodeToString(UninstallServiceBody.serializer(), body).toByteArray()
        request<Unit>("/api/services/${segment(serviceId)}", null, "DELETE", bytes)
    }

    override suspend fun vibeCodeSessions(): VibeCodeSessionsResponse =
        request("/api/llm/sessions", VibeCodeSessionsResponse.serializer())

    override suspend fun vibeCodeNameCheck(name: String): VibeCodeNameCheck =
        VibeCodeNameCheck.tooLong(name) ?: try {
            request(
                "/api/screens/vibe-code/name-check?name=${java.net.URLEncoder.encode(name, "UTF-8")}",
                VibeCodeNameCheck.serializer(),
            )
        } catch (e: ScreensError.Http) {
            if (e.status == 404) VibeCodeNameCheck.Unknown else throw e
        }

    override suspend fun vibeCodeDiscard(sessionId: String) {
        request(
            "/api/llm/sessions/${java.net.URLEncoder.encode(sessionId, "UTF-8")}/discard",
            DiscardResponse.serializer(), "POST", "{}".toByteArray(),
        )
    }

    @kotlinx.serialization.Serializable
    private data class DiscardResponse(val ok: Boolean = false)

    override suspend fun adapterReport(serviceId: String, detail: String) {
        val body = json.encodeToString(AdapterReportRequest.serializer(), AdapterReportRequest(detail)).toByteArray()
        request(
            "/api/screens/adapter-report/${java.net.URLEncoder.encode(serviceId, "UTF-8")}",
            DiscardResponse.serializer(), "POST", body,
        )
    }

    @kotlinx.serialization.Serializable
    private data class AdapterReportRequest(val detail: String)

    override suspend fun peerBackupStatus(): PeerBackupStatusResponse =
        request("/api/screens/peer-backup/status", PeerBackupStatusResponse.serializer())

    override suspend fun peerBackupToggle(participate: Boolean): PeerBackupStatusResponse {
        val body = json.encodeToString(
            PeerBackupToggleRequest.serializer(),
            PeerBackupToggleRequest(participate = participate),
        ).toByteArray()
        return request("/api/screens/peer-backup/toggle", PeerBackupStatusResponse.serializer(), "POST", body)
    }

    override suspend fun peerBackupRoot(req: PeerRootRequest): PeerRootSummary {
        val body = json.encodeToString(PeerRootRequest.serializer(), req).toByteArray()
        return request("/api/screens/peer-backup/root", PeerRootSummary.serializer(), "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun serverRestoreFromPeers(req: PeerRootRequest) {
        val body = json.encodeToString(PeerRootRequest.serializer(), req).toByteArray()
        request<Unit>("/api/screens/server-restore/from-peers", null, "POST", body, readTimeoutSeconds = 60)
    }

    override suspend fun companionMintTicket(req: CompanionMintTicketRequest): CompanionMintTicketResponse {
        val body = json.encodeToString(CompanionMintTicketRequest.serializer(), req).toByteArray()
        return request("/api/screens/companion/mint-ticket", CompanionMintTicketResponse.serializer(), "POST", body)
    }

    override suspend fun companionMintExtensionTicket(): CompanionMintExtensionTicketResponse =
        request(
            "/api/screens/companion/mint-extension-ticket",
            CompanionMintExtensionTicketResponse.serializer(),
            "POST",
            "{}".toByteArray(),
        )

    override suspend fun companionList(): CompanionListResponse =
        request("/api/screens/companion/list", CompanionListResponse.serializer())

    override suspend fun companionRevoke(req: CompanionRevokeRequest): CompanionRevokeResponse {
        val body = json.encodeToString(CompanionRevokeRequest.serializer(), req).toByteArray()
        return request("/api/screens/companion/revoke", CompanionRevokeResponse.serializer(), "POST", body)
    }

    override suspend fun companionPendingWrites(): CompanionPendingWritesResponse =
        request("/api/screens/companion/pending-writes", CompanionPendingWritesResponse.serializer())

    override suspend fun companionResolvePending(req: CompanionResolvePendingRequest): CompanionResolvePendingResponse {
        val body = json.encodeToString(CompanionResolvePendingRequest.serializer(), req).toByteArray()
        return request("/api/screens/companion/resolve-pending", CompanionResolvePendingResponse.serializer(), "POST", body)
    }

    /** SSE stream of install events. Frame format: `data: <json>\n\n` */
    override fun installEvents(serial: String): Flow<InstallEvent> = channelFlow {
        val base = base()
        val token = token()
        val req = Request.Builder()
            .url("$base/api/screens/install-events/$serial")
            .header("x-flagship-session", token)
            .header("accept", "text/event-stream")
            .build()
        val call = client.newCall(req)
        val response = try {
            suspendCoroutine<okhttp3.Response> { cont ->
                call.enqueue(object : okhttp3.Callback {
                    override fun onFailure(c: okhttp3.Call, e: IOException) { cont.resumeWithException(e) }
                    override fun onResponse(c: okhttp3.Call, r: okhttp3.Response) { cont.resume(r) }
                })
            }
        } catch (e: IOException) {
            close(); return@channelFlow
        }
        try {
            if (response.code !in 200..299) {
                close(ScreensError.Http(response.code, "install-events open failed"))
                return@channelFlow
            }
            val source: BufferedSource = response.body?.source() ?: run { close(); return@channelFlow }
            while (!source.exhausted()) {
                val line = source.readUtf8Line() ?: break
                if (!line.startsWith("data:")) continue
                val payload = line.removePrefix("data:").trim()
                if (payload.isEmpty()) continue
                val event = try { json.decodeFromString(InstallEvent.serializer(), payload) }
                    catch (_: Throwable) { continue }
                send(event)
                if (event is InstallEvent.Ready || event is InstallEvent.Failed) break
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            // network error → silently close
        } finally {
            response.close()
            call.cancel()
        }
        awaitClose { call.cancel() }
    }

    /** WebSocket stream of vibe-code frames. */
    override fun vibeCodeStream(sessionId: String): Flow<VibeCodeFrame> = channelFlow {
        val base = base()
        val token = token()
        val wsUrl = base
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://") + "/api/screens/vibe-code/$sessionId/stream"
        val req = Request.Builder()
            .url(wsUrl)
            .header("x-flagship-session", token)
            .build()
        var ws: WebSocket? = null
        try {
            ws = client.newWebSocket(req, object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    val frame = try { json.decodeFromString(VibeCodeFrame.serializer(), text) }
                        catch (_: Throwable) { return }
                    val ok = trySend(frame).isSuccess
                    if (!ok || frame is VibeCodeFrame.Done || frame is VibeCodeFrame.Err) {
                        webSocket.close(1000, null)
                    }
                }
                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { close() }
                override fun onFailure(webSocket: WebSocket, t: Throwable, response: okhttp3.Response?) { close() }
            })
            awaitClose { ws?.close(1000, null) }
        } catch (_: Throwable) {
            ws?.close(1000, null)
            close()
        }
    }

    /** The box's event socket. The session rides in a header only: the box refuses a token in the URL. */
    override fun screensEvents(): Flow<ScreensEvent> = channelFlow {
        val base = base()
        val token = token()
        val wsUrl = base
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://") +
            "/api/screens/events"
        val req = Request.Builder()
            .url(wsUrl)
            .header("x-flagship-session", token)
            .build()
        val ws = client.newWebSocket(req, object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) {
                val event = try { json.decodeFromString(ScreensEvent.serializer(), text) }
                    catch (_: Throwable) { return }
                trySend(event)
            }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { close() }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: okhttp3.Response?) { close() }
        })
        awaitClose { ws.close(1000, null) }
    }

    override fun browserTabStream(tabId: String): BrowserStream =
        OkHttpBrowserStream(client = client, store = store, tabId = tabId)
}
