// On-wire shape of the install-blob bundle the phone seals into the
// QR-relay deliver frame. Browser unwraps this and hands it to /build/
// for ISO personalization.
//
// Field-for-field match with apps/web/public/webapp/views/create-server.js
// `onWireBlob` so the browser's existing handoff works without change.

package com.flagshipserver.app.core

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable

@Serializable
data class InstallBlobBundle(
    val blob: WireBlob,
    val blobSignature: String,    // hex, IRK over canonical bytes
    // Secret-free pairing (offline/embed): the plaintext `{request, signature}`
    // `add-paired-session` order (PairingOrderEnvelope JSON). An UNSIGNED recipe
    // sibling (top-level, NOT inside `blob` / never in the signed canonical
    // bytes); the box verifies the owner-IRK order at boot and adds the session
    // locally. null in the DEFAULT online path (the order is sealed + deposited
    // post-registration) or when create-time pairing didn't run. Omitted from
    // JSON when null (encodeDefaults=false), so a non-pairing recipe is identical.
    val pairingOrder: String? = null,
    // The box's deterministic SWK (lowercase hex) — an UNSIGNED recipe sibling
    // (top-level, NOT inside `blob` / never in the signed canonical bytes) the
    // builder carries to the on-disk install-blob.json; the daemon persists it at
    // first boot to turn on the service/build platform (the box can't derive it:
    // no UMK). Omitted from JSON when null (encodeDefaults=false), so a recipe
    // without it is byte-identical. Derived via ServerKeys.deriveSwk (DOTS).
    val swkHex: String? = null,
    // The owner's signed commitment to swkHex (SEC-RECIPE-001); present exactly when swkHex is.
    val offlineSecrets: OfflineSecretsCommitment? = null,
    // Debug-friendly server (Advanced): the owner-IRK-signed debug-access grant
    // envelope (`{grant,signatureHex}` JSON). An UNSIGNED recipe sibling
    // (top-level, NOT inside `blob` / never in the signed canonical bytes); the
    // box-side gate (debugAccessGate.ts) verifies it under the config-pinned
    // owner IRK + this box's FQDN before enabling the debug console user. null
    // for the production default; omitted from JSON when null (encodeDefaults=
    // false) so a non-debug recipe is byte-identical.
    val debugGrant: String? = null,
    // First contact (docs/first-contact.md): a fresh one-time 32-byte secret (lowercase hex), an
    // UNSIGNED top-level sibling like swkHex. The box proves its own key with it in its first
    // request; this device keeps a copy until it pins the server. Never inside `blob`.
    val enrollmentKeyHex: String? = null,
    // The account pin this phone's admin credential signed for this order (pq-suites.md §31.6), the box's starting
    // point for the account's authorization state. Omitted when null.
    val authPin: kotlinx.serialization.json.JsonObject? = null,
    // The chain an installer checks from the pinned offline root to this blob (pq-suites.md §31.9): `.com`'s
    // `recipeAccount` plus [recipeSigner]. Set once `.com` admits the order; omitted when null.
    val recipeTrust: kotlinx.serialization.json.JsonObject? = null,
    // This phone's half of [recipeTrust], made while the account key was open. Never serialized.
    @kotlinx.serialization.Transient val recipeSigner: com.flagshipserver.app.core.pq.RecipeSigner? = null,
    // The owner-signed outbound proxy order (docs/outbound-proxy.md): an
    // UNSIGNED recipe sibling carrying its own signature, which the box checks
    // before it uses the proxy. Omitted when null, so a recipe without a proxy
    // is byte-identical.
    val outboundProxy: BoxProxyWire? = null,
    // The proxy's username and password, only when the owner typed them into
    // the create flow (the recipe is otherwise secret-free). Omitted when null.
    val outboundProxyCredentials: BoxProxyCredentials? = null,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class WireBlob(
    // The recipe is encoded with the default Json (encodeDefaults=false), which
    // would drop these defaults; the preseed engine and Studio reject a blob
    // without `version`, and the webapp's onWireBlob always sends all four.
    @EncodeDefault val version: Int = 2,
    val serverDomain: String,
    val username: String,
    val serverName: String,
    val phoneDelegatedPubKey: String,    // hex
    @EncodeDefault val registrationUrl: String = Endpoints.registrationUrl,
    val authCode: WireAuthCode,
    val authCodeUserSignature: String,   // hex
    @EncodeDefault val installerGitRef: String = BoxRelease.COMMIT,
    val rckPubKey: String,               // hex
    // Only present for "approve" servers — null (omitted, since the default
    // Json has encodeDefaults=false) for the "auto" default, mirroring the
    // webapp's onWireBlob. The server reads blob.bootUnlockMode; absent ⇒ "auto".
    val bootUnlockMode: String? = null,
    // Disk-encryption policy: "luks" | "none". Only present when the user
    // opted out of encryption ("none") — null (omitted, encodeDefaults=false)
    // for the "luks" default, mirroring the webapp's onWireBlob. The server reads
    // blob.diskEncryption; absent ⇒ "luks". trailer.ts reconstructs it so the
    // daemon's canonical bytes match the signature.
    val diskEncryption: String? = null,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class WireAuthCode(
    @EncodeDefault val version: Int = 1,
    val serial: String,
    val username: String,
    val serverName: String,
    val serverDomain: String,
    val delegatedPubKey: String,         // hex
    val userPubKey: String,              // hex (IRK pub)
    val issuedAt: Long,
    val expiresAt: Long,
    // Slice D (D-1) — the admin master root pubkey (hex), signature-covered by
    // authCodeUserSignature. The builder reads it into the box install-blob so
    // the box pins ServerConfig.adminRootPub. Null on a legacy recipe.
    val adminRootPubKey: String? = null,
)
