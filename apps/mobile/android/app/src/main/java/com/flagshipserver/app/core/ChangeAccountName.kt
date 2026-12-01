// Settings → "Change your account name" (owner, 2026-12-01; webapp lib/accountRename.js, iOS ChangeAccountName.swift).
// The name screen, its precheck, the price, the payment and the rename are the sign-up choice's (ChooseNameFlow with
// `settings = true`); this file is what Settings adds: who sees the entry, the warning, the typed name, and what the
// renaming phone signs again afterwards.
//
// The phone carries its own grant, every other device's grant, the two profiles, its key pins and box sessions and its
// quantum-safe keys (AccountRenamed.adopt, as when another device renamed). What only the webapp signs again so far (a
// voi.ci page, Messages, the serving settings, direct access and direct names) stops the rename before anything is
// paid: the phone says to change the name from the webapp instead.

package com.flagshipserver.app.core

import com.flagshipserver.app.BuildConfig
import com.flagshipserver.app.R
import com.flagshipserver.app.api.AccountDirectoryAuthorization
import com.flagshipserver.app.api.AccountDirectoryResponse
import com.flagshipserver.app.api.AccountServingResponse
import com.flagshipserver.app.api.DirectAccountState
import com.flagshipserver.app.api.DirectoryProfileEnvelope
import com.flagshipserver.app.api.DirectoryProfileWriteRequest
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.viewmodels.CreatedAccount
import com.flagshipserver.app.viewmodels.OpenAccountViewModel
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive

object AccountRenameText {
    /** How long `.com` holds the old name for the account (storage names.ts NAME_HOLD_MS). */
    const val OLD_NAME_HOLD_DAYS = 30

    /** The Settings entry: the release switch, an admin device (it holds the admin root), never a demo. */
    fun canChange(holdsAdminRoot: Boolean, isDemo: Boolean, enabled: Boolean = BuildConfig.ACCOUNT_RENAME): Boolean =
        enabled && holdsAdminRoot && !isDemo

    /** The typed confirmation matches only the new name exactly (spaces around it aside). */
    fun matches(typed: String, wanted: String): Boolean = wanted.isNotEmpty() && typed.trim() == wanted

    fun items(current: String): List<String> = listOf(
        FSStrings.get(R.string.account_rename_item_members),
        FSStrings.get(R.string.account_rename_item_links, current),
        FSStrings.get(R.string.account_rename_item_page),
        FSStrings.get(R.string.account_rename_item_drafts),
        FSStrings.get(R.string.account_rename_item_unlock),
        FSStrings.get(R.string.account_rename_item_held, current, OLD_NAME_HOLD_DAYS.toString()),
    )

    /** The account holds something only the webapp signs again under a new name so far. */
    fun needsWebapp(page: JsonObject?, messages: JsonObject?, serving: AccountServingResponse?, direct: DirectAccountState?): Boolean =
        page != null || messages != null ||
            serving?.servers?.any { it.policy != null } == true ||
            direct?.servers?.any { it.on } == true || direct?.names?.any { it.enabled } == true
}

/** What the renaming phone signs again under the new name, from the directory it read under the old one. */
class AccountRenameReHome(
    private val mintGrant: suspend (username: String, grant: JsonObject, signatureHex: String) -> Unit,
    private val revokeGrant: suspend (username: String, request: JsonObject, signatureHex: String) -> Unit,
    private val server: FlagshipServerClient,
    private val now: () -> Long = System::currentTimeMillis,
) {
    /** The account's keys for the re-sign: the admin root and the IRK as signers, this device's key seed, the UMK. */
    class Keys(
        val adminSign: suspend (ByteArray) -> ByteArray,
        val adminPubHex: String,
        val irkSign: suspend (ByteArray) -> ByteArray,
        val deviceSeed: ByteArray,
        val umk: ByteArray,
    )

    companion object {
        /** This device's live grants in a directory read under the old name. */
        fun ownGrantIds(d: AccountDirectoryResponse, deviceId: String): List<String> =
            d.grants.filter { it.revokedAt == null && it.deviceId.equals(deviceId, ignoreCase = true) }.map { it.grantId }

        fun scopes(json: String): List<String> = runCatching {
            (Json.parseToJsonElement(json) as JsonArray).mapNotNull { it.jsonPrimitive.contentOrNull }
        }.getOrDefault(emptyList())

        fun grantBytes(grantId: String, username: String, deviceId: String, devicePub: String, scopes: List<String>, issuedAt: Long, expiresAt: Long) =
            listOf("flagship/device-capability-grant/v2", grantId, username, deviceId, devicePub, scopes.joinToString(","), issuedAt.toString(), expiresAt.toString())
                .joinToString("|").toByteArray()
    }

    private fun grantJson(grantId: String, username: String, deviceId: String, devicePub: String, scopes: List<String>, issuedAt: Long, expiresAt: Long) =
        JsonObject(
            linkedMapOf(
                "grantId" to JsonPrimitive(grantId), "username" to JsonPrimitive(username), "deviceId" to JsonPrimitive(deviceId),
                "devicePubKey" to JsonPrimitive(devicePub), "scopes" to JsonArray(scopes.map(::JsonPrimitive)),
                "issuedAt" to JsonPrimitive(issuedAt), "expiresAt" to JsonPrimitive(expiresAt),
            ),
        )

    private suspend fun revoke(grantId: String, username: String, k: Keys) {
        val at = now()
        val bytes = listOf("flagship/revoke-device-capability-grant/v1", grantId, username, "replaced", at.toString()).joinToString("|").toByteArray()
        val request = JsonObject(
            linkedMapOf(
                "grantId" to JsonPrimitive(grantId), "username" to JsonPrimitive(username),
                "reason" to JsonPrimitive("replaced"), "issuedAt" to JsonPrimitive(at),
            ),
        )
        revokeGrant(username, request, HexUtil.encode(k.irkSign(bytes)))
    }

    /**
     * 1. this device's grant under the new name (admin root), its old ones revoked (IRK); 2. every other device's live
     * grant signed again (admin grants with the admin root, others with the IRK, the old one revoked first, as `.com`
     * keeps one per device); 3. the account profile and this device's profile, one revision up.
     */
    suspend fun run(d: AccountDirectoryResponse, p: PendingNameChoice, k: Keys) {
        val new = p.newName.lowercase()
        val device = Ed25519Sign(k.deviceSeed)
        val devicePub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(k.deviceSeed).publicKey)
        val started = now()
        val scopes = OpenAccountViewModel.SIGNUP_SCOPES
        val expires = started + 90L * 24 * 3_600_000
        mintGrant(new, grantJson(p.newGrantId, new, p.deviceId, devicePub, scopes, started, expires),
            HexUtil.encode(k.adminSign(grantBytes(p.newGrantId, new, p.deviceId, devicePub, scopes, started, expires))))
        for (id in ownGrantIds(d, p.deviceId).toSet()) revoke(id, new, k)

        for (g in d.grants) {
            if (g.revokedAt != null || g.deviceId.equals(p.deviceId, ignoreCase = true) || g.issuedAt >= started) continue
            val s = scopes(g.scopesJson)
            if (s.isEmpty() || g.devicePubHex.length != 64) continue
            val admin = "admin" in s
            if (!admin) revoke(g.grantId, new, k)
            val at = now()
            val id = java.util.UUID.randomUUID().toString().lowercase()
            val exp = maxOf(at + 24L * 3_600_000, g.expiresAt)
            val dev = g.deviceId.lowercase()
            val pub = g.devicePubHex.lowercase()
            val bytes = grantBytes(id, new, dev, pub, s, at, exp)
            mintGrant(new, grantJson(id, new, dev, pub, s, at, exp), HexUtil.encode(if (admin) k.adminSign(bytes) else k.irkSign(bytes)))
        }

        putProfiles(d, p, k, device, devicePub)
    }

    private fun open(nonceHex: String, ciphertextHex: String, key: ByteArray, c: AccountMetadataCoordinates, fallback: String): String =
        runCatching { AccountMetadata.decrypt(AccountMetadataCiphertext(nonceHex, ciphertextHex), key, c) }.getOrDefault(fallback)

    private fun auth(new: String, deviceId: String, pub: String, key: Ed25519Sign, method: String, path: String): AccountDirectoryAuthorization {
        val requestId = AccountMetadata.generateDeviceId()
        val at = now()
        val sig = key.sign(AccountMetadata.canonicalDirectoryRequest(new, deviceId, pub, method, path, requestId, at))
        return AccountDirectoryAuthorization(deviceId, pub, requestId, at, HexUtil.encode(sig))
    }

    private suspend fun putProfiles(d: AccountDirectoryResponse, p: PendingNameChoice, k: Keys, device: Ed25519Sign, devicePub: String) {
        val new = p.newName.lowercase()
        val old = p.oldName.lowercase()
        d.accountProfile?.let { a ->
            val key = AccountMetadata.deriveAccountProfileKey(k.umk)
            val name = open(a.nonceHex, a.ciphertextHex, key, AccountMetadataCoordinates(old, AccountMetadataRecordType.ACCOUNT_PROFILE, a.revision, a.keyVersion), p.accountDisplayName)
            val rev = a.revision + 1
            val at = now()
            val ct = AccountMetadata.encrypt(name, key, AccountMetadataCoordinates(new, AccountMetadataRecordType.ACCOUNT_PROFILE, rev, a.keyVersion))
            val sig = k.adminSign(AccountMetadata.canonicalAccountProfile(new, rev, a.keyVersion, ct, at, k.adminPubHex))
            ignoreConflict {
                server.putAccountProfile(
                    new, auth(new, p.deviceId, devicePub, device, "PUT", "/api/accounts/$new/profile"),
                    DirectoryProfileWriteRequest(DirectoryProfileEnvelope(new, null, rev, a.keyVersion, ct.nonceHex, ct.ciphertextHex, at, k.adminPubHex, HexUtil.encode(sig)), a.revision),
                )
            }
        }
        d.selfProfiles.firstOrNull { it.deviceId.equals(p.deviceId, ignoreCase = true) }?.let { s ->
            val key = AccountMetadata.deriveDeviceDirectoryKey(k.umk)
            val name = open(s.nonceHex, s.ciphertextHex, key,
                AccountMetadataCoordinates(old, AccountMetadataRecordType.DEVICE_SELF_PROFILE, s.revision, s.keyVersion, p.deviceId), p.deviceDisplayName)
            val rev = s.revision + 1
            val at = now()
            val ct = AccountMetadata.encrypt(name, key, AccountMetadataCoordinates(new, AccountMetadataRecordType.DEVICE_SELF_PROFILE, rev, s.keyVersion, p.deviceId))
            val sig = device.sign(AccountMetadata.canonicalDeviceSelfProfile(new, p.deviceId, rev, s.keyVersion, ct, at, devicePub))
            val path = "/api/accounts/$new/devices/${p.deviceId.lowercase()}/profile"
            ignoreConflict {
                server.putDeviceSelfProfile(
                    new, p.deviceId, auth(new, p.deviceId, devicePub, device, "PUT", path),
                    DirectoryProfileWriteRequest(DirectoryProfileEnvelope(new, p.deviceId, rev, s.keyVersion, ct.nonceHex, ct.ciphertextHex, at, devicePub, HexUtil.encode(sig)), s.revision),
                )
            }
        }
    }

    private suspend fun ignoreConflict(block: suspend () -> Unit) {
        try {
            block()
        } catch (e: HttpException) {
            if (e.status != 409) throw e
        }
    }
}

/**
 * The choose-name flow's ops from Settings: the existing account instead of a new one ([createAccount] reads what the
 * rename needs and refuses before anything is paid), the sign-up's quote, payment and rename, and the settings re-home.
 */
class SettingsNameChoiceOps(
    private val live: LiveNameChoiceOps,
    private val app: AppState,
    private val server: FlagshipServerClient,
    private val reads: Reads,
    private val reHome: AccountRenameReHome,
    private val keys: suspend () -> AccountRenameReHome.Keys,
    /** This phone's copy follows the new name (LiveAccountRenamed.adopt). */
    private val adopt: (old: String, new: String, deviceId: String) -> Unit,
) : NameChoiceOps by live {
    /** `.com`'s answers the preflight needs (each throws when `.com` can't be reached). */
    interface Reads {
        suspend fun directory(username: String, deviceId: String, seed: ByteArray): AccountDirectoryResponse
        suspend fun page(username: String): JsonObject?
        suspend fun messages(username: String): JsonObject?
        suspend fun serving(username: String): AccountServingResponse?
        suspend fun direct(username: String): DirectAccountState?
    }

    override val dibs: DibsProver? get() = null
    private var snapshot: AccountDirectoryResponse? = null

    override suspend fun createAccount(suggested: String): CreatedAccount {
        val u = suggested.lowercase()
        val profile = app.activeProfile
        val deviceId = profile?.deviceId?.takeIf { it.isNotEmpty() } ?: throw AccountRenameRefusal(NameChoiceNotice.UseWebapp)
        val k = keys()
        val d = reads.directory(u, deviceId, k.deviceSeed)
        if (AccountRenameText.needsWebapp(reads.page(u), reads.messages(u), reads.serving(u), reads.direct(u))) {
            throw AccountRenameRefusal(NameChoiceNotice.UseWebapp)
        }
        snapshot = d
        return CreatedAccount(
            u, deviceId, AccountRenameReHome.ownGrantIds(d, deviceId).firstOrNull() ?: "",
            profile.accountDisplayName ?: u, profile.deviceDisplayName ?: "",
        )
    }

    override suspend fun settle(p: PendingNameChoice) {
        val d = snapshot ?: error("no directory read before the rename")
        reHome.run(d, p, keys())
        adopt(p.oldName, p.newName, p.deviceId)
    }

    /** The account is already open: the app took the new name in [settle]. A read token for it. */
    override suspend fun onboard(name: String, previous: String?, account: CreatedAccount) {
        runCatching { AccountReadTokens.shared?.authorized(name) { } }
    }

    override fun bindPq() = Unit
}

/** The live wiring of [SettingsNameChoiceOps]: the Keystore, `.com` and this app's clients. */
object LiveSettingsRename {
    private fun reason() = FSStrings.get(R.string.account_rename_entry)

    fun ops(
        live: LiveNameChoiceOps,
        app: AppState,
        server: FlagshipServerClient,
        transport: JsonHttpTransport,
        voici: com.flagshipserver.app.api.VoiciClient?,
        mailbox: com.flagshipserver.app.api.SecretMailboxClient,
        direct: com.flagshipserver.app.api.DirectNamesClient,
        sessions: com.flagshipserver.app.api.SessionStoring?,
    ): SettingsNameChoiceOps {
        val base = Endpoints.controlBaseUrl.trimEnd('/')
        fun enc(s: String) = java.net.URLEncoder.encode(s.lowercase(), "UTF-8")
        val post: suspend (String, JsonObject, Set<Int>) -> Unit = { path, body, accept ->
            transport.execute("POST", base + path, body.toString().toByteArray(), "application/json; charset=utf-8", emptyMap(), accept)
        }
        var cached: AccountRenameReHome.Keys? = null
        val keys: suspend () -> AccountRenameReHome.Keys = {
            cached ?: run {
                val umk = com.flagshipserver.app.keystore.Keystore.currentUmkSeed()
                val admin = com.flagshipserver.app.keystore.Keystore.adminRootKey(reason())
                val irk = com.flagshipserver.app.keystore.KeystoreIrkAccess().resolve(reason())
                val deviceId = app.activeProfile?.deviceId.orEmpty()
                val seed = com.flagshipserver.app.keystore.Keystore.storedAccountDeviceSeed(deviceId)
                    ?: AccountMetadata.deriveAccountDeviceSeed(umk, app.currentUser.value.orEmpty(), deviceId)
                AccountRenameReHome.Keys(
                    adminSign = { admin.sign(it) },
                    adminPubHex = requireNotNull(com.flagshipserver.app.keystore.Keystore.adminRootPubHex()),
                    irkSign = { irk.signer.sign(it) },
                    deviceSeed = seed,
                    umk = umk,
                ).also { cached = it }
            }
        }
        val reads = object : SettingsNameChoiceOps.Reads {
            override suspend fun directory(username: String, deviceId: String, seed: ByteArray): AccountDirectoryResponse {
                val key = Ed25519Sign(seed)
                val pub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey)
                val requestId = AccountMetadata.generateDeviceId()
                val at = System.currentTimeMillis()
                val path = "/api/accounts/$username/directory"
                val sig = key.sign(AccountMetadata.canonicalDirectoryRequest(username, deviceId, pub, "GET", path, requestId, at))
                return server.accountDirectory(username, AccountDirectoryAuthorization(deviceId, pub, requestId, at, HexUtil.encode(sig)))
            }
            // Without the voi.ci client this phone can't tell whether a page or Messages would be left behind.
            override suspend fun page(username: String) = (voici ?: throw AccountRenameRefusal(NameChoiceNotice.UseWebapp)).page(username)
            override suspend fun messages(username: String) = (voici ?: throw AccountRenameRefusal(NameChoiceNotice.UseWebapp)).messagesState(username)
            override suspend fun serving(username: String) = mailbox.fetchServing(username)
            override suspend fun direct(username: String) = direct.state(username)
        }
        val reHome = AccountRenameReHome(
            mintGrant = { u, grant, sig -> post("/api/users/${enc(u)}/device-grants", JsonObject(mapOf("grant" to grant, "signature" to JsonPrimitive(sig))), setOf(200, 201, 409)) },
            revokeGrant = { u, request, sig -> post("/api/users/${enc(u)}/device-grants/revoke", JsonObject(mapOf("request" to request, "signature" to JsonPrimitive(sig))), setOf(200, 404)) },
            server = server,
        )
        return SettingsNameChoiceOps(live, app, server, reads, reHome, keys) { old, new, deviceId ->
            LiveAccountRenamed.adopt(old, new, deviceId, app, sessions)
        }
    }
}
