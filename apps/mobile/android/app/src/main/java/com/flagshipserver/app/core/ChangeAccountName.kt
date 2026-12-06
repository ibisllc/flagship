// Settings → "Change your account name" (owner, 2026-12-01; webapp lib/accountRename.js, iOS ChangeAccountName.swift).
// The name screen, its precheck, the price, the payment and the rename are the sign-up choice's (ChooseNameFlow with
// `settings = true`); this file is what Settings adds: who sees the entry, the warning, the typed name, and what the
// renaming phone signs again afterwards.
//
// The phone carries everything the webapp's settle does (lib/chooseName.js settleRenamedAccount): its own grant, every
// other device's grant, the two profiles, its key pins, box sessions and quantum-safe keys (AccountRenamed.adopt, as
// when another device renamed), then the server order, each server's serving setting and first lease, direct access
// and the derived direct names, the voi.ci page's index and the sealed Messages state and call hours (best effort,
// AccountRenameCarrier). What `.com` drops with the rename is read before paying and kept in the pending record, so a
// resume after a crash runs the same settle.

package com.flagshipserver.app.core

import com.flagshipserver.app.BuildConfig
import com.flagshipserver.app.R
import com.flagshipserver.app.api.AccountDirectoryAuthorization
import com.flagshipserver.app.api.AccountDirectoryResponse
import com.flagshipserver.app.api.AccountServingResponse
import com.flagshipserver.app.api.DirectAccountState
import com.flagshipserver.app.api.DirectNamesClient
import com.flagshipserver.app.api.DirectoryProfileEnvelope
import com.flagshipserver.app.api.DirectoryProfileWriteRequest
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.PqSignatureWire
import com.flagshipserver.app.api.ScreensClient
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.api.VoiciClient
import com.flagshipserver.app.api.VoiciDeviceSigner
import com.flagshipserver.app.core.voici.VoiciCallHoursSettings
import com.flagshipserver.app.core.voici.VoiciMessages
import com.flagshipserver.app.core.voici.VoiciPage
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
}

/** What the renaming phone signs again under the new name: its grant, every other device's grant and the profiles. */
class AccountRenameReHome(
    private val mintGrant: suspend (username: String, grant: JsonObject, signatureHex: String) -> Unit,
    private val revokeGrant: suspend (username: String, request: JsonObject, signatureHex: String) -> Unit,
    private val server: FlagshipServerClient,
    private val now: () -> Long = System::currentTimeMillis,
) {
    /** The account's keys for the re-sign: the admin root and the IRK as signers, this device's key seed, the UMK. */
    class Keys(
        val adminSeed: ByteArray,
        val adminPubHex: String,
        val irkSign: suspend (ByteArray) -> ByteArray,
        val deviceSeed: ByteArray,
        val umk: ByteArray,
    ) {
        val adminRoot: Ed25519Sign get() = Ed25519Sign(adminSeed)
        fun adminSign(bytes: ByteArray): ByteArray = adminRoot.sign(bytes)
    }

    companion object {
        /** This device's live grants in a directory. */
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
     * 1. this device's grant under the new name (admin root); 2. the directory read under the new name, this device's
     * older grants revoked (IRK); 3. every other device's live grant signed again (admin grants with the admin root,
     * others with the IRK, the old one revoked first, as `.com` keeps one per device); 4. the account profile and this
     * device's profile, one revision up, unless already readable under the new name. Safe to run again (a resume).
     */
    suspend fun run(p: PendingNameChoice, k: Keys) {
        val new = p.newName.lowercase()
        val device = Ed25519Sign(k.deviceSeed)
        val devicePub = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(k.deviceSeed).publicKey)
        val started = now()
        val scopes = OpenAccountViewModel.SIGNUP_SCOPES
        val expires = started + 90L * 24 * 3_600_000
        mintGrant(new, grantJson(p.newGrantId, new, p.deviceId, devicePub, scopes, started, expires),
            HexUtil.encode(k.adminSign(grantBytes(p.newGrantId, new, p.deviceId, devicePub, scopes, started, expires))))
        val d = server.accountDirectory(new, auth(new, p.deviceId, devicePub, device, "GET", "/api/accounts/$new/directory"))
        for (id in (listOf(p.oldGrantId) + ownGrantIds(d, p.deviceId)).filter { it.isNotEmpty() && it != p.newGrantId }.toSortedSet()) revoke(id, new, k)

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

        // A credential's names are sealed against the accountId, so a rename leaves none to sign again.
        if (!com.flagshipserver.app.keystore.PhoneCredentialStore.shared.hasCredential()) putProfiles(d, p, k, device, devicePub)
    }

    /** True when the profile already opens under the new name (a settle that ran before). */
    private fun opens(nonceHex: String, ciphertextHex: String, key: ByteArray, c: AccountMetadataCoordinates): Boolean =
        runCatching { AccountMetadata.decrypt(AccountMetadataCiphertext(nonceHex, ciphertextHex), key, c) }.isSuccess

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
            if (opens(a.nonceHex, a.ciphertextHex, key, AccountMetadataCoordinates(new, AccountMetadataRecordType.ACCOUNT_PROFILE, a.revision, a.keyVersion))) return@let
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
            if (opens(s.nonceHex, s.ciphertextHex, key,
                    AccountMetadataCoordinates(new, AccountMetadataRecordType.DEVICE_SELF_PROFILE, s.revision, s.keyVersion, p.deviceId))) return@let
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
 * The rest of the webapp's settle (lib/chooseName.js steps 6 to 8), after the grants, the profiles and the local move:
 * the server order, each server's serving setting (its first lease with it), direct access and the derived direct
 * names, signed again under the new name from the pending record's carry; then the voi.ci page's index (one seq up,
 * the share card left out until the next edit) and the sealed Messages state and call hours. Each step is best effort
 * and skipped when already done, so a resume can run it again.
 */
class AccountRenameCarrier(
    private val voici: VoiciClient?,
    private val mailbox: SecretMailboxClient,
    private val direct: DirectNamesClient,
    private val box: suspend (serverDomain: String) -> ScreensClient?,
    /** The serving renewer for the new name (leases signed with the admin root when no renewal key is delegated). */
    private val renewer: (username: String) -> ServingRenewer,
    private val apex: String = Endpoints.dataApex,
    /** The admin root's hybrid signature over a server order for a strict account, else null. */
    private val pqServerOrder: suspend (canonical: ByteArray, key: Ed25519Sign, username: String) -> PqSignatureWire? = { _, _, _ -> null },
    private val now: () -> Long = System::currentTimeMillis,
) {
    /** What was carried, for the tests. */
    data class Outcome(
        val serverOrder: Boolean = false,
        val policies: Int = 0,
        val access: Int = 0,
        val names: Int = 0,
        val page: Boolean = false,
        val messages: Boolean = false,
        val callHours: Boolean = false,
    )

    private suspend fun <T> attempt(block: suspend () -> T): T? = try {
        block()
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (_: Throwable) {
        null
    }

    suspend fun run(p: PendingNameChoice, k: AccountRenameReHome.Keys): Outcome {
        val old = p.oldName.lowercase()
        val new = p.newName.lowercase()
        val carry = p.carry ?: AccountRenameCarry()
        val order = attempt { serverOrder(carry.serverOrder, new, k.adminRoot) } ?: false
        val orders = carry.orders(old, new, apex, now())
        var policies = 0
        for ((domain, view) in orders.policies) {
            val boxPub = view.boxPub ?: continue
            val editor = ServingPolicyEditor(view, new, domain, boxPub, k.adminRoot, mailbox, attempt { box(domain) }, renewer(new), now = now)
            if (attempt { editor.save() } == ServingPolicyEditor.Result.Saved) policies++
        }
        var access = 0
        for (o in orders.access) {
            val signed = attempt { DirectAccess.SignedOrder(o, DirectAccess.sign(o, k.adminRoot)) } ?: continue
            attempt { direct.postAccessOrder(new, signed) } ?: continue
            access++
            // A box that has not re-homed yet ignores this copy; once it runs under its new name it takes `.com`'s.
            attempt { box(o.serverDomain)?.setDirectAccess(signed) }
        }
        var names = 0
        val nameApex = carry.directApex ?: DirectName.APEX
        for (o in orders.names) {
            if (DirectName.problem(o, nameApex) != null) continue
            val signed = DirectName.SignedOrder(o, HexUtil.encode(k.adminRoot.sign(DirectName.canonical(o))))
            if (attempt { direct.postNameOrder(new, signed) } != null) names++
        }
        var out = Outcome(order, policies, access, names)
        val v = voici ?: return out
        val device = VoiciDeviceSigner(p.deviceId, HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(k.deviceSeed).publicKey), Ed25519Sign(k.deviceSeed))
        out = out.copy(
            page = attempt { republishPage(v, old, new, k) } ?: false,
            messages = attempt { resealMessages(v, old, new, VoiciMessages.deriveMessagesStateKey(k.umk), device) } ?: false,
            callHours = attempt { resealCallHours(v, old, new, VoiciCallHoursSettings.deriveKey(k.umk), device) } ?: false,
        )
        return out
    }

    /** `.com` dropped the order with the rename: the same servers, signed again under the new name. */
    private suspend fun serverOrder(stks: List<String>, new: String, key: Ed25519Sign): Boolean {
        val clean = stks.map { it.lowercase() }.filter { Regex("^[0-9a-f]{64}$").matches(it) }.distinct().take(ServerOrderProtocol.MAX)
        if (clean.isEmpty()) return false
        val order = ServerOrder(new, clean, now(), HexUtil.encode(ByteArray(32).also(java.security.SecureRandom()::nextBytes)))
        val wire = ServerOrderWire(order, ServerOrderProtocol.sign(order, key), pqServerOrder(ServerOrderProtocol.canonicalBytes(order), key, new))
        mailbox.postServerOrder(new, wire)
        return true
    }

    /** The page's index, still signed for the old name, signed again for the new one, one seq up (same pageId, keys and
     *  pieces; the share card, which shows the old name, left out until the next edit). False when there is nothing to
     *  do or this device doesn't hold the key the page must be signed with. */
    private suspend fun republishPage(v: VoiciClient, old: String, new: String, k: AccountRenameReHome.Keys): Boolean {
        val raw = v.page(new) ?: return false
        if (VoiciPage.parseVoiciPageIndex(raw)?.body?.username == new) return false
        val keys = v.accountKeys(new) ?: return false
        if (keys.sensitiveKind != "admin-root" || keys.sensitivePub != k.adminPubHex) return false
        val prev = VoiciPage.checkVoiciPageIndex(raw, old, keys.sensitiveKind, keys.sensitivePub).valueOrNull() ?: return false
        val body = prev.body.copy(
            username = new, seq = prev.body.seq + 1, issuedAt = now(),
            pieces = prev.body.pieces.filter { it.role != "share" }, signerKind = "admin-root",
        )
        v.publish(new, VoiciPage.signVoiciPageIndex(body, k.adminSeed).toJson())
        return true
    }

    private suspend fun resealMessages(v: VoiciClient, old: String, new: String, key: ByteArray, device: VoiciDeviceSigner): Boolean {
        val blob = v.messagesState(new) ?: return false
        if (VoiciMessages.openMessagesState(key, new, blob) != null) return false
        val state = VoiciMessages.openMessagesState(key, old, blob) ?: return false
        val version = (blob["version"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull?.toLongOrNull() ?: 0
        v.putMessagesState(new, device, VoiciMessages.sealMessagesState(key, new, version + 1, state).toJson())
        return true
    }

    private suspend fun resealCallHours(v: VoiciClient, old: String, new: String, key: ByteArray, device: VoiciDeviceSigner): Boolean {
        val blob = v.callSettings(new) ?: return false
        if (VoiciCallHoursSettings.open(key, new, blob) != null) return false
        val value = VoiciCallHoursSettings.open(key, old, blob) ?: return false
        v.putCallSettings(new, device, VoiciCallHoursSettings.seal(key, new, VoiciCallHoursSettings.version(blob) + 1, value))
        return true
    }
}

/**
 * The choose-name flow's ops from Settings: the existing account instead of a new one ([createAccount] reads this
 * device's grant and what `.com` will drop with the rename), the sign-up's quote, payment and rename, and the settle.
 */
class SettingsNameChoiceOps(
    private val live: NameChoiceOps,
    private val app: AppState,
    private val reads: Reads,
    private val reHome: AccountRenameReHome,
    private val carrier: AccountRenameCarrier,
    private val keys: suspend () -> AccountRenameReHome.Keys,
    /** This phone's copy follows the new name (LiveAccountRenamed.adopt). */
    private val adopt: (old: String, new: String, deviceId: String) -> Unit,
) : NameChoiceOps by live {
    /** `.com`'s answers the preflight needs (each throws when `.com` can't be reached). */
    interface Reads {
        suspend fun directory(username: String, deviceId: String, seed: ByteArray): AccountDirectoryResponse
        suspend fun serving(username: String): AccountServingResponse?
        suspend fun direct(username: String): DirectAccountState?
        /** The server order this device holds (STKs, leader first). */
        fun serverOrder(): List<String>
    }

    override val dibs: DibsProver? get() = null
    private var carried: AccountRenameCarry? = null
    override val renameCarry: AccountRenameCarry? get() = carried

    override suspend fun createAccount(suggested: String): CreatedAccount {
        val u = suggested.lowercase()
        val profile = app.activeProfile
        val deviceId = profile?.deviceId?.takeIf { it.isNotEmpty() } ?: error("no device id for this account")
        val d = reads.directory(u, deviceId, keys().deviceSeed)
        carried = AccountRenameCarry.of(reads.serving(u), reads.direct(u), reads.serverOrder())
        return CreatedAccount(
            u, deviceId, AccountRenameReHome.ownGrantIds(d, deviceId).firstOrNull() ?: "",
            profile.accountDisplayName ?: u, profile.deviceDisplayName ?: "",
        )
    }

    override suspend fun settle(p: PendingNameChoice) {
        val k = keys()
        reHome.run(p, k)
        adopt(p.oldName, p.newName, p.deviceId)
        carrier.run(p, k)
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
        live: NameChoiceOps,
        app: AppState,
        server: FlagshipServerClient,
        transport: JsonHttpTransport,
        voici: VoiciClient?,
        mailbox: SecretMailboxClient,
        direct: DirectNamesClient,
        sessions: com.flagshipserver.app.api.SessionStoring?,
        podClients: PodClients?,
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
                com.flagshipserver.app.keystore.Keystore.adminRootKey(reason())
                val admin = requireNotNull(com.flagshipserver.app.keystore.Keystore.adminRootSeed())
                val irk = com.flagshipserver.app.keystore.KeystoreIrkAccess().resolve(reason())
                val deviceId = app.activeProfile?.deviceId.orEmpty()
                val seed = com.flagshipserver.app.keystore.Keystore.storedAccountDeviceSeed(deviceId)
                    ?: AccountMetadata.deriveAccountDeviceSeed(umk, app.currentUser.value.orEmpty(), deviceId)
                AccountRenameReHome.Keys(
                    adminSeed = admin,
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
            override suspend fun serving(username: String) = mailbox.fetchServing(username)
            override suspend fun direct(username: String) = direct.state(username)
            override fun serverOrder() = app.serverOrder.value.orEmpty()
        }
        val reHome = AccountRenameReHome(
            mintGrant = { u, grant, sig -> post("/api/users/${enc(u)}/device-grants", JsonObject(mapOf("grant" to grant, "signature" to JsonPrimitive(sig))), setOf(200, 201, 409)) },
            revokeGrant = { u, request, sig -> post("/api/users/${enc(u)}/device-grants/revoke", JsonObject(mapOf("request" to request, "signature" to JsonPrimitive(sig))), setOf(200, 404)) },
            server = server,
        )
        val box: suspend (String) -> ScreensClient? = { domain ->
            app.pods.value.firstOrNull { it.fqdn.equals(domain, ignoreCase = true) }?.let { pod -> podClients?.screens(pod) }
        }
        val carrier = AccountRenameCarrier(
            voici = voici, mailbox = mailbox, direct = direct, box = box,
            renewer = { u ->
                // The renewer follows the account (the app took the new name before the carry).
                com.flagshipserver.app.keystore.ServingRenewal.renewer()?.takeIf { it.username == u }
                    ?: ServingRenewer(u, mailbox, box, renewalKey = { null }, silentAdminRoot = { null }, deviceKeyPub = { null },
                        delegation = { _, _ -> null }, recordDelegation = {})
            },
            pqServerOrder = { canonical, key, u ->
                if (!com.flagshipserver.app.keystore.QuantumSafetyService.anyStrict(u)) null
                else com.flagshipserver.app.keystore.QuantumSafetyService.pqSignature(u, "admin-root", canonical, key, com.flagshipserver.app.keystore.Keystore.adminRootPubHex().orEmpty())
            },
        )
        return SettingsNameChoiceOps(live, app, reads, reHome, carrier, keys) { old, new, deviceId ->
            LiveAccountRenamed.adopt(old, new, deviceId, app, sessions)
        }
    }
}
