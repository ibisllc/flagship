// The account-key work this phone does by itself (docs/account-key-rotation.md):
//   - a kept device notices that `.com` serves another account key, replays the lane from the admin root it
//     pinned, opens its delivery and installs the new account key (the old one kept, retired, for old backups);
//   - a rotator that crashed after staging its hop promotes it (or sends it again, or drops it) on its next start;
//   - every device publishes an X-Wing receive key, so a new account key reaches it sealed post-quantum;
//   - an admin device whose account device key was derived from the UMK replaces it with a random one.
// None of it prompts: it runs when the session is already unlocked, or waits for the next unlock.

package com.flagshipserver.app.keystore

import com.flagshipserver.app.api.AccountDirectoryAuthorization
import com.flagshipserver.app.api.DirectoryProfileEnvelope
import com.flagshipserver.app.api.DirectoryProfileWriteRequest
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.core.AccountKeyRotation
import com.flagshipserver.app.core.AccountKeyRotationFlow
import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import com.flagshipserver.app.core.ErrorLog
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

object AccountKeyService {
    /** What the kept-device banner shows. */
    sealed interface Status {
        data object Idle : Status
        /** `.com` holds a newer account key; this device opens it at the next unlock. */
        data object Waiting : Status
        data object Done : Status
        data object Failed : Status
    }

    private val _status = MutableStateFlow<Status>(Status.Idle)
    val status: StateFlow<Status> = _status.asStateFlow()
    private val mutex = Mutex()

    /** The push `.com` sends kept devices after a rotation (content-free; this device asks `.com` itself). */
    const val PUSH_CATEGORY = "account-key-rotated"

    /** Runs [onUnlockOrWake] for the signed-in account; set by MainActivity, null on a mock run. */
    @Volatile var wake: (suspend () -> Unit)? = null

    fun matchesPush(data: Map<String, String>): Boolean = data["category"] == PUSH_CATEGORY || data["kind"] == PUSH_CATEGORY

    /** Ask in the background; true when a check was started. */
    fun request(scope: kotlinx.coroutines.CoroutineScope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO)): Boolean {
        val w = wake ?: return false
        scope.launch { runCatching { w() } }
        return true
    }

    fun dismiss() { if (_status.value == Status.Done) _status.value = Status.Idle }

    /** For tests and the gym: show a state without a network. */
    internal fun setStatusForTest(s: Status) { _status.value = s }

    private fun irkScheme(s: AccountKeyRotation.IrkScheme) = when (s) {
        AccountKeyRotation.IrkScheme.WEB -> IrkLineage.Scheme.WEB
        AccountKeyRotation.IrkScheme.IOS -> IrkLineage.Scheme.IOS
        AccountKeyRotation.IrkScheme.ANDROID -> IrkLineage.Scheme.ANDROID
    }

    /** A directory request signed by this device's account device key (stored; never prompts). */
    fun deviceAuth(user: String, deviceId: String, method: String, path: String, now: Long = System.currentTimeMillis()): AccountDirectoryAuthorization? {
        val key = runCatching { Keystore.sessionAccountDeviceKey(user, deviceId) }.getOrNull() ?: return null
        val requestId = AccountMetadata.generateDeviceId()
        val sig = key.signer.sign(AccountMetadata.canonicalDirectoryRequest(user.lowercase(), deviceId, key.pubHex, method, path, requestId, now))
        return AccountDirectoryAuthorization(deviceId, key.pubHex, requestId, now, HexUtil.encode(sig))
    }

    /**
     * Everything an unlock (or a foreground, or an `account-key-rotated` push) checks, in order. Never prompts;
     * each step that needs the open session waits for the next one.
     */
    suspend fun onUnlockOrWake(server: FlagshipServerClient, user: String?, deviceIdIn: String?, deviceName: String?) {
        if (user.isNullOrEmpty() || deviceIdIn.isNullOrEmpty() || !Regex("^[0-9a-f]{32}$").matches(deviceIdIn)) return
        mutex.withLock {
            // Which device of the account this phone is comes first: the steps below sign as it.
            val deviceId = if (Keystore.sensitiveSigningNeedsPrompt()) deviceIdIn
            else runCatching { settleDeviceId(server, user, deviceIdIn) }.onFailure { ErrorLog.step("account-key", "device id: ${it.javaClass.simpleName}") }
                .getOrNull() ?: deviceIdIn
            runCatching { resumePending(server, user, deviceId, deviceName) }.onFailure { ErrorLog.step("account-key", "resume: ${it.javaClass.simpleName}") }
            runCatching { flushServerRekeys() }.onFailure { ErrorLog.step("account-key", "re-keys: ${it.javaClass.simpleName}") }
            runCatching { retryDiskReseal(user) }.onFailure { ErrorLog.step("account-key", "disk key: ${it.javaClass.simpleName}") }
            if (Keystore.serverRekeyWatchUntil() > System.currentTimeMillis()) {
                runCatching { resendDue(user) }.onFailure { ErrorLog.step("account-key", "resend re-keys: ${it.javaClass.simpleName}") }
            }
            runCatching { receive(server, user, deviceId, deviceName) }.onFailure { ErrorLog.step("account-key", "receive: ${it.javaClass.simpleName}") }
            // Shares and joined apps on other people's servers that have not moved yet (a server that was off).
            runCatching { moveOtherPeoplesPlaces(server, user, deviceId) }.onFailure { ErrorLog.step("account-key", "rollovers: ${it.javaClass.simpleName}") }
            runCatching { migrateDeviceKey(server, user, deviceId, deviceName) }.onFailure { ErrorLog.step("account-key", "device key: ${it.javaClass.simpleName}") }
            runCatching { publishReceiveKey(server, user, deviceId) }.onFailure { ErrorLog.step("account-key", "receive key: ${it.javaClass.simpleName}") }
            runCatching { pinAdminRootLater(server, user) }.onFailure { ErrorLog.step("account-key", "admin-root pin: ${it.javaClass.simpleName}") }
            runCatching { refreshAdminGrant(server, user, deviceId) }.onFailure { ErrorLog.step("account-key", "admin grant: ${it.javaClass.simpleName}") }
        }
    }

    // ── Pinning the admin root later; admins by grant (docs/account-key-rotation.md) ──────────────

    private const val ATTEST_RETRY_MS = 24 * 3_600_000L
    @Volatile private var attestTriedAt = 0L

    /**
     * A device that joined before devices pinned the admin root pins the one the account key vouches for (checked
     * under the account key this device derives itself, never `.com`'s word alone); a device holding the admin root
     * publishes that statement when `.com` lacks a current one (at most once a day). Never prompts.
     */
    suspend fun pinAdminRootLater(server: FlagshipServerClient, user: String): String {
        val u = user.lowercase()
        val state = server.accountKeyState(u)
        val localIrk = Keystore.irkPubHexIfKnown()?.lowercase() ?: return "skipped"
        val root = state.adminRootPubHex ?: return "skipped"
        if (state.irkPubHex != localIrk) return "skipped"
        val served = AccountKeyRotation.verifyAdminRootAttestation(state.adminRootAttestation, u, state.keyEpoch, localIrk)
        if (Keystore.hasAdminRoot()) {
            val own = Keystore.adminRootPubHex()?.lowercase() ?: return "skipped"
            if (own != root) return "skipped"
            if (served == own) return "current"
            val now = System.currentTimeMillis()
            if (now - attestTriedAt < ATTEST_RETRY_MS || Keystore.sensitiveSigningNeedsPrompt()) return "skipped"
            attestTriedAt = now
            val rootSeed = Keystore.adminRootSeed() ?: return "skipped"
            val umk = Keystore.umkSeedIfOpen() ?: run { rootSeed.fill(0); return "skipped" }
            try {
                val irk = Keystore.deriveIRK(com.flagshipserver.app.core.FSStrings.get(com.flagshipserver.app.R.string.authorize_flagship))
                val body = AccountKeyRotation.signAdminRootAttestation(u, state.keyEpoch, localIrk, own, now, { m -> irk.sign(m) }, AccountKeyRotation.seedSigner(rootSeed))
                server.putAdminRootAttestation(u, body)
            } finally {
                rootSeed.fill(0)
                umk.fill(0)
            }
            return "published"
        }
        val pin = Keystore.adminRootPin()
        if (pin != null) return "pinned"
        if (served != null && served == root) {
            Keystore.setAdminRootPin(served)
            return "pinned-now"
        }
        return "unpinned"
    }

    /** Keep (or drop) this device's admin grant from the directory, after it verifies under the pinned admin root. */
    suspend fun refreshAdminGrant(server: FlagshipServerClient, user: String, deviceId: String) {
        if (Keystore.hasAdminRoot()) return
        val u = user.lowercase()
        val pin = Keystore.adminRootPin() ?: run { Keystore.setAdminGrant(null, null, null, 0); return }
        val self = Keystore.sessionAccountDeviceKey(u, deviceId) ?: return
        val directory = server.accountDirectory(u, deviceAuth(u, deviceId, "GET", "/api/accounts/$u/directory") ?: return)
        val g = directory.grants.firstOrNull { it.deviceId == deviceId && it.revokedAt == null && it.signerRoot == "admin-root" }
        val scopes = g?.scopes(kotlinx.serialization.json.Json)?.toList().orEmpty()
        val ok = g != null && "admin" in scopes && g.devicePubHex.lowercase() == self.pubHex.lowercase() &&
            g.username.lowercase() == u && g.expiresAt > System.currentTimeMillis() &&
            AccountKeyRotation.verifyEd(g.signatureHex.lowercase(), com.flagshipserver.app.core.DeviceCapabilityGrant.canonicalBytes(g.grantId, u, deviceId, self.pubHex.lowercase(), scopes, g.issuedAt, g.expiresAt), pin)
        if (ok) Keystore.setAdminGrant(u, deviceId, pin, g!!.expiresAt) else Keystore.setAdminGrant(null, null, null, 0)
    }

    // ── The kept device ─────────────────────────────────────────────────

    suspend fun receive(server: FlagshipServerClient, user: String, deviceId: String, deviceName: String?) {
        if (Keystore.pendingRotationBody() != null) return
        val state = server.accountKeyState(user)
        val localIrk = Keystore.irkPubHexIfKnown() ?: return
        if (state.irkPubHex == localIrk.lowercase()) {
            if (state.keyEpoch != Keystore.accountKeyEpoch()) Keystore.setAccountKeyEpoch(state.keyEpoch)
            if (_status.value == Status.Waiting) _status.value = Status.Idle
            return
        }
        _status.value = Status.Waiting
        val umk = Keystore.umkSeedIfOpen() ?: return
        try {
            // The root this device pinned from its own SAS-checked join (or holds itself); never `.com`'s word.
            val pin = Keystore.adminRootPin() ?: run { _status.value = Status.Failed; return }
            val path = "/api/accounts/${user.lowercase()}/devices/$deviceId/umk-rotation"
            val auth = deviceAuth(user, deviceId, "GET", path) ?: return
            val body = server.umkRotationDeliveries(user, deviceId, auth)
            val self = Keystore.sessionAccountDeviceKey(user, deviceId) ?: return
            val local = AccountKeyRotationFlow.Local(
                user, Keystore.accountKeyEpoch(), localIrk, PqHex.encode(PqHybrid.ed25519PublicKey(AccountKeyRotation.aidSeed(umk))), pin,
            )
            val replay = AccountKeyRotationFlow.replay(body["lane"] as? JsonArray ?: JsonArray(emptyList()), local)
            val deliveries = AccountKeyRotationFlow.parseDeliveries(body).associateBy { it.toEpoch }
            var installed = false
            for (hop in replay.hops) {
                val d = deliveries[hop.rotation.toEpoch] ?: break
                val secret = when (d.kind) {
                    AccountKeyRotation.SealKind.XWING -> Keystore.receiveKeySeed()
                    AccountKeyRotation.SealKind.ED25519 -> Keystore.storedAccountDeviceSeed(deviceId)
                } ?: break
                val plain = try {
                    AccountKeyRotationFlow.open(hop, d, AccountKeyRotation.KeptDevice(deviceId, self.pubHex), secret)
                } finally {
                    if (d.kind == AccountKeyRotation.SealKind.XWING) secret.fill(0)
                }
                Keystore.installRotatedUmk(plain.umk, irkScheme(plain.irkScheme), hop.rotation.toEpoch)
                plain.adminRootSeed?.let { seed ->
                    if (PqHex.encode(PqHybrid.ed25519PublicKey(seed)) == hop.rotation.adminRootPubHex) Keystore.importAdminRoot(seed)
                }
                Keystore.setAdminRootPin(hop.rotation.adminRootPubHex)
                plain.umk.fill(0)
                installed = true
                deviceAuth(user, deviceId, "POST", "$path/ack")?.let { a -> runCatching { server.ackUmkRotation(user, deviceId, a, hop.rotation.toEpoch) } }
            }
            if (replay.adminRoot != pin && !installed) Keystore.setAdminRootPin(replay.adminRoot)
            val now = server.accountKeyState(user)
            if (now.irkPubHex == Keystore.irkPubHexIfKnown()?.lowercase()) {
                afterNewAccountKey(server, user, deviceId, deviceName)
                _status.value = Status.Done
            } else {
                _status.value = Status.Failed
            }
        } catch (e: HttpException) {
            // A removed device hears `403 device-removed` and the account-gone path takes over.
            if (e.status != 403) _status.value = Status.Failed
        } catch (e: AccountKeyRotation.Failure) {
            _status.value = Status.Failed
        } finally {
            umk.fill(0)
        }
    }

    /** What a device does once it holds the new account key: tokens and delegates the old key signed go, its own
     *  name goes back into the directory under the new key, its identities get their PQ bindings again. */
    suspend fun afterNewAccountKey(server: FlagshipServerClient, user: String, deviceId: String, deviceName: String?) {
        runCatching { com.flagshipserver.app.core.AccountReadTokens.shared?.clear() }
        // Every server ended its sessions at the change: this device pairs itself again under the new key.
        runCatching { repairSessions(user) }.onFailure { ErrorLog.step("account-key", "pair again: ${it.javaClass.simpleName}") }
        runCatching { Keystore.clearWatchDelegate() }
        deviceName?.let { runCatching { publishSelfProfile(server, user, deviceId, it) } }
        runCatching { PqIdentityUpgrade.trigger() }
        runCatching { moveOtherPeoplesPlaces(server, user, deviceId, Keystore.accountKeyEpoch()) }
    }

    /** This device's name, encrypted under the current account key and signed by its device key. */
    suspend fun publishSelfProfile(server: FlagshipServerClient, user: String, deviceId: String, name: String) {
        val u = user.lowercase()
        val key = Keystore.sessionAccountDeviceKey(u, deviceId) ?: return
        val umk = Keystore.umkSeedIfOpen() ?: return
        try {
            val dirPath = "/api/accounts/$u/directory"
            val directory = server.accountDirectory(u, deviceAuth(u, deviceId, "GET", dirPath) ?: return)
            val expected = directory.selfProfiles.firstOrNull { it.deviceId == deviceId }?.revision ?: 0
            val revision = expected + 1
            val c = AccountMetadata.encrypt(name, AccountMetadata.deriveDeviceDirectoryKey(umk),
                AccountMetadataCoordinates(u, AccountMetadataRecordType.DEVICE_SELF_PROFILE, revision, 1, deviceId))
            val issuedAt = System.currentTimeMillis()
            val sig = key.signer.sign(AccountMetadata.canonicalDeviceSelfProfile(u, deviceId, revision, 1, c, issuedAt, key.pubHex))
            val path = "/api/accounts/$u/devices/$deviceId/profile"
            server.putDeviceSelfProfile(u, deviceId, deviceAuth(u, deviceId, "PUT", path) ?: return, DirectoryProfileWriteRequest(
                DirectoryProfileEnvelope(u, deviceId, revision, 1, c.nonceHex, c.ciphertextHex, issuedAt, key.pubHex, HexUtil.encode(sig)), expected,
            ))
        } finally {
            umk.fill(0)
        }
    }

    // ── Other people's servers after a change (docs/account-key-rotation.md "Other owners' servers") ──

    /** What the identity rollovers need: the share client (inbox, box posts) and the apps this phone joined. Set by MainActivity. */
    class RolloverDeps(
        val shares: com.flagshipserver.app.core.ServerShareClient,
        val book: () -> com.flagshipserver.app.core.InviteOwnerBook,
        val dataApex: () -> String,
    )
    @Volatile var rolloverDeps: RolloverDeps? = null

    /** The moves done for one change, kept with the account's other key-change state: `{toEpoch, done, total}`. */
    private object KeystoreDoneStore : com.flagshipserver.app.core.IdentityRollover.DoneStore {
        private fun read(): JsonObject? = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(Keystore.identityRolloverState() ?: "") as? JsonObject }.getOrNull()
        private fun epochOf(o: JsonObject?) = (o?.get("toEpoch") as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull()
        override fun done(toEpoch: Long): Set<String> {
            val o = read()?.takeIf { epochOf(it) == toEpoch } ?: return emptySet()
            return (o["done"] as? JsonArray)?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }?.toSet().orEmpty()
        }
        override fun save(toEpoch: Long, done: Set<String>, total: Int) {
            Keystore.setIdentityRolloverState(buildJsonObject {
                put("toEpoch", toEpoch); put("total", total)
                put("done", JsonArray(done.map { kotlinx.serialization.json.JsonPrimitive(it) }))
            }.toString())
        }
        fun pending(): Long? {
            val o = read() ?: return null
            val total = (o["total"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull() ?: 0
            val e = epochOf(o) ?: return null
            return e.takeIf { total == 0 || done(e).size < total }
        }
        fun progress(): com.flagshipserver.app.core.IdentityRollover.Progress? {
            val o = read() ?: return null
            val e = epochOf(o) ?: return null
            val total = (o["total"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull() ?: 0
            return com.flagshipserver.app.core.IdentityRollover.Progress(done(e).size, total).takeIf { total > 0 }
        }
    }

    /** The progress card's count of shares and joined apps on other people's servers moved to the new key. */
    fun otherPlacesProgress(): com.flagshipserver.app.core.IdentityRollover.Progress? = runCatching { KeystoreDoneStore.progress() }.getOrNull()

    /**
     * Moves this phone's shares and the apps it joined on other people's servers to the new account key's keys, and
     * "Shared with me" to the new key's list. Runs after a change this phone made or took, then at each unlock until
     * every one moved. Never prompts: it needs the open session.
     */
    suspend fun moveOtherPeoplesPlaces(server: FlagshipServerClient, user: String, deviceId: String, toEpoch: Long? = null): com.flagshipserver.app.core.IdentityRollover.Progress? {
        val deps = rolloverDeps ?: return null
        val u = user.lowercase()
        val store = KeystoreDoneStore
        val epoch = toEpoch ?: store.pending() ?: return null
        val umk = Keystore.umkSeedIfOpen() ?: return null
        val retired = Keystore.retiredUmkEpochs().sortedDescending().mapNotNull { runCatching { Keystore.retiredUmkSeed(it) }.getOrNull() }
        val io = object : com.flagshipserver.app.core.IdentityRollover.Io {
            override suspend fun inbox(umk: ByteArray) = deps.shares.inboxWith(umk)
            override suspend fun saveInbox(umk: ByteArray, entry: com.flagshipserver.app.core.SharedEntry) { deps.shares.saveToInboxWith(umk, entry) }
            override suspend fun deleteInbox(umk: ByteArray, entryId: String) = deps.shares.inboxDeleteWith(umk, entryId)
            override suspend fun attest(keyPubHex: String): JsonObject? {
                val path = "/api/accounts/$u/devices/$deviceId/rollover-key-attestation"
                val auth = deviceAuth(u, deviceId, "POST", path) ?: return null
                val key = Keystore.sessionAccountDeviceKey(u, deviceId) ?: return null
                val at = System.currentTimeMillis()
                val sig = key.signer.sign(com.flagshipserver.app.core.IdentityRollover.canonicalAttestationRequest(u, deviceId, keyPubHex, at))
                val body = buildJsonObject {
                    put("request", buildJsonObject { put("username", u); put("deviceId", deviceId); put("keyPubHex", keyPubHex); put("issuedAt", at) })
                    put("signature", HexUtil.encode(sig))
                }
                return server.rolloverKeyAttestation(u, deviceId, auth, body)["attestation"] as? JsonObject
            }
            override suspend fun post(host: String, path: String, body: JsonObject) = deps.shares.postToBox(host, path, body)
            override fun joinedApps() = deps.book().joinedApps()
            override fun dataApex() = deps.dataApex()
            override fun now() = System.currentTimeMillis()
        }
        return try {
            com.flagshipserver.app.core.IdentityRollover.run(umk, retired, epoch, io, store)
        } finally {
            umk.fill(0); retired.forEach { it.fill(0) }
        }
    }

    // ── The servers' keys after a change (docs/account-key-rotation.md "Servers") ──────────────────

    /** What the re-key steps need beyond `.com`'s account API; set by MainActivity, null on a mock run. */
    class RekeyDeps(
        val mailbox: com.flagshipserver.app.api.SecretMailboxClient,
        val sessions: com.flagshipserver.app.api.SessionStoring,
        /** A server's `GET /api/screens/account-key/status`, over this device's session there; null without one. */
        val boxStatus: (suspend (String) -> com.flagshipserver.app.api.AccountKeyBoxStatus?)? = null,
    )
    @Volatile var rekeyDeps: RekeyDeps? = null

    /** The live servers with a key this device pinned, with the receive key verified under it when `.com` has one. */
    suspend fun rekeyTargets(user: String): List<com.flagshipserver.app.core.ServerRekeys.Target> {
        val mailbox = rekeyDeps?.mailbox ?: return emptyList()
        val pods = mailbox.fetchPods(user.lowercase()).pods
        return com.flagshipserver.app.core.ServerRekeys.targets(pods.map { it.serverDomain to (it.revokedAt != null) }) {
            com.flagshipserver.app.core.ServerKeyPins.shared.pinnedStk(it)
        }.map { t ->
            val kem = runCatching {
                com.flagshipserver.app.core.pq.BoxKem.fetchVerified(
                    t.serverDomain, HexUtil.encode(t.boxPub), mailbox.fetchPqKeyBinding(t.serverDomain), mailbox.fetchBoxKem(t.serverDomain),
                )
            }.getOrNull()
            t.copy(boxKemPub = kem)
        }
    }

    /** Each target's disk passphrase from `.com`'s copy, opened with [irkSeeds] (the old key before the copy is sealed again). */
    suspend fun diskKeys(user: String, targets: List<com.flagshipserver.app.core.ServerRekeys.Target>, irkSeeds: List<ByteArray>, umks: List<ByteArray> = emptyList()): Map<String, ByteArray> {
        val mailbox = rekeyDeps?.mailbox ?: return emptyMap()
        val out = mutableMapOf<String, ByteArray>()
        for (t in targets) {
            val onFile = runCatching { mailbox.fetchSealedLuksKey(t.serverDomain, user.lowercase()) }.getOrNull() ?: continue
            val sealed = HexUtil.decode(onFile.sealedKey) ?: continue
            com.flagshipserver.app.core.ServerRekeys.openDiskKey(t.serverDomain, sealed, irkSeeds, umks)?.let { out[t.serverDomain] = it }
        }
        return out
    }

    /** Every account-key seed [umk] makes, in each scheme (a retired key's public half is not kept here). */
    private fun allIrkSeeds(umk: ByteArray): List<ByteArray> =
        IrkLineage.Scheme.values().flatMap { scheme -> (1..4).map { IrkLineage.seed(umk, scheme, it) } }

    private const val REKEY_WATCH_MS = 90L * 24 * 3_600_000

    /**
     * Rebuilds and sends again what each server still reports due (docs/account-key-rotation.md "Servers"): a re-key
     * lost between the change and the outbox. Only an admin device (each re-key needs the bare admin root), while the
     * session is open; never prompts. [statuses] by server name; read from the servers when null. Returns the servers
     * it sent to; once every server answered with nothing due, the unlock check stops.
     */
    suspend fun resendDue(user: String, statuses: Map<String, com.flagshipserver.app.api.AccountKeyBoxStatus>? = null): List<String> {
        val deps = rekeyDeps ?: return emptyList()
        if (!Keystore.hasAdminRoot()) return emptyList()
        val keyEpoch = Keystore.accountKeyEpoch()
        val targets = rekeyTargets(user)
        val got = statuses ?: targets.mapNotNull { t -> deps.boxStatus?.let { f -> runCatching { f(t.serverDomain) }.getOrNull() }?.let { t.serverDomain to it } }.toMap()
        val waiting = outbox().mapNotNull { (it["serverDomain"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.lowercase() }.toSet()
        val due = com.flagshipserver.app.core.ServerRekeys.dueFamilies(got, keyEpoch, waiting)
        if (statuses == null && due.isEmpty() && waiting.isEmpty() && got.size == targets.size && got.values.all { it.trustedEpoch == keyEpoch }) {
            Keystore.setServerRekeyWatchUntil(null)
        }
        if (due.isEmpty()) return emptyList()
        val umk = Keystore.umkSeedIfOpen() ?: return emptyList()
        val rootSeed = runCatching { Keystore.adminRootSeed() }.getOrNull()
        if (rootSeed == null) {
            umk.fill(0)
            return emptyList()
        }
        val retired = Keystore.retiredUmkEpochs().mapNotNull { runCatching { Keystore.retiredUmkSeed(it) }.getOrNull() }
        try {
            val newIrk = Keystore.irkPubHexIfKnown()?.let { IrkLineage.findRegistered(umk, it) }?.seed
            val seeds = listOfNotNull(newIrk) + retired.flatMap { allIrkSeeds(it) }
            val dueTargets = targets.filter { it.serverDomain in due }
            val disk = diskKeys(user, dueTargets.filter { "disk" in due[it.serverDomain].orEmpty() }, seeds, listOf(umk) + retired)
            val rootPub = PqHex.encode(PqHybrid.ed25519PublicKey(rootSeed))
            val hybrid = QuantumSafetyService.rootSigner(user, "admin-root", Ed25519Sign(rootSeed), rootPub)
            val items = com.flagshipserver.app.core.ServerRekeys.build(
                dueTargets, keyEpoch, retired.firstOrNull(), umk, System.currentTimeMillis(), AccountKeyRotation.seedSigner(rootSeed), hybrid,
                families = due, diskKeys = disk, newIrk = newIrk?.let { AccountKeyRotation.seedSigner(it) },
            )
            disk.values.forEach { it.fill(0) }
            if (items.isEmpty()) return emptyList()
            Keystore.setServerRekeyOutbox(JsonArray(outbox() + items.map { buildJsonObject { put("serverDomain", it.serverDomain); put("carrier", it.carrier) } }).toString())
            runCatching { flushServerRekeys() }
            return items.map { it.serverDomain }.distinct()
        } finally {
            umk.fill(0); rootSeed.fill(0); retired.forEach { it.fill(0) }
        }
    }

    /** After a change this device made: the servers' re-keys to `.com`, the disk keys sealed again, this device paired again. */
    suspend fun afterRotation(user: String, oldUmk: ByteArray, newUmk: ByteArray, r: AccountKeyRotation.Rotation, items: List<com.flagshipserver.app.core.ServerRekeys.Item>) {
        Keystore.setServerRekeyWatchUntil(System.currentTimeMillis() + REKEY_WATCH_MS)
        val queued = (outbox() + items.map { buildJsonObject { put("serverDomain", it.serverDomain); put("carrier", it.carrier) } })
        Keystore.setServerRekeyOutbox(JsonArray(queued).toString())
        runCatching { flushServerRekeys() }
        val reseal = buildJsonObject {
            put("oldIrkPubHex", r.oldIrkPubHex); put("newIrkPubHex", r.newIrkPubHex); put("newIrkScheme", r.newIrkScheme); put("toEpoch", r.toEpoch)
        }
        val failed = runCatching { resealDiskKeys(user, oldUmk, newUmk, reseal) }.getOrNull()
        Keystore.setDiskResealPending(if (failed == null || failed.isNotEmpty()) reseal.toString() else null)
        runCatching { repairSessions(user) }
        // Its shares and joined apps on other people's servers move at the next unlock check (it holds the session).
        runCatching { KeystoreDoneStore.save(r.toEpoch.toLong(), emptySet(), 0) }
        AccountKeyService.request()
    }

    private fun outbox(): List<JsonObject> = runCatching {
        (kotlinx.serialization.json.Json.parseToJsonElement(Keystore.serverRekeyOutbox() ?: "[]") as JsonArray).mapNotNull { it as? JsonObject }
    }.getOrDefault(emptyList())

    /** Posts what waits; `.com` keeping it or refusing it (stale, not this account's) empties its slot. */
    suspend fun flushServerRekeys() {
        val mailbox = rekeyDeps?.mailbox ?: return
        val items = outbox()
        if (items.isEmpty()) return
        val left = items.filter { item ->
            val domain = (item["serverDomain"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: return@filter false
            val carrier = item["carrier"] as? JsonObject ?: return@filter false
            val status = mailbox.postRekeyDeposit(domain, carrier)
            !(status in 200..299 || status == 400 || status == 403 || status == 409)
        }
        Keystore.setServerRekeyOutbox(if (left.isEmpty()) null else JsonArray(left).toString())
    }

    /** The disk key `.com` holds for each server, opened with the old account key and sealed again to the new one. */
    private suspend fun resealDiskKeys(user: String, oldUmk: ByteArray, newUmk: ByteArray, change: JsonObject): List<String> {
        val mailbox = rekeyDeps?.mailbox ?: return emptyList()
        fun str(k: String) = (change[k] as? kotlinx.serialization.json.JsonPrimitive)?.content
        val oldSeed = IrkLineage.findRegistered(oldUmk, str("oldIrkPubHex") ?: "")?.seed ?: error("old account key not found")
        val scheme = when (AccountKeyRotation.IrkScheme.of(str("newIrkScheme") ?: "")) {
            AccountKeyRotation.IrkScheme.WEB -> IrkLineage.Scheme.WEB
            AccountKeyRotation.IrkScheme.IOS -> IrkLineage.Scheme.IOS
            else -> IrkLineage.Scheme.ANDROID
        }
        val newSeed = IrkLineage.seed(newUmk, scheme, 1)
        if (PqHex.encode(PqHybrid.ed25519PublicKey(newSeed)) != str("newIrkPubHex")) error("new account key does not match")
        val toEpoch = str("toEpoch")?.toLongOrNull() ?: error("toEpoch")
        // The new account receive key goes to `.com` under the new account key first (pq-suites.md §24).
        val dd = com.flagshipserver.app.core.pq.DiskDeposit
        val kemStatus = mailbox.putAccountKem(user, dd.bindingJson(user, dd.accountKemSeed(newUmk), newSeed, System.currentTimeMillis()))
        if (kemStatus !in 200..299) error("account receive key not published ($kemStatus)")
        val failed = mutableListOf<String>()
        for (t in rekeyTargets(user)) {
            try {
                val onFile = runCatching { mailbox.fetchSealedLuksKey(t.serverDomain, user.lowercase()) }.getOrNull() ?: continue
                val sealed = HexUtil.decode(onFile.sealedKey) ?: continue
                val body = com.flagshipserver.app.core.ServerRekeys.resealBody(t.serverDomain, sealed, oldSeed, oldUmk, newSeed, newUmk, toEpoch, System.currentTimeMillis()) ?: continue
                val status = mailbox.postSealedLuksKeyRekey(t.serverDomain, body)
                if (status !in 200..299 && status != 409) failed += t.serverDomain
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Throwable) {
                failed += t.serverDomain
            }
        }
        oldSeed.fill(0); newSeed.fill(0)
        return failed
    }

    /** A reseal that did not finish, done with the retired account key of that change. */
    private suspend fun retryDiskReseal(user: String) {
        val text = Keystore.diskResealPending() ?: return
        val change = kotlinx.serialization.json.Json.parseToJsonElement(text) as? JsonObject ?: return Keystore.setDiskResealPending(null)
        val umk = Keystore.umkSeedIfOpen() ?: return
        try {
            for (epoch in Keystore.retiredUmkEpochs()) {
                val old = Keystore.retiredUmkSeed(epoch) ?: continue
                val failed = runCatching { resealDiskKeys(user, old, umk, change) }.getOrNull()
                old.fill(0)
                if (failed != null && failed.isEmpty()) return Keystore.setDiskResealPending(null)
            }
        } finally {
            umk.fill(0)
        }
    }

    /** This device pairs itself again with every server it had a session on, under the token it holds. */
    suspend fun repairSessions(user: String) {
        val deps = rekeyDeps ?: return
        val u = user.lowercase()
        val irk = Keystore.deriveIRK(com.flagshipserver.app.core.FSStrings.get(com.flagshipserver.app.R.string.authorize_flagship))
        val irkPubHex = Keystore.irkPubHexIfKnown() ?: return
        for (t in rekeyTargets(u)) {
            val token = deps.sessions.sessionToken(com.flagshipserver.app.core.PodInfo.podId(t.serverDomain)) ?: continue
            runCatching {
                val order = com.flagshipserver.app.core.CreateTimePairing.build(t.serverDomain, irk, token = token)
                deps.mailbox.depositPairing(t.serverDomain, com.flagshipserver.app.core.PairingOrderDeposit.buildDeposit(u, t.serverDomain, order.pairingOrderJson, t.boxPub, irk, irkPubHex))
            }.onFailure { ErrorLog.step("account-key", "pair again: ${it.javaClass.simpleName}") }
        }
    }

    // ── The rotator after a crash ───────────────────────────────────────

    suspend fun resumePending(server: FlagshipServerClient, user: String, deviceId: String, deviceName: String?) {
        val bodyText = Keystore.pendingRotationBody() ?: return
        val body = kotlinx.serialization.json.Json.parseToJsonElement(bodyText) as? JsonObject ?: run { Keystore.clearPendingRotation(); return }
        val r = AccountKeyRotationFlow.parseRotation(body["rotation"]) ?: run { Keystore.clearPendingRotation(); return }
        if (r.username != user.lowercase()) return
        val state = server.accountKeyState(user)
        when (AccountKeyRotationFlow.decidePending(r, state.irkPubHex, System.currentTimeMillis())) {
            AccountKeyRotationFlow.PendingAction.PROMOTE -> promote(server, user, deviceId, deviceName, r)
            AccountKeyRotationFlow.PendingAction.RETRY -> {
                try {
                    server.applyAccountKeyRotation(user, body)
                    promote(server, user, deviceId, deviceName, r)
                } catch (e: HttpException) {
                    if (e.status in 400..499) Keystore.clearPendingRotation()
                }
            }
            AccountKeyRotationFlow.PendingAction.DROP -> Keystore.clearPendingRotation()
        }
    }

    /** `.com` applied the staged hop: its UMK (and admin root, when it changed) become this device's. Throws while
     *  the session is locked (the next unlock promotes it). */
    suspend fun promote(server: FlagshipServerClient, user: String, deviceId: String, deviceName: String?, r: AccountKeyRotation.Rotation) {
        val umk = Keystore.pendingRotationUmk() ?: error("pending account key unreadable")
        val root = Keystore.pendingRotationAdminRoot()
        Keystore.installRotatedUmk(umk, irkScheme(AccountKeyRotationFlow.scheme(r)), r.toEpoch)
        root?.let { Keystore.importAdminRoot(it) }
        Keystore.setAdminRootPin(r.adminRootPubHex)
        Keystore.clearPendingRotation()
        umk.fill(0); root?.fill(0)
        afterNewAccountKey(server, user, deviceId, deviceName)
    }

    // ── Receive key (Phase 0) ───────────────────────────────────────────

    suspend fun publishReceiveKey(server: FlagshipServerClient, user: String, deviceId: String) {
        val pub = Keystore.ensureReceiveKey() ?: return
        val key = Keystore.sessionAccountDeviceKey(user, deviceId) ?: return
        if (Keystore.receiveKeyPublishedFor() == key.pubHex) return
        val u = user.lowercase()
        val issuedAt = System.currentTimeMillis()
        val sig = key.signer.sign(AccountKeyRotation.canonicalDeviceReceiveKey(u, deviceId, key.pubHex, pub, issuedAt))
        val path = "/api/accounts/$u/devices/$deviceId/receive-key"
        val auth = deviceAuth(u, deviceId, "PUT", path) ?: return
        server.putDeviceReceiveKey(u, deviceId, auth, buildJsonObject {
            put("receiveKey", buildJsonObject {
                put("username", u); put("deviceId", deviceId); put("devicePubHex", key.pubHex); put("xwingPubHex", pub); put("issuedAt", issuedAt)
            })
            put("signatureHex", HexUtil.encode(sig))
        })
        Keystore.setReceiveKeyPublishedFor(key.pubHex)
    }

    // ── Derived device key → random (Phase 0) ───────────────────────────

    /**
     * An admin device whose account device key is HKDF(UMK) replaces it: the admin root authorises the new random
     * key and signs its grant (same scopes). A device without the admin root cannot (see the doc); it is left as
     * it is and a rotation asks for it to be added again.
     */
    /**
     * A phone that came back through cloud recovery's instant path holds the account key but is no device of the
     * account: nothing registered its id, so it can't read Trusted devices or stay in an account-key change (the
     * lost-device key change needs it kept). It registers itself with its account-key-derived device key under a
     * member grant the account key signs (what Add a device gives a device it does not promote); [migrateDeviceKey]
     * then gives it a key of its own once it holds the admin root. Returns "present", "registered" or "skipped".
     */
    suspend fun registerSelfIfMissing(server: FlagshipServerClient, user: String, deviceId: String, now: Long = System.currentTimeMillis()): String {
        val u = user.lowercase()
        if (!Regex("^[0-9a-f]{32}$").matches(deviceId)) return "skipped"
        val auth = deviceAuth(u, deviceId, "GET", "/api/accounts/$u/directory") ?: return "skipped"
        try {
            val dir = server.accountDirectory(u, auth)
            if (dir.devices.any { it.deviceId.lowercase() == deviceId && it.revokedAt == null }) return "present"
        } catch (e: com.flagshipserver.app.core.HttpException) {
            if (e.status != 401 && e.status != 403) return "skipped"
        }
        val key = Keystore.sessionAccountDeviceKey(u, deviceId) ?: return "skipped"
        val umk = Keystore.umkSeedIfOpen() ?: return "skipped"
        try {
            // A stored random key belongs to a device `.com` admitted; only the derived one is new here.
            if (!AccountKeyRotation.deviceKeyIsUmkDerived(umk, u, deviceId, key.pubHex)) return "skipped"
        } finally {
            umk.fill(0)
        }
        val scopes = com.flagshipserver.app.core.PairingGrants.MEMBER_SCOPES
        val grantId = java.util.UUID.randomUUID().toString().lowercase()
        val expiresAt = now + 90L * 24 * 3_600_000
        val bytes = com.flagshipserver.app.core.DeviceCapabilityGrant.canonicalBytes(grantId, u, deviceId, key.pubHex, scopes, now, expiresAt)
        val irk = Keystore.deriveIRK(com.flagshipserver.app.core.FSStrings.get(com.flagshipserver.app.R.string.authorize_flagship))
        val body = buildJsonObject {
            put("grant", buildJsonObject {
                put("grantId", grantId); put("username", u); put("deviceId", deviceId); put("devicePubKey", key.pubHex)
                put("scopes", JsonArray(scopes.map { kotlinx.serialization.json.JsonPrimitive(it) })); put("issuedAt", now); put("expiresAt", expiresAt)
            })
            put("signature", HexUtil.encode(irk.sign(bytes)))
        }
        return if (server.mintDeviceGrant(u, body)) "registered" else "present"
    }

    /** Makes an id this profile's device id and saves it; set by MainActivity (AppState.adoptRegisteredDeviceId). */
    @Volatile var adoptDeviceId: ((String) -> Unit)? = null

    /**
     * Which device of the account this phone is ([com.flagshipserver.app.core.RecoveredDeviceAdoption]): once per
     * account and device id, at an unlock or right after a recovery. Never prompts; the admin root is used only when
     * the open session can read it. Returns the settled id, or null when nothing was settled.
     */
    suspend fun settleDeviceId(server: FlagshipServerClient, user: String, deviceId: String): String? {
        val u = user.lowercase()
        val umk = Keystore.umkSeedIfOpen() ?: return null
        try {
            val deps = com.flagshipserver.app.core.RecoveredDeviceAdoption.Deps(
                confirmedId = { Keystore.confirmedAccountDeviceId() },
                formerId = { Keystore.formerAccountDeviceId() },
                localIds = { QuantumSafetyService.pqKeys?.entries("device").orEmpty().map { it.subjectId } },
                grants = { deviceGrantsWithAccountKey(server, u) },
                storedKeyPub = { id -> Keystore.storedAccountDeviceSeed(id)?.let { HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(it).publicKey) } },
                derivedKeyPub = { id -> HexUtil.encode(AccountMetadata.deriveAccountDevicePub(umk, u, id)) },
                reclaim = { id, oldPub, scopes -> reclaimFormerDevice(server, u, id, oldPub, scopes) },
                register = { id -> registerSelfIfMissing(server, u, id) },
                adopt = { id -> adoptDeviceId?.invoke(id) },
                confirm = { id -> Keystore.setConfirmedAccountDeviceId(id); Keystore.clearFormerAccountDeviceId() },
            )
            return when (val o = com.flagshipserver.app.core.RecoveredDeviceAdoption.run(u, deviceId, deps)) {
                is com.flagshipserver.app.core.RecoveredDeviceAdoption.Outcome.Kept -> o.deviceId
                is com.flagshipserver.app.core.RecoveredDeviceAdoption.Outcome.Adopted -> o.deviceId
                is com.flagshipserver.app.core.RecoveredDeviceAdoption.Outcome.Reclaimed -> o.deviceId
                is com.flagshipserver.app.core.RecoveredDeviceAdoption.Outcome.Registered -> o.deviceId
                else -> null
            }
        } finally {
            umk.fill(0)
        }
    }

    private suspend fun deviceGrantsWithAccountKey(server: FlagshipServerClient, u: String): JsonObject? {
        val tokens = com.flagshipserver.app.core.AccountReadTokens.shared ?: return null
        val irk = runCatching { KeystoreIrkAccess().resolve(com.flagshipserver.app.core.FSStrings.get(com.flagshipserver.app.R.string.authorize_flagship)) }.getOrNull() ?: return null
        val token = tokens.mintWithAccountKey(u, com.flagshipserver.app.core.ReadTokenSigner.Irk(irk.signer, irk.pubHex)) ?: return null
        return runCatching { server.deviceGrants(u, token) }.getOrNull()
    }

    /**
     * This phone's own former entry (the id kept at sign-out), whose key sign-out erased: the admin root gives it a new
     * random key under the same scopes (`flagship/device-key-rotate/v1`), so the phone comes back as the same device.
     */
    private suspend fun reclaimFormerDevice(server: FlagshipServerClient, u: String, deviceId: String, oldPubHex: String, scopes: List<String>): Boolean {
        if (!Keystore.hasAdminRoot()) return false
        val rootSeed = runCatching { Keystore.adminRootSeed() }.getOrNull() ?: return false
        val body = try {
            deviceKeyRotateBody(u, deviceId, oldPubHex.lowercase(), scopes.ifEmpty { listOf("view-directory") }, rootSeed, System.currentTimeMillis())
        } finally {
            rootSeed.fill(0)
        }
        Keystore.storeAccountDeviceSeed(deviceId, body.newSeed)
        return try {
            server.rotateDeviceKey(u, deviceId, body.body)
            Keystore.markAccountDeviceKeyRandom()
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Throwable) {
            val auth = deviceAuth(u, deviceId, "GET", "/api/accounts/$u/directory")
            val applied = auth != null && runCatching { server.accountDirectory(u, auth) }.isSuccess
            if (applied) Keystore.markAccountDeviceKeyRandom() else Keystore.deleteAccountDeviceSeed(deviceId)
            applied
        }
    }

    suspend fun migrateDeviceKey(server: FlagshipServerClient, user: String, deviceId: String, deviceName: String?) {
        if (Keystore.accountDeviceKeyIsRandom()) return
        val u = user.lowercase()
        val umk = Keystore.umkSeedIfOpen() ?: return
        try {
            val current = Keystore.sessionAccountDeviceKey(u, deviceId) ?: return
            if (!AccountKeyRotation.deviceKeyIsUmkDerived(umk, u, deviceId, current.pubHex)) { Keystore.markAccountDeviceKeyRandom(); return }
            if (!Keystore.hasAdminRoot()) return
            val rootSeed = runCatching { Keystore.adminRootSeed() }.getOrNull() ?: return
            val rootPub = PqHex.encode(PqHybrid.ed25519PublicKey(rootSeed))
            val directory = server.accountDirectory(u, deviceAuth(u, deviceId, "GET", "/api/accounts/$u/directory") ?: return)
            val body = deviceKeyRotateBody(u, deviceId, current.pubHex, directory, rootSeed, System.currentTimeMillis())
            rootSeed.fill(0)
            server.rotateDeviceKey(u, deviceId, body.body)
            Keystore.replaceAccountDeviceSeed(deviceId, body.newSeed)
            Keystore.setReceiveKeyPublishedFor(null)
            ErrorLog.step("account-key", "device key replaced by a random one (root ${rootPub.take(8)})")
            deviceName?.let { runCatching { publishSelfProfile(server, u, deviceId, it) } }
            runCatching { PqIdentityUpgrade.trigger() }
        } finally {
            umk.fill(0)
        }
    }

    class DeviceKeyRotateBody(val body: JsonObject, val newSeed: ByteArray, val newPubHex: String)

    /** `flagship/device-key-rotate/v1` for a new random key, with its grant: the device's live scopes, admin root. */
    fun deviceKeyRotateBody(
        u: String, deviceId: String, oldPubHex: String, directory: com.flagshipserver.app.api.AccountDirectoryResponse,
        rootSeed: ByteArray, now: Long, newSeed: ByteArray = ByteArray(32).also(java.security.SecureRandom()::nextBytes),
    ): DeviceKeyRotateBody {
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val scopes = directory.grants.filter { it.revokedAt == null && it.deviceId.lowercase() == deviceId && it.expiresAt > now }
            .flatMap { it.scopes(json) }.distinct().ifEmpty { listOf("view-directory") }
        return deviceKeyRotateBody(u, deviceId, oldPubHex, scopes, rootSeed, now, newSeed)
    }

    fun deviceKeyRotateBody(
        u: String, deviceId: String, oldPubHex: String, scopes: List<String>,
        rootSeed: ByteArray, now: Long, newSeed: ByteArray = ByteArray(32).also(java.security.SecureRandom()::nextBytes),
    ): DeviceKeyRotateBody {
        val newPub = PqHex.encode(PqHybrid.ed25519PublicKey(newSeed))
        val msg = AccountKeyRotation.canonicalDeviceKeyRotate(u, deviceId, oldPubHex, newPub, now)
        val grantId = java.util.UUID.randomUUID().toString().lowercase()
        val expiresAt = now + 90L * 24 * 3_600_000
        val grantBytes = com.flagshipserver.app.core.DeviceCapabilityGrant.canonicalBytes(grantId, u, deviceId, newPub, scopes, now, expiresAt)
        val root = Ed25519Sign(rootSeed)
        val body = buildJsonObject {
            put("rotate", buildJsonObject {
                put("username", u); put("deviceId", deviceId); put("oldDevicePubHex", oldPubHex); put("newDevicePubHex", newPub); put("issuedAt", now)
            })
            put("newKeySignatureHex", HexUtil.encode(Ed25519Sign(newSeed).sign(msg)))
            put("adminRootSignatureHex", HexUtil.encode(root.sign(msg)))
            put("grant", buildJsonObject {
                put("grant", buildJsonObject {
                    put("grantId", grantId); put("username", u); put("deviceId", deviceId); put("devicePubKey", newPub)
                    put("scopes", JsonArray(scopes.map { kotlinx.serialization.json.JsonPrimitive(it) })); put("issuedAt", now); put("expiresAt", expiresAt)
                })
                put("signature", HexUtil.encode(root.sign(grantBytes)))
                put("signerRoot", "admin-root")
            })
        }
        return DeviceKeyRotateBody(body, newSeed, newPub)
    }
}
