package com.flagshipserver.app.core.pq

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * A device's own credential as its account session (docs/architecture-v2/pq-suites.md §27, §28, §29; Q01 P08). An admin
 * approved the credential's exact public keys and permissions (an admin phone over QR pipe v3, or the account's
 * recovery window); the device then signs every order as `flagship/command/v1` with it.
 *
 * At rest ([CredentialChainRecord], public): the authorization chain from genesis, the newest verified head receipt and
 * the enrolment secrets in their §31.5 stored form (sealed to the credential's kemBackup key, with the approver's
 * delivery signature). The private halves live with the platform ([com.flagshipserver.app.keystore.PhoneCredentialStore]).
 * Kotlin counterpart of iOS `CredentialSession.swift` and the webapp's `lib/browserSession.js`.
 */
@Serializable
data class CredentialChainRecord(
    val v: Int = CURRENT_VERSION,
    val accountId: String,
    val credId: String,
    /** The credential's record (§27.1) as canonical JSON text. */
    val record: String,
    val genesisHash: String,
    /** Every chain entry from genesis, as canonical JSON text. */
    val hops: List<String>,
    val receipt: HeldHeadReceipt? = null,
    /** [EnrolmentV3.StoredSecrets.json] as canonical text (null when nothing was delivered). */
    val enrolSecrets: String? = null,
    /** The account's name as `.com` last answered it (a joined device knows only the accountId at first). */
    val username: String? = null,
) {
    val entries: List<JsonElement> get() = hops.mapNotNull { StrictJson.parse(it) }

    companion object {
        const val CURRENT_VERSION = 1
    }
}

class CredentialSessionException(val code: String, val op: String? = null) : Exception("credential-session: $code")

/** What a session may do with an op now (§28.4, §29.5). */
enum class CredentialActionState {
    OK,

    /** The credential lacks the op's permission: the screen says "Needs approval on an admin device" or hides it. */
    NEEDS_APPROVAL,

    /** The op is F and no fresh receipt covers the head: the screen says "Waiting for the latest account state". */
    NEEDS_FRESH,
}

class CredentialSession(chain: CredentialChainRecord, now: Long, receiptKeys: List<HeadReceipt.ReceiptKey> = emptyList()) {
    var chain: CredentialChainRecord = chain
        private set
    var state: AuthState.State
        private set
    var permissions: List<String>
        private set
    val credentialRecord: CredentialRecord
    val kind: String get() = credentialRecord.kind
    val accountId: String get() = chain.accountId
    val credId: String get() = chain.credId
    val version: Long get() = long(state.body["version"]) ?: 0L
    private var readTokenCache: Pair<String, Long>? = null

    init {
        if (chain.v != CredentialChainRecord.CURRENT_VERSION) throw CredentialSessionException("unsupported-version")
        credentialRecord = try {
            Credential.parseRecord(StrictJson.parse(chain.record))
        } catch (_: CredentialException) {
            throw CredentialSessionException("bad-encoding")
        }
        val s = verify(chain.entries, now, receiptKeys)
        if (str(s.body["accountId"]) != chain.accountId) throw CredentialSessionException("enrol-mismatch")
        val entry = AuthState.credentialIn(s.body, chain.credId, now)
        if (entry == null || str(entry["recordHash"]) != credentialRecord.recordHashHex) throw CredentialSessionException("credential-revoked")
        state = s
        permissions = perms(entry)
    }

    companion object {
        internal fun str(e: JsonElement?): String? = (e as? JsonPrimitive)?.takeIf { it.isString }?.content
        internal fun long(e: JsonElement?): Long? = (e as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull
        internal fun perms(entry: JsonObject): List<String> = (entry["permissions"] as? JsonArray)?.mapNotNull { str(it) } ?: emptyList()

        internal fun verify(entries: List<JsonElement>, now: Long, keys: List<HeadReceipt.ReceiptKey>): AuthState.State {
            if (entries.isEmpty()) throw CredentialSessionException("bad-encoding")
            try {
                return AuthState.effectiveHead(
                    entries, now, AuthState.ChainHolder.CLIENT,
                    verifyDecision = if (keys.isEmpty()) null else HeadReceipt.decisionVerifier(keys),
                ).head
            } catch (r: AuthState.Refusal) {
                throw CredentialSessionException(r.code)
            }
        }
    }

    val isAdmin: Boolean get() = "admin" in permissions

    /** Does the credential hold [permission] (exact, or `name:*`)? */
    fun holds(permission: String): Boolean = CommandV1.permissionMatches(permissions, permission)

    /** "fresh" | "needs-fetch" | "auth-state-stale" for the head under the held receipt. */
    fun freshness(now: Long): String = HeadReceiptStore.freshness(accountId, version, state.stateHash, chain.receipt, now)

    fun isFresh(now: Long): Boolean = freshness(now) == "fresh"

    /** What the session may do with [op] now. */
    fun actionState(op: String, serverId: String = "*", payload: JsonObject = JsonObject(emptyMap()), now: Long): CredentialActionState {
        if (!CommandV1.maySign(permissions, op, serverId, payload)) return CredentialActionState.NEEDS_APPROVAL
        if (CommandV1.needsReceipt(op, payload) && !isFresh(now)) return CredentialActionState.NEEDS_FRESH
        return CredentialActionState.OK
    }

    /**
     * The unsigned command for [op] on the session's head: the permission and F class checked first (nothing is opened
     * when they fail). Every op carries an `opId` (§29.4): pass the intent's own in `payload["opId"]` to retry it with
     * the same payload, else a new intent gets one now.
     */
    fun command(op: String, serverId: String = "*", payload: JsonObject = JsonObject(emptyMap()), now: Long, windowMs: Long? = null): CommandV1.Unsigned {
        val rule = CommandV1.RULES[op] ?: throw CredentialSessionException("unsupported-version", op)
        when (actionState(op, serverId, payload, now)) {
            CredentialActionState.NEEDS_APPROVAL -> throw CredentialSessionException("needs-admin-device", op)
            CredentialActionState.NEEDS_FRESH -> throw CredentialSessionException("auth-state-stale", op)
            CredentialActionState.OK -> Unit
        }
        val p = if (str(payload["opId"]) != null) payload else JsonObject(payload + ("opId" to JsonPrimitive(CommandV1.opId(now))))
        return CommandV1.Unsigned(
            op = op, accountId = accountId, serverId = serverId, signer = credId, authVersion = version, stateHash = state.stateHash,
            payload = p, nonce = CommandV1.nonce(), issuedAt = now, expiresAt = now + minOf(windowMs ?: rule.second, rule.second),
        )
    }

    /** Signs [op] (see [command]); an F op without a fresh receipt refreshes once through [client] first. */
    suspend fun signCommand(
        op: String, serverId: String = "*", payload: JsonObject = JsonObject(emptyMap()), now: () -> Long,
        signer: suspend () -> CredentialSigner, client: AuthStateClient? = null,
    ): CommandV1.Signed {
        if (client != null && actionState(op, serverId, payload, now()) == CredentialActionState.NEEDS_FRESH) {
            try {
                refresh(client, signer, now)
            } catch (e: CredentialSessionException) {
                if (e.code == "credential-revoked") throw e
            } catch (_: Exception) {
            }
        }
        return CommandV1.sign(command(op, serverId, payload, now()), signer())
    }

    /** A read token for the session's account (`com.read-token`, 30 days), minted by accountId so a rename keeps it. */
    suspend fun readToken(client: AuthStateClient, signer: suspend () -> CredentialSigner, now: () -> Long): String {
        readTokenCache?.let { (t, exp) -> if (exp - 60_000 > now()) return t }
        val cmd = signCommand("com.read-token", payload = JsonObject(mapOf("scope" to JsonPrimitive("account"))), now = now, signer = signer)
        val r = client.readToken(accountId, cmd.wire())
        readTokenCache = r.token to r.expiresAt
        r.username?.let { chain = chain.copy(username = it) }
        return r.token
    }

    /**
     * Fetches the entries after the session's head, verifies them on top of it (a lower or different chain is refused:
     * `.com` can withhold, never rewrite), keeps them and the head's receipt (signed, or the interim while no receipt key
     * is certified), and returns the new chain record for the caller to persist.
     */
    suspend fun refresh(client: AuthStateClient, signer: suspend () -> CredentialSigner, now: () -> Long): CredentialChainRecord {
        val token = readToken(client, signer, now)
        val got = client.chain(accountId, version, token)
        got.head?.let { if (it.version < version) throw CredentialSessionException("auth-state-rollback") }
        val keys = HeadReceiptStore.keys(runCatching { client.receiptKeyCerts() }.getOrDefault(emptyList()), now())
        val next = if (got.hops.isEmpty()) state else verify(chain.entries + got.hops, now(), keys)
        val nextVersion = long(next.body["version"]) ?: 0L
        val h = got.head
        if (nextVersion == version && h != null && h.version == version && h.stateHash != next.stateHash) throw CredentialSessionException("auth-state-fork")
        val entry = AuthState.credentialIn(next.body, credId, now())
        if (entry == null || str(entry["recordHash"]) != credentialRecord.recordHashHex) throw CredentialSessionException("credential-revoked")
        val receipt = HeadReceiptStore.record(got.receipt, accountId, now(), keys)
            ?: HeadReceiptStore.interim(got.head, accountId, nextVersion, next.stateHash, now(), keys)
        chain = chain.copy(
            hops = chain.hops + got.hops.map { AuthState.canonicalJson(it) },
            receipt = HeadReceiptStore.newest(receipt, chain.receipt),
        )
        state = next
        permissions = perms(entry)
        return chain
    }

    /**
     * Entries the box holds beyond this phone's chain (`/api/rescue/history`), verified hop by hop on top of it. False,
     * and nothing kept, when they would move the head back or remove this credential.
     */
    fun follow(entries: List<JsonElement>, now: Long): Boolean {
        val next = verify(chain.entries + entries, now, emptyList())
        if ((long(next.body["version"]) ?: 0L) < version) return false
        val entry = AuthState.credentialIn(next.body, credId, now)
        if (entry == null || str(entry["recordHash"]) != credentialRecord.recordHashHex) return false
        chain = chain.copy(hops = chain.hops + entries.map { AuthState.canonicalJson(it) })
        state = next
        permissions = perms(entry)
        return true
    }

    /** After this device published [hops] itself (an approval): the verified head and the answer's receipt (or the interim). */
    internal fun adopt(hops: List<JsonElement>, head: AuthStateClient.Head?, receipt: JsonElement?, now: Long, keys: List<HeadReceipt.ReceiptKey>) {
        val next = verify(chain.entries + hops, now, keys)
        val v = long(next.body["version"]) ?: 0L
        val r = HeadReceiptStore.record(receipt, accountId, now, keys) ?: HeadReceiptStore.interim(head, accountId, v, next.stateHash, now, keys)
        chain = chain.copy(hops = chain.hops + hops.map { AuthState.canonicalJson(it) }, receipt = HeadReceiptStore.newest(r, chain.receipt))
        state = next
        AuthState.credentialIn(next.body, credId, now)?.let { permissions = perms(it) }
    }

    /** The enrolment secrets this credential received, re-verified against its own chain (§31.5), opened with its kemBackup seed. */
    fun openEnrolSecrets(kemBackupSeed: ByteArray, now: Long): Map<String, ByteArray> {
        val stored = chain.enrolSecrets?.let { StrictJson.parse(it) as? JsonObject } ?: return emptyMap()
        val ver = long(stored["version"]) ?: return emptyMap()
        val approver = str(stored["approver"]) ?: return emptyMap()
        var at: AuthState.State? = null
        var prev: AuthState.State? = null
        runCatching {
            AuthState.effectiveHead(chain.entries, now, AuthState.ChainHolder.CLIENT, onState = { s ->
                if (long(s.body["version"]) == ver) at = s else if (at == null) prev = s
            })
        }
        val a = at ?: throw CredentialSessionException("enrol-mismatch")
        val p = prev ?: throw CredentialSessionException("enrol-mismatch")
        val rh = (p.body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { str(it["id"]) == approver }?.let { str(it["recordHash"]) }
        val rec = rh?.let { p.records[it] } ?: throw CredentialSessionException("enrol-mismatch")
        val ed = str(rec["edPub"])?.let(PqHex::decode) ?: throw CredentialSessionException("enrol-mismatch")
        val ml = str(rec["mldsaPub"])?.let(PqHex::decode) ?: throw CredentialSessionException("enrol-mismatch")
        try {
            return EnrolmentV3.openStored(stored, accountId, credId, ver, a.stateHash, long(a.body["umkEpoch"]) ?: 0L, approver, ed, ml, kemBackupSeed)
        } catch (e: EnrolException) {
            throw CredentialSessionException(e.code)
        }
    }
}

/**
 * The newest verified head receipt a device keeps for its account (§26.7, §29.5; Kotlin port of iOS
 * `HeadReceiptStore.swift` and the webapp's `lib/receiptStore.js`). Receipts are verified with [HeadReceipt] (P46) under
 * the receipt keys `.com` serves at `/api/receipt-keys`, each certified by the cold CA key this app pins
 * ([com.flagshipserver.app.core.CaLeasePq.PIN]). Once any certified key exists only a receipt that verifies counts.
 *
 * INTERIM until the owner's receipt-key ceremony (`release/head-receipt-keys.json` is empty, so `.com` signs nothing):
 * with **no** certified key the device keeps `.com`'s answer naming exactly the head it verified hop by hop over its own
 * read-token request, or the head an approver just published to it (enrolment), marked `interim`. The bridge closes by
 * itself the moment a certified key is served.
 */
@Serializable
data class HeldHeadReceipt(
    val accountId: String,
    val version: Long,
    val stateHash: String,
    val pending: String,
    val issuedAt: Long,
    val firstVerifiedAt: Long,
    val interim: Boolean,
    /** The signed receipt's canonical text (null for an interim one). */
    val raw: String? = null,
) {
    /** The hook's input at [now] (a phone keeps no elapsed clock across launches: wall time since first verify). */
    fun verified(now: Long) = AuthState.VerifiedHeadReceipt(
        accountId, version, stateHash, pending, issuedAt, firstVerifiedAt, maxOf(0L, now - firstVerifiedAt), verifiedThisBoot = true,
    )
}

object HeadReceiptStore {
    /** The CA keys this app trusts to certify receipt keys (the same pin as CA leases). */
    val caPin: HeadReceipt.CaPin get() = HeadReceipt.CaPin(com.flagshipserver.app.core.CaLeasePq.PIN.keyIds)

    /** The certified receipt keys from `.com`'s certificates (empty when none verifies). */
    fun keys(certs: List<JsonElement>, now: Long, pin: HeadReceipt.CaPin = caPin): List<HeadReceipt.ReceiptKey> =
        runCatching { HeadReceipt.receiptKeysFrom(certs, pin, now) }.getOrDefault(emptyList())

    private fun held(r: HeadReceipt.Receipt, at: Long, raw: JsonElement) =
        HeldHeadReceipt(r.accountId, r.version, r.stateHash, r.pending, r.issuedAt, at, interim = false, raw = AuthState.canonicalJson(raw))

    /** A verified receipt for [accountId] as a held record, or null when there is none or it does not verify. */
    fun record(receipt: JsonElement?, accountId: String, now: Long, keys: List<HeadReceipt.ReceiptKey>): HeldHeadReceipt? {
        if (receipt == null || receipt is JsonNull || keys.isEmpty()) return null
        val r = runCatching { HeadReceipt.verifyHeadReceipt(receipt, keys) }.getOrNull() ?: return null
        return if (r.accountId == accountId) held(r, now, receipt) else null
    }

    /** INTERIM (no certified receipt key yet): `.com`'s head equal to the head this device verified, as issued now. */
    fun interim(head: AuthStateClient.Head?, accountId: String, version: Long, stateHash: String, now: Long, keys: List<HeadReceipt.ReceiptKey>): HeldHeadReceipt? {
        if (keys.isNotEmpty() || head == null || head.version != version || head.stateHash != stateHash) return null
        return HeldHeadReceipt(accountId, version, stateHash, "none", now, now, interim = true)
    }

    /**
     * The verifier [EnrolmentV3.acceptResult] takes during an enrolment: the result's signed receipt under [keys];
     * INTERIM, with no certified key yet, the approver has just published the result's head, so its newest hop counts as
     * fresh. [keep] receives what the device stores.
     */
    fun enrolVerifier(message: JsonObject, at: Long, keys: List<HeadReceipt.ReceiptKey>, keep: (HeldHeadReceipt) -> Unit): (JsonElement?) -> AuthState.VerifiedHeadReceipt? = { receipt ->
        if (receipt != null && receipt !is JsonNull) {
            val r = if (keys.isEmpty()) null else runCatching { HeadReceipt.verifyHeadReceipt(receipt, keys) }.getOrNull()
            r?.let { held(it, at, receipt) }?.also(keep)?.verified(at)
        } else if (keys.isNotEmpty()) {
            null
        } else {
            val last = ((message["hops"] as? JsonArray)?.lastOrNull() as? JsonObject)?.get("body") as? JsonObject
            val acct = last?.let { CredentialSession.str(it["accountId"]) }
            val ver = last?.let { CredentialSession.long(it["version"]) }
            if (last == null || acct == null || ver == null) {
                null
            } else {
                HeldHeadReceipt(acct, ver, AuthState.stateHash(last), "none", at, at, interim = true).also(keep).verified(at)
            }
        }
    }

    /** "fresh" | "needs-fetch" | "auth-state-stale" for a head under the held receipt (§26.7.3). */
    fun freshness(accountId: String, version: Long, stateHash: String, held: HeldHeadReceipt?, now: Long): String =
        if (held == null) "auth-state-stale" else AuthState.receiptFreshness(accountId, version, stateHash, listOf(held.verified(now)))

    /** The newer of two held receipts (a higher version wins; at the same version the later issue). */
    fun newest(a: HeldHeadReceipt?, b: HeldHeadReceipt?): HeldHeadReceipt? = when {
        a == null -> b
        b == null -> a
        a.version != b.version -> if (a.version > b.version) a else b
        else -> if (a.issuedAt >= b.issuedAt) a else b
    }
}
