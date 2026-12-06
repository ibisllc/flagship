package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.api.SecretMailboxClient
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.BootUnlockV2
import com.flagshipserver.app.core.pq.BootUnlockV3
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.CredentialSigner
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqTrust
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * This phone's side of a start-up unlock (pq-suites.md §30.4-§30.9; Q01 P20): list the account's pending requests, check
 * each under the boot key the server's STK vouches for (the STK the account's own chain names, bound by its server id),
 * answer one with a reply this credential signs (the share S comes from the credential's own unlock wrap), and keep an
 * unattended-start lease (O-11) deposited while the server's mode is `lease`. Kotlin counterpart of the webapp's
 * `lib/bootUnlockV3Flow.js`. Nothing here holds the account key: every signature is this credential's, and a credential
 * without the permission is refused before any key is opened.
 */
class BootUnlockV3Flow(
    private val mailbox: SecretMailboxClient,
    private val session: () -> CredentialSession?,
    /** This credential's signer for one operation (the biometric prompt when its wrap key's window is closed). */
    private val signer: suspend (reason: String) -> CredentialSigner,
    /** This credential's unlock KEM seed, to open its own wrap. */
    private val unlockSeed: suspend (reason: String) -> ByteArray,
    private val client: AuthStateClient = AuthStateClient(),
    private val persist: (CredentialChainRecord) -> Unit = {},
    private val marks: LeaseMarks = LeaseMarks.InMemory(),
    private val now: () -> Long = { System.currentTimeMillis() },
    private val random16: () -> ByteArray = { ByteArray(16).also(java.security.SecureRandom()::nextBytes) },
    /** The box's boot material for a server entry and boot key; the default checks `.com`'s copy under the chain's STK. */
    private val material: (suspend (entry: JsonObject, bootPubHex: String) -> BootUnlockV2.Material?)? = null,
    /** Whether this credential's keys open without a prompt now (background work never asks: it waits). */
    private val isOpen: () -> Boolean = { true },
) {
    /** A refusal with the §30 code or a flow code (`needs-unlock-permission`, `share-stale`, ...) and its sentence. */
    class Refused(val code: String, val sentence: String) : Exception(sentence)

    /** A pending request that verified under the boot key the chain's STK vouches for. */
    class Pending(
        val serverDomain: String,
        val serverId: String,
        val stkEd: String,
        val unlockMode: String?,
        val request: BootUnlockV3.Request,
    ) {
        val id: String get() = "$serverDomain#${request.nonce}"

        /** The card the approvals list shows for it. */
        fun asVerifiedRequest(): SecretRequestCoordinator.VerifiedRequest = SecretRequestCoordinator.VerifiedRequest(
            pending = com.flagshipserver.app.api.PendingSecretRequest(
                serverDomain = serverDomain, requestNonceHex = request.nonce, stkPub = stkEd, purpose = "unlock-key",
                issuedAt = request.issuedAt, requestSignature = request.sig, postedAt = request.issuedAt, expiresAt = request.expiresAt,
            ),
            stkPubHex = stkEd,
            unlockV3 = this,
        )
    }

    /** What a deposited lease was made for, to deposit again when the projection moves or little time is left. */
    data class LeaseMark(val authVersion: Long, val shareGen: Long, val expiresAt: Long)

    interface LeaseMarks {
        fun get(serverId: String): LeaseMark?
        fun put(serverId: String, mark: LeaseMark)

        class InMemory : LeaseMarks {
            private val m = HashMap<String, LeaseMark>()
            override fun get(serverId: String) = synchronized(m) { m[serverId] }
            override fun put(serverId: String, mark: LeaseMark) = synchronized(m) { m[serverId] = mark; Unit }
        }
    }

    companion object {
        /** An unattended lease lasts this long before it is deposited again. */
        const val LEASE_TTL_MS = 7 * 86_400_000L

        /** …and is deposited again when less than this is left. */
        const val LEASE_RENEW_MS = 86_400_000L

        private fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content

        /** The head's entry for [serverDomain] (the verified chain names every server's id, domain and STK). */
        fun serverEntry(s: CredentialSession, serverDomain: String): JsonObject? =
            (s.state.body["servers"] as? JsonArray)?.mapNotNull { it as? JsonObject }
                ?.firstOrNull { str(it, "domain")?.lowercase() == serverDomain.lowercase() }
    }

    private fun refused(code: String, sentence: String) = Refused(code, sentence)
    private fun needsPermission() = refused("needs-unlock-permission", BoxCommandRefusal("permission-denied").sentence)

    private fun requireSession(): CredentialSession =
        runCatching { session() }.getOrNull() ?: throw refused("no-credential", FSStrings.get(R.string.sign_in_to_approve_a_server))

    private fun mayUnlock(s: CredentialSession, serverId: String) = s.holds("unlock:$serverId") || s.holds("unlock:*")

    /** The box's boot material, checked under the chain's STK: the STK's hybrid binding must give the chain's server id. */
    private suspend fun bootMaterial(entry: JsonObject, bootPubHex: String): BootUnlockV2.Material? {
        material?.let { return it(entry, bootPubHex) }
        val domain = str(entry, "domain") ?: return null
        val stkEd = str(entry, "stkEd")?.lowercase() ?: return null
        val binding = mailbox.fetchBootKeyBinding(domain) ?: return null
        val pq = binding.pq ?: return null
        val stkWire = mailbox.fetchPqKeyBinding(domain) ?: return null
        val stkBinding = PqTrust.verifyPqKeyBinding(stkWire, PqTrust.Expectation("box-stk", domain, stkEd, null, now()))
        if (BootUnlockV3.sigKeyId(stkBinding.hybridPublicKey) != str(entry, "serverId")) return null
        return BootUnlockV2.verifyMaterial(pq, domain, bootPubHex, stkBinding, now())
    }

    /** Best effort: bring the head up to date before judging what it lists (a failure keeps the head this phone has). */
    private suspend fun refreshed(s: CredentialSession, reason: String): CredentialSession {
        try {
            s.refresh(client, { signer(reason) }, now)
            persist(s.chain)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
        }
        return s
    }

    /**
     * The pending requests for the account, each verified under the boot key `.com` serves for it (checked against the STK
     * the account's own chain names). Requests that fail any check are left out.
     */
    suspend fun pendingRequests(): List<Pending> {
        val reason = FSStrings.get(R.string.check_for_servers_waiting_for_approval)
        val s = requireSession()
        val token = s.readToken(client, { signer(reason) }, now)
        val name = s.chain.username ?: throw refused("no-credential", FSStrings.get(R.string.sign_in_to_approve_a_server))
        val rows = mailbox.fetchBootRequestsV3(name, token)
        val out = ArrayList<Pending>()
        for (row in rows) {
            val domain = str(row, "serverDomain") ?: continue
            val entry = serverEntry(s, domain) ?: continue
            if (str(entry, "serverId") != str(row, "serverId")) continue
            val wire = row["request"]
            val bootPub = ((wire as? JsonObject)?.let { str(it, "bootPubHex") }) ?: continue
            val verified = try {
                val material = bootMaterial(entry, bootPub) ?: continue
                BootUnlockV3.verifyRequest(wire, material.bootHybridPublicKey, now())
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                continue
            }
            out += Pending(str(entry, "domain")!!, str(entry, "serverId")!!, str(entry, "stkEd")!!, str(entry, "unlockMode"), verified)
        }
        return out
    }

    /** This credential's share S for [entry] (its own unlock wrap, read with a signed `com.unlock-wraps-read`). */
    private suspend fun readShare(s: CredentialSession, serverId: String, reason: String): BootUnlockV3.OpenedWrap {
        val cmd = s.signCommand(
            "com.unlock-wraps-read", "*", JsonObject(mapOf("server" to JsonPrimitive(serverId))), now, { signer(reason) },
        ).wire()
        val wrap = mailbox.readUnlockWrap(s.accountId, cmd)
        val seed = unlockSeed(reason)
        try {
            return BootUnlockV3.openUnlockWrap(seed, wrap, s.accountId, serverId, s.credId)
        } finally {
            seed.fill(0)
        }
    }

    private fun sign(sg: CredentialSigner) = BootUnlockV3.Sign { purpose, payload -> com.flagshipserver.app.core.pq.Credential.sign(sg, purpose, payload) }

    /** Answers the live request for [serverDomain] (§30.5): the reply carries S for the request's generation, signed by this credential. */
    suspend fun respond(serverDomain: String): Pending {
        val reason = FSStrings.get(R.string.approve_your_servers_boot_secret)
        val s = refreshed(requireSession(), reason)
        val live = pendingRequests()
            .filter { it.serverDomain.equals(serverDomain, ignoreCase = true) && now() < it.request.expiresAt }
            .maxByOrNull { it.request.issuedAt }
            ?: throw SecretRequestCoordinator.CoordinatorException.NoPendingRequest(serverDomain)
        respond(s, live, reason)
        return live
    }

    /** Answers [req] (a request [pendingRequests] verified). */
    suspend fun respond(req: Pending) = respond(refreshed(requireSession(), FSStrings.get(R.string.approve_your_servers_boot_secret)), req, FSStrings.get(R.string.approve_your_servers_boot_secret))

    private suspend fun respond(s: CredentialSession, req: Pending, reason: String) {
        if (serverEntry(s, req.serverDomain)?.let { str(it, "serverId") } != req.serverId) throw refused("wrong-server", FSStrings.get(R.string.unlock_v3_wrong_server))
        if (!mayUnlock(s, req.serverId)) throw needsPermission()
        val opened = readShare(s, req.serverId, reason)
        try {
            if (opened.wrap.shareGen != req.request.shareGen) throw refused("share-stale", FSStrings.get(R.string.unlock_v3_share_stale))
            val sg = signer(reason)
            val reply = BootUnlockV3.buildReply(
                "unlock", s.accountId, req.serverId, req.request, s.credId, opened.share, now(), sign(sg),
            )
            mailbox.postBootReplyV3(req.serverId, req.request.nonce, reply)
        } finally {
            opened.share.fill(0)
        }
        if (req.unlockMode == "lease") {
            try {
                ensureLeaseDeposited(req.serverDomain)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // an approval never fails because its lease could not be deposited: the next tick tries again
            }
        }
    }

    /**
     * O-11: while the server's `unlockMode` is `lease` and this credential holds `lease:<server>`, keeps one lease at `.com`
     * for the current head and share generation. A lease is made again when the head's version or the share generation
     * moved (the box refuses a lease that names another projection) or when under a day is left. Returns `"deposited"`,
     * `"current"` or `"not-applicable"`.
     */
    suspend fun ensureLeaseDeposited(serverDomain: String): String {
        val reason = FSStrings.get(R.string.approve_your_servers_boot_secret)
        val s = requireSession()
        val entry = serverEntry(s, serverDomain) ?: return "not-applicable"
        val serverId = str(entry, "serverId") ?: return "not-applicable"
        if (str(entry, "unlockMode") != "lease" || !s.holds("lease:$serverId") || !mayUnlock(s, serverId)) return "not-applicable"
        val t = now()
        val head = s.state
        val version = CredentialSession.long(head.body["version"]) ?: return "not-applicable"
        val mark = marks.get(serverId)
        val opened = readShare(s, serverId, reason)
        try {
            if (mark != null && mark.authVersion == version && mark.shareGen == opened.wrap.shareGen && mark.expiresAt - t > LEASE_RENEW_MS) return "current"
            val bootPub = mailbox.fetchBootKeyBinding(serverDomain)?.binding?.bootPubHex
                ?: throw refused("box-has-no-v3", FSStrings.get(R.string.unlock_v3_no_start_key))
            val material = bootMaterial(entry, bootPub) ?: throw refused("box-has-no-v3", FSStrings.get(R.string.unlock_v3_no_start_key))
            val leaseId = PqHex.encode(random16())
            val sg = signer(reason)
            val lease = BootUnlockV3.sealLease(
                s.accountId, serverId, material.leaseKemPublicKey, leaseId, opened.wrap.shareGen, s.credId, version, head.stateHash, opened.share,
                t, t + LEASE_TTL_MS, BootUnlockV3.LEASE_MAX_USES, sign(sg),
            )
            mailbox.putBootLeaseV4(serverDomain, lease)
            marks.put(serverId, LeaseMark(version, opened.wrap.shareGen, t + LEASE_TTL_MS))
            return "deposited"
        } finally {
            opened.share.fill(0)
        }
    }

    /**
     * Deposits again for every `lease`-mode server of the session (after a head refresh or on the renewal tick). Quiet by
     * default: while the credential is not open it does nothing, so no prompt appears for background work.
     */
    suspend fun tickLeaseDeposits(quiet: Boolean = true): Map<String, String> {
        if (quiet && !isOpen()) return emptyMap()
        val s = refreshed(requireSession(), FSStrings.get(R.string.approve_your_servers_boot_secret))
        val out = LinkedHashMap<String, String>()
        for (e in (s.state.body["servers"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()) {
            if (str(e, "unlockMode") != "lease") continue
            val domain = str(e, "domain") ?: continue
            out[domain] = try {
                ensureLeaseDeposited(domain)
            } catch (ex: kotlinx.coroutines.CancellationException) {
                throw ex
            } catch (ex: Refused) {
                ex.code
            } catch (_: Exception) {
                "failed"
            }
        }
        return out
    }
}
