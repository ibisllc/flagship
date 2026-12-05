package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.net.URI

/*
 * Join an account and add a device over QR pipe v3 and enrolment v3 (docs/architecture-v2/pq-suites.md §34; Q01 P08).
 * The approving admin device D shows the QR; the new device S scans it, checks D's key against the QR's commitment, and
 * both screens show the same 6-digit code. Only after the person confirms the code on S does S send its request (its
 * credential's public record, the permissions it asks for, its label). D challenges, S proves possession, D's admin
 * confirms the request together with the code, D publishes a `change` adding the credential, and S receives the chain, a
 * receipt and exactly the secrets §34.5 allows, sealed to its own key, with D's delivery signature over them.
 *
 * One attempt per session: any failure, a "No" on either screen or a dropped relay sends `abort` and ends it; a new QR
 * starts over (§34.3 R2; no reconnect). Ports of iOS `EnrolFlowsV3.swift`, the webapp's `lib/enrolJoin.js` (S) and the
 * recovery surface's `runAddDevice` (D).
 */

/** The credential S enrols: its record and what proves possession of it. */
class EnrolCredential(val record: CredentialRecord, val signer: CredentialSigner, val kemUnlockSeed: ByteArray, val kemBackupSeed: ByteArray?)

private fun jstr(s: String) = JsonPrimitive(s)
private fun sorted(xs: Collection<String>) = xs.toSortedSet().toList()

object EnrolJoinV3 {
    enum class Step { WAITING, CODE, APPROVAL }

    class Joined(
        val accountId: String,
        val state: AuthState.State,
        val permissions: List<String>,
        /** The opened secrets by §34.4 name (the caller installs or wipes them). */
        val secrets: Map<String, ByteArray>,
        /** What the device keeps (genesis hash, every entry, the receipt, the stored secrets). */
        val chain: CredentialChainRecord,
    )

    /** A v3 join link (`https://<apex>/join#v=3&c=enrol&s=…&k=…`, or its bare fragment), or null when the text is not one. */
    fun parseLink(raw: String): QrPipeV3.Qr? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        if (Regex("^[A-Za-z][A-Za-z0-9+.-]*://").containsMatchIn(text)) {
            val path = runCatching { URI(text).path }.getOrNull() ?: return null
            if (path != "/join" && path != "/join/") return null
        } else if (!Regex("^#?v=").containsMatchIn(text)) {
            return null
        }
        val qr = runCatching { QrPipeV3.parse(text) }.getOrNull() ?: return null
        return if (qr.channel == "enrol") qr else null
    }

    /**
     * Runs S's side. [onSas] shows the code and returns true when the person confirmed it matches the other screen (false
     * ends the session for both). [receiptKeys] are the certified receipt keys (empty: the interim). [labelFor] gives the
     * device's name once the code is confirmed (the screen asks for both together).
     */
    suspend fun join(
        link: String, label: String, requested: List<String>, credential: EnrolCredential, open: QrRelayV3Opener,
        receiptKeys: List<HeadReceipt.ReceiptKey>, labelFor: (() -> String)? = null, onSas: suspend (String) -> Boolean,
        onStep: (Step) -> Unit = {}, now: () -> Long = QrPipeV3::nowMs,
    ): Joined {
        val qr = parseLink(link) ?: throw QrPipeException("bad-encoding")
        val req = sorted(requested)
        val scanner = QrScanner(qr, now())
        val pipe = open(qr.sid, QrRelayV3Role.SCANNER)
        var ch: QrSecureChannel? = null
        try {
            onStep(Step.WAITING)
            val (encap, keys) = scanner.accept(pipe.next(), now())
            pipe.send(encap)
            val channel = QrSecureChannel(keys, "scanner", now)
            ch = channel
            onStep(Step.CODE)
            if (!onSas(channel.sas)) throw QrPipeException("session-closed")
            channel.confirmSas()
            val transcript = PqHex.encode(channel.transcript)
            val record = StrictJson.parse(credential.record.canonicalJson) ?: throw QrPipeException("bad-encoding")
            val name = labelFor?.invoke() ?: label
            pipe.send(channel.seal(JsonObject(mapOf("t" to jstr("enrol-request"), "record" to record,
                "requested" to JsonArray(req.map(::jstr)), "label" to jstr(name)))))
            val challenge = channel.open(pipe.next())
            onStep(Step.APPROVAL)
            val proof = EnrolmentV3.prove(credential.signer, credential.kemUnlockSeed, credential.kemBackupSeed, credential.record, challenge, transcript)
            pipe.send(channel.seal(proof))
            val message = channel.open(pipe.next())
            var held: HeldHeadReceipt? = null
            val accepted = EnrolmentV3.acceptResult(
                message, credential.record.credIdHex, credential.record.recordHashHex, req, transcript, credential.kemBackupSeed, now(),
                verifyReceipt = HeadReceiptStore.enrolVerifier(message, now(), receiptKeys) { held = it },
                verifyDecision = if (receiptKeys.isEmpty()) null else HeadReceipt.decisionVerifier(receiptKeys),
            )
            channel.close()
            pipe.close()
            val hops = (message["hops"] as? JsonArray)?.toList() ?: emptyList()
            val chain = CredentialChainRecord(
                accountId = CredentialSession.str(accepted.state.body["accountId"]) ?: "",
                credId = credential.record.credIdHex,
                record = credential.record.canonicalJson,
                genesisHash = CredentialSession.str(message["genesisHash"]) ?: "",
                hops = hops.map { AuthState.canonicalJson(it) },
                receipt = held,
                enrolSecrets = AuthState.canonicalJson(accepted.stored.json()),
            )
            return Joined(chain.accountId, accepted.state, accepted.permissions, accepted.secrets, chain)
        } catch (e: Throwable) {
            ch?.close()
            pipe.abort()
            throw e
        }
    }
}

/** The change hop an approver signs (§28.3): one credential added with `permissions`, under the approver's person. */
object AuthStateHops {
    /**
     * A `change` on [prev] adding [added] with [permissions], signed by [signer] (credential [signerCredId]). `issuedAt`
     * is bumped past the previous hop's so a quick second hop still continues the chain. The hop carries the record only
     * when no entry of [prev] names it already (§26.8).
     */
    fun enrolChange(
        prev: AuthState.State, signer: CredentialSigner, signerCredId: String, added: CredentialRecord, permissions: List<String>, now: Long,
    ): JsonObject {
        val creds = (prev.body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject } ?: throw CredentialSessionException("signer-unknown")
        val person = creds.firstOrNull { CredentialSession.str(it["id"]) == signerCredId }?.let { CredentialSession.str(it["person"]) }
            ?: throw CredentialSessionException("signer-unknown")
        val entry = JsonObject(mapOf(
            "id" to jstr(added.credIdHex), "kind" to jstr(added.kind), "recordHash" to jstr(added.recordHashHex),
            "custody" to jstr(added.custody.wire), "permissions" to JsonArray(sorted(permissions).map(::jstr)), "person" to jstr(person),
        ))
        val prevVersion = CredentialSession.long(prev.body["version"]) ?: 0L
        val prevIssued = CredentialSession.long(prev.body["issuedAt"]) ?: 0L
        val next = (creds.filter { CredentialSession.str(it["id"]) != added.credIdHex } + entry).sortedBy { CredentialSession.str(it["id"]) ?: "" }
        val body = JsonObject(prev.body + mapOf(
            "version" to JsonPrimitive(prevVersion + 1), "prevHash" to jstr(prev.stateHash), "transition" to jstr("change"),
            "issuedAt" to JsonPrimitive(maxOf(now, prevIssued + 1)), "credentials" to JsonArray(next),
        ))
        val s = Credential.sign(signer, AuthState.TAG_AUTH_STATE, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        if (s.cred != signerCredId) throw CredentialSessionException("signer-unknown")
        val carried = creds.any { CredentialSession.str(it["recordHash"]) == added.recordHashHex }
        val record = StrictJson.parse(added.canonicalJson) ?: throw CredentialSessionException("bad-encoding")
        return JsonObject(mapOf(
            "body" to body,
            "sigs" to JsonArray(listOf(JsonObject(mapOf("role" to jstr("credential"), "cred" to jstr(s.cred), "ed" to jstr(s.ed), "mldsa" to jstr(s.mldsa))))),
            "records" to JsonArray(if (carried) emptyList() else listOf(record)),
        ))
    }
}

object EnrolApproveV3 {
    /**
     * Owner/orchestrator decision 2026-12-05 (least privilege): a new phone is a member phone unless the approver turns
     * on "Make this an admin phone". These are the permissions that toggle carries; the request still names them (§34.4:
     * the granted set is a subset of what was requested), but the review starts with them off.
     */
    val ADMIN_LEVEL = setOf("admin", "restore-unlock")

    /** What D's admin is shown before confirming (§34.4 step 4). */
    data class Request(
        val label: String,
        val kind: String,
        /** The first 8 bytes of credId in four groups (a display aid only). */
        val fingerprint: String,
        val custody: String,
        /** What S asked for, already limited to what its kind may hold. */
        val requested: List<String>,
        val sas: String,
    ) {
        /** The permissions ticked when the review opens: everything requested except the admin-level ones. */
        val defaultKept: Set<String> get() = requested.filter { it !in ADMIN_LEVEL }.toSet()

        /** Whether the request offers the "Make this an admin phone" toggle. */
        val offersAdmin: Boolean get() = requested.any { it in ADMIN_LEVEL }
    }

    /** The permissions a credential of [kind] may hold (§28.4 kind limits). */
    fun kindMayHold(kind: String, permission: String): Boolean {
        val p = AuthState.parsePermission(permission) ?: return false
        return when (kind) {
            "phone", "key-surface" -> true
            "browser" -> p.first != "admin" && p.first != "restore-unlock"
            "watch" -> p.first == "unlock"
            else -> false
        }
    }

    data class Approved(val credId: String, val version: Long, val stateHash: String)

    /**
     * Runs D's side on this device's admin credential session. [showQr] shows the QR (the relay is already open);
     * [confirm] returns the permissions the admin kept (a subset of `requested`), or null for "No"; [secretsFor] returns
     * the secrets by §34.4 name this device may deliver (the UMK and SRK only to an admin phone).
     */
    suspend fun run(
        session: CredentialSession, signer: suspend () -> CredentialSigner, client: AuthStateClient, open: QrRelayV3Opener,
        controlHost: String, showQr: suspend (String) -> Unit, confirm: suspend (Request) -> List<String>?,
        secretsFor: suspend (String, List<String>) -> Map<String, ByteArray>, persist: suspend (CredentialChainRecord) -> Unit = {},
        now: () -> Long = QrPipeV3::nowMs,
    ): Approved {
        if (!session.isAdmin) throw CredentialSessionException("needs-admin-device")
        val d = QrDisplayer("enrol", now = now())
        val pipe = open(d.sid, QrRelayV3Role.DISPLAYER)
        var ch: QrSecureChannel? = null
        try {
            showQr(d.url(controlHost))
            pipe.peerJoined()
            pipe.send(d.reveal())
            val keys = d.acceptEncap(pipe.next(), now())
            val channel = QrSecureChannel(keys, "displayer", now)
            ch = channel
            val transcript = PqHex.encode(channel.transcript)
            val req = EnrolmentV3.parseRequest(channel.open(pipe.next()))
            val (challengeMsg, secret) = EnrolmentV3.challenge(session.accountId, req.record)
            pipe.send(channel.seal(challengeMsg))
            val v = EnrolmentV3.verifyProof(req.record, secret, transcript, channel.open(pipe.next()))
            if (v != "ok") throw EnrolException(v)
            val shown = Request(req.label, req.record.kind, EnrolmentV3.fingerprint(req.credId), req.record.custody.wire,
                req.requested.filter { kindMayHold(req.record.kind, it) }, channel.sas)
            val kept = confirm(shown) ?: throw QrPipeException("session-closed")
            val permissions = kept.filter { it in shown.requested }
            if (permissions.isEmpty()) throw CredentialSessionException("permission-denied")
            channel.confirmSas()

            // §34.4 step 4: D holds a fresh receipt for its effective head before it signs the change. Publication is
            // compare-and-set (§28.11): a hop that won meanwhile is `409 auth-state-conflict`, so D re-fetches the head and
            // signs the same intent again on it (three tries at most).
            var change: JsonObject? = null
            var posted: AuthStateClient.Posted? = null
            for (attempt in 1..3) {
                session.refresh(client, signer, now)
                if (!session.isFresh(now())) throw CredentialSessionException("auth-state-stale")
                persist(session.chain)
                val c = AuthStateHops.enrolChange(session.state, signer(), session.credId, req.record, permissions, now())
                AuthState.verifyHop(session.state, c, session.state.records, now())
                change = c
                try {
                    posted = client.postHops(session.accountId, listOf(c))
                    break
                } catch (e: AuthStateClient.Refused) {
                    if (e.code != "auth-state-conflict" || attempt == 3) throw e
                }
            }
            val rkeys = HeadReceiptStore.keys(runCatching { client.receiptKeyCerts() }.getOrDefault(emptyList()), now())
            session.adopt(listOf(change!!), posted?.head, posted?.receipt, now(), rkeys)
            persist(session.chain)
            val entry = (session.state.body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { CredentialSession.str(it["id"]) == req.credId }
            val granted = entry?.let { CredentialSession.perms(it) } ?: emptyList()
            val secrets = secretsFor(req.record.kind, granted)
            val result = EnrolmentV3.result(
                session.chain.entries.map { it as JsonObject }, secret, signer(), req.credId, req.record, secrets,
                posted?.receipt ?: JsonNull, session.freshness(now()), transcript,
            )
            pipe.send(channel.seal(result, afterSas = true))
            channel.close()
            pipe.close()
            return Approved(req.credId, session.version, session.state.stateHash)
        } catch (e: Throwable) {
            ch?.close()
            pipe.abort()
            throw e
        }
    }
}

/** A thrown failure's code, for the screens' refusal sentences. */
fun enrolRefusalCode(e: Throwable): String? = when (e) {
    is QrPipeException -> e.code
    is EnrolException -> e.code
    is CredentialSessionException -> e.code
    is AuthStateClient.Refused -> e.code
    is CredentialException -> e.code
    is AuthState.Refusal -> e.code
    else -> null
}
