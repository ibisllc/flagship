package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCiphertext
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * The account's display name, this phone's own device name and its push token as credential commands
 * (docs/architecture-v2/pq-suites.md §28.1.1, §29.5 `com.profile-write`, `com.device-label`, `com.push-token`; Q01 P15).
 * The name and label are sealed here under keys from the directory key; `.com` keeps ciphertext only. Port of the
 * webapp's lib/credentialDirectory.js.
 */
class CredentialDirectory(
    private val session: CredentialSession,
    private val client: AuthStateClient,
    private val signer: suspend () -> CredentialSigner,
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    data class DisplayName(val name: String?, val revision: Long)

    private fun coords(revision: Long) =
        AccountMetadataCoordinates(session.accountId, AccountMetadataRecordType.ACCOUNT_PROFILE, revision, SubRoots.PROFILE_KEY_VERSION)

    private suspend fun token() = session.readToken(client, signer, now)

    private fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content

    /** The display name (null when none is set or it does not open with [directoryKey]) and its revision. */
    suspend fun readDisplayName(directoryKey: ByteArray?): DisplayName {
        val p = client.profile(session.accountId, token()) ?: return DisplayName(null, 0)
        val rev = (p["revision"] as? JsonPrimitive)?.longOrNull ?: 0
        val nonce = str(p, "nonceHex")
        val ct = str(p, "ciphertextHex")
        val name = if (directoryKey == null || nonce == null || ct == null) null
        else runCatching { AccountMetadata.decrypt(AccountMetadataCiphertext(nonce, ct), SubRoots.directoryProfileKey(directoryKey), coords(rev)) }.getOrNull()
        return DisplayName(name, rev)
    }

    /** Seals and writes the display name as the next revision (needs `order:lifecycle`). */
    suspend fun writeDisplayName(directoryKey: ByteArray, name: String, revision: Long): DisplayName {
        val next = revision + 1
        val e = AccountMetadata.encrypt(name, SubRoots.directoryProfileKey(directoryKey), coords(next))
        val payload = JsonObject(mapOf(
            "revision" to JsonPrimitive(next),
            "keyVersion" to JsonPrimitive(SubRoots.PROFILE_KEY_VERSION),
            "profileDigest" to JsonPrimitive(SubRoots.profileDigest(e.nonceHex, e.ciphertextHex)),
        ))
        val cmd = session.signCommand("com.profile-write", payload = payload, now = now, signer = signer, client = client)
        client.postProfile(session.accountId, cmd.wire(), e.nonceHex, e.ciphertextHex)
        return DisplayName(name, next)
    }

    /** Seals and keeps this credential's own device name (`use:directory`). */
    suspend fun writeOwnLabel(directoryKey: ByteArray, name: String) {
        val label = SubRoots.sealCredentialLabel(directoryKey, session.accountId, session.credId, name)
        val cmd = session.signCommand("com.device-label", payload = JsonObject(mapOf("labelDigest" to JsonPrimitive(SubRoots.labelDigest(label)))), now = now, signer = signer)
        client.postDeviceLabel(session.accountId, cmd.wire(), label)
    }

    /** The names `.com` keeps for the account's credentials, opened with [directoryKey] (unopenable ones left out). */
    suspend fun deviceNames(directoryKey: ByteArray): Map<String, String> =
        client.deviceLabels(session.accountId, token()).mapNotNull { (cred, label) ->
            runCatching { SubRoots.openCredentialLabel(directoryKey, session.accountId, cred, label) }.getOrNull()?.let { cred to it }
        }.toMap()

    /** What a revoke / permissions / label edit wants: [Label.name] is a plain name (sealed here) or null to clear. */
    sealed interface EditRequest {
        val credId: String
        data class Revoke(override val credId: String) : EditRequest
        data class Permissions(override val credId: String, val keep: List<String>) : EditRequest
        data class Label(override val credId: String, val name: String?) : EditRequest
        /** This credential leaves the account (§28.3 self-removal): any device, admin or not, signs it itself. */
        data object RemoveSelf : EditRequest {
            override val credId: String get() = ""
        }
    }

    data class EditResult(val report: Revocation.Report?, val version: Long)

    /**
     * Removes, narrows or names a credential (pq-suites §33.1, Q01 P28): an admin-signed `change` on a fresh head,
     * published by compare-and-set (a lost race re-fetches the head and signs the same intent again, three tries).
     * [directoryKey] seals a managed name; [persist] keeps the chain.
     */
    suspend fun edit(
        request: EditRequest,
        directoryKey: ByteArray? = null,
        grantSecret: (suspend (String) -> ByteArray)? = null,
        persist: suspend (CredentialChainRecord) -> Unit = {},
    ): EditResult {
        if (request != EditRequest.RemoveSelf && !session.isAdmin) throw CredentialSessionException("needs-admin-device")
        val label = (request as? EditRequest.Label)?.name?.let { n ->
            SubRoots.sealCredentialLabel(directoryKey ?: throw CredentialSessionException("needs-approval", "use:directory"), session.accountId, request.credId, n)
        }
        var report: Revocation.Report? = null
        var widened: Pair<String, List<String>>? = null
        for (attempt in 1..3) {
            session.refresh(client, signer, now)
            if (!session.isFresh(now())) throw CredentialSessionException("auth-state-stale")
            persist(session.chain)
            val creds = (session.state.body["credentials"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { it as? JsonObject } ?: emptyList()
            val edit: Revocation.Edit = when (request) {
                is EditRequest.Revoke -> Revocation.Edit.Revoke(request.credId)
                is EditRequest.Permissions -> Revocation.Edit.Permissions(request.credId, request.keep)
                is EditRequest.Label -> Revocation.Edit.Label(request.credId, label)
                EditRequest.RemoveSelf -> Revocation.Edit.Revoke(session.credId)
            }
            if (request is EditRequest.Revoke) creds.firstOrNull { CredentialSession.str(it["id"]) == request.credId }?.let { e ->
                report = Revocation.report(CredentialSession.str(e["kind"]) ?: "", CredentialSession.str(e["custody"]) ?: "", CredentialSession.perms(e))
            }
            if (request is EditRequest.Permissions) creds.firstOrNull { CredentialSession.str(it["id"]) == request.credId }?.let { e ->
                val names = Revocation.widenedSecrets(CredentialSession.str(e["kind"]) ?: "", CredentialSession.perms(e), request.keep)
                widened = if (names.isEmpty()) null else request.credId to names
            }
            val next = Revocation.credentialEdit(creds, edit)
            val change = Revocation.credentialChange(session.state, signer(), session.credId, next, now())
            AuthState.verifyHop(session.state, change, session.state.records, now())
            try {
                val posted = client.postHops(session.accountId, listOf(change))
                val keys = HeadReceiptStore.keys(runCatching { client.receiptKeyCerts() }.getOrDefault(emptyList()), now())
                session.adopt(listOf(change), posted.head, posted.receipt, now(), keys)
                persist(session.chain)
                widened?.let { (id, names) -> deliverGrant(id, names, grantSecret ?: throw CredentialSessionException("needs-admin-device")) }
                return EditResult(report, session.version)
            } catch (e: AuthStateClient.Refused) {
                if (e.code != "auth-state-conflict" || attempt == 3) throw e
            }
        }
        throw CredentialSessionException("auth-state-conflict")
    }

    /**
     * After a widening `change` this device signed (P28 follow-up, §33.1): seals the secrets the new permissions allow to
     * the credential's backup KEM key and deposits them at `.com` (`flagship/grant-delivery/v1`). [secret] gives this
     * admin phone's own sub-roots, wallet key, UMK and SRK by name.
     */
    suspend fun deliverGrant(credId: String, names: List<String>, secret: suspend (String) -> ByteArray) {
        val creds = (session.state.body["credentials"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { it as? JsonObject } ?: emptyList()
        val e = creds.firstOrNull { CredentialSession.str(it["id"]) == credId } ?: throw CredentialSessionException("signer-unknown")
        val recJson = session.state.records[CredentialSession.str(e["recordHash"]) ?: ""] ?: throw CredentialSessionException("signer-unknown")
        val record = Credential.parseRecord(recJson)
        val secrets = names.associateWith { secret(it) }
        try {
            val delivery = EnrolmentV3.grantDelivery(session.state, signer(), credId, record, names, secrets)
            client.postGrantDelivery(session.accountId, delivery)
        } finally {
            secrets.values.forEach { it.fill(0) }
        }
    }

    /** Registers (or drops) this credential's push token; the token id on a register. */
    suspend fun setPushToken(change: String, platform: String, providerToken: String, pushKeyHex: String?): String? {
        val m = linkedMapOf<String, kotlinx.serialization.json.JsonElement>(
            "change" to JsonPrimitive(change),
            "platform" to JsonPrimitive(platform),
            "tokenDigest" to JsonPrimitive(SubRoots.pushTokenDigest(providerToken)),
        )
        if (change == "register") m["pushKey"] = JsonPrimitive(requireNotNull(pushKeyHex))
        val cmd = session.signCommand("com.push-token", payload = JsonObject(m), now = now, signer = signer)
        return client.postPushToken(session.accountId, cmd.wire(), providerToken)
    }
}
