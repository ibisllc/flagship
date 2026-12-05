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
