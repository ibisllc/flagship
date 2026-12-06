package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.AccountGenesis
import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.AuthStateClient
import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialDirectory
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.StrictJson
import com.flagshipserver.app.core.pq.SubRoots
import com.flagshipserver.app.core.pq.UmkRotation
import com.flagshipserver.app.keystore.PhoneCredentialStore
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.SecureRandom

/**
 * Makes and keeps what a new account is founded with (Q01 P48): this phone's own credential, the account's sub-root
 * key, and the genesis naming them ([AccountGenesis]). All of it is stored BEFORE `.com` sees the genesis, so a retry
 * after a lost answer (or a restart) sends the same one: `.com` refuses a second genesis under the same name. Port of
 * iOS `AccountFounder.swift`.
 */
object AccountFounder {
    /** The genesis hop as canonical JSON text, for the ACTIVE profile (named [username]). */
    suspend fun genesis(username: String, umk: ByteArray, reason: String, store: PhoneCredentialStore = PhoneCredentialStore.shared): String {
        store.chain()?.let { kept ->
            val hop = kept.hops.singleOrNull()
            val body = hop?.let { StrictJson.parse(it) as? JsonObject }?.get("body") as? JsonObject
            if (hop != null && kept.enrolSecrets == null && store.hasCredential() && body != null &&
                (body["transition"] as? JsonPrimitive)?.content == "genesis" && UmkRotation.candidateMatches(umk, body)
            ) return hop
        }
        val pending = PhoneCredentialStore.generate()
        val srk = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            val made = AccountGenesis.make(umk, pending.record, pending.signer)
            val hop = AuthState.canonicalJson(made.hop)
            store.saveAsking(pending, made.accountId, srk, reason)
            store.saveChain(CredentialChainRecord(
                accountId = made.accountId, credId = pending.record.credIdHex, record = pending.record.canonicalJson,
                genesisHash = made.state.stateHash, hops = listOf(hop), receipt = null, enrolSecrets = null, username = username,
            ))
            return hop
        } finally {
            srk.fill(0)
            pending.discard()
        }
    }

    /**
     * The account's display name and this phone's name, sealed under the directory key and written as credential
     * commands (the sign-up's `profile` blobs are not what a credential reads). Best effort: the account exists either
     * way, and Trusted devices can write them later.
     */
    suspend fun publishNames(client: AuthStateClient, accountName: String, deviceName: String, reason: String) {
        val store = PhoneCredentialStore.shared
        val directoryKey = runCatching { com.flagshipserver.app.keystore.SessionSubRoots.root(SubRoots.DIRECTORY, reason) }.getOrNull() ?: return
        try {
            val session: CredentialSession = runCatching { store.session() }.getOrNull() ?: return
            val directory = CredentialDirectory(session, client, { store.signer(reason) })
            runCatching { directory.writeDisplayName(directoryKey, accountName, 0) }
            runCatching { directory.writeOwnLabel(directoryKey, deviceName) }
        } finally {
            directoryKey.fill(0)
        }
    }
}
