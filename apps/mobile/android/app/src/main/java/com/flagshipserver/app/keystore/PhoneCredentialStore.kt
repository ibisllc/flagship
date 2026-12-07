package com.flagshipserver.app.keystore

import android.content.SharedPreferences

import com.flagshipserver.app.core.pq.CredentialChainRecord
import com.flagshipserver.app.core.pq.CredentialCustody
import com.flagshipserver.app.core.pq.CredentialCustodyProbe
import com.flagshipserver.app.core.pq.CredentialRecord
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.CredentialSessionException
import com.flagshipserver.app.core.pq.CredentialSigner
import com.flagshipserver.app.core.pq.EnrolCredential
import com.flagshipserver.app.core.pq.SoftwareCredentialSecrets
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * This phone's own credential for its account (docs/architecture-v2/pq-suites.md §27.1, §27.3; Q01 P08). Four fresh
 * seeds from the OS RNG (Ed25519, ML-DSA-65, the two X-Wing keys), never derived from the UMK or any account secret.
 * Android's Keystore has no ML-DSA or Ed25519 key, so all four are wrapped together by an AES-256-GCM Keystore key
 * (StrongBox when the phone has one, else the TEE) that opens only within the window after a strong biometric or the
 * device credential ([KeystorePqSeedWrapper]). The custody label is the probe's: `hardware-wrapped` when that key lives
 * in TEE or StrongBox, else `software`, the weaker of the two halves (both halves share the wrap here). Nothing claims
 * user verification (R2).
 *
 * At rest, per profile under [Keystore.credentialKeyPrefix] (so a profile's wipe erases it): the wrapped seeds, the
 * public record, and the public chain ([CredentialChainRecord]). Kotlin counterpart of iOS `PhoneCredentialStore.swift`.
 */
class PhoneCredentialStore(
    private val prefs: () -> SharedPreferences? = { Keystore.credentialPrefs() },
    private val prefix: () -> String = { Keystore.credentialKeyPrefix() },
    private val wrapper: PqSeedWrapper = KeystorePqSeedWrapper(alias = WRAP_ALIAS),
    /** Asks for a strong biometric or the device credential when the wrap key's window has passed. */
    private val authenticate: suspend (reason: String) -> Unit = { BiometricAuthority.confirmNow(it) },
) {
    /** A credential made for a join that has not finished yet (nothing is stored until [save]). */
    class Pending(val record: CredentialRecord, internal val seeds: SoftwareCredentialSecrets) {
        val enrolCredential: EnrolCredential get() = EnrolCredential(record, seeds, seeds.kemUnlockSeed, seeds.kemBackupSeed)
        val signer: CredentialSigner get() = seeds

        /** Erase the seeds of a join that did not finish. */
        fun discard() = seeds.wipe()
    }

    companion object {
        const val WRAP_ALIAS = "com.flagship.credential.seed-wrap.v1"
        private const val SEEDS = "seeds"
        private const val RECORD = "record"
        private const val ACCOUNT = "account"
        private const val CHAIN = "chain"
        private const val PUSH = "push"
        private const val SRK = "srk"
        private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }

        val shared: PhoneCredentialStore by lazy { PhoneCredentialStore() }

        /** A fresh phone credential: custody from the probe (the weaker half), seeds from the OS RNG. */
        fun generate(now: Long = System.currentTimeMillis(), probe: () -> CredentialCustody = { CredentialCustodyProbe.run().label }): Pending {
            val seeds = SoftwareCredentialSecrets.generate("phone")
            return Pending(seeds.record("phone", probe(), now), seeds)
        }

        private fun b64(b: ByteArray) = java.util.Base64.getEncoder().encodeToString(b)
        private fun unb64(s: String) = java.util.Base64.getDecoder().decode(s)
    }

    fun forProfile(profile: String?): PhoneCredentialStore {
        val capturedPrefix = Keystore.credentialKeyPrefix(profile)
        return PhoneCredentialStore(prefs, { capturedPrefix }, wrapper, authenticate)
    }

    private fun p(): SharedPreferences = prefs() ?: throw CredentialSessionException("credential-unavailable")
    private fun key(k: String) = prefix() + k

    fun hasCredential(): Boolean = prefs()?.contains(key(SEEDS)) == true

    /**
     * Keeps a credential (the wrapped seeds and the public record) for [accountId]. [founderSrk] is the sub-root key of
     * an account this phone just founded (§26.3.1): nobody delivered it, so it is wrapped beside the seeds.
     */
    fun save(pending: Pending, accountId: String, founderSrk: ByteArray? = null) {
        val s = pending.seeds
        val all = s.edSeed + s.mldsaSeed + s.kemUnlockSeed + (s.kemBackupSeed ?: ByteArray(0))
        try {
            p().edit()
                .putString(key(SEEDS), b64(wrapper.wrap(all)))
                .putString(key(RECORD), pending.record.canonicalJson)
                .putString(key(ACCOUNT), accountId)
                .apply { if (founderSrk == null) remove(key(SRK)) else putString(key(SRK), b64(wrapper.wrap(founderSrk))) }
                .apply()
        } finally {
            all.fill(0)
        }
    }

    /** [save], asking once ([reason]) when the wrap key's window has passed. */
    suspend fun saveAsking(pending: Pending, accountId: String, founderSrk: ByteArray?, reason: String) {
        try {
            save(pending, accountId, founderSrk)
        } catch (_: java.security.GeneralSecurityException) {
            authenticate(reason)
            save(pending, accountId, founderSrk)
        }
    }

    /** True on the phone that founded the account: it holds the sub-root key itself. */
    fun holdsFounderSrk(): Boolean = prefs()?.contains(key(SRK)) == true

    /** The founder's sub-root key: asks once ([reason]) outside the wrap key's window; null on any other phone. */
    suspend fun founderSrk(reason: String): ByteArray? {
        val blob = prefs()?.getString(key(SRK), null)?.let(::unb64) ?: return null
        return try {
            wrapper.unwrap(blob)
        } catch (_: Exception) {
            authenticate(reason)
            wrapper.unwrap(blob)
        }
    }

    /** [founderSrk] without a prompt: null while the wrap key's window is closed. */
    fun founderSrkIfOpen(): ByteArray? =
        prefs()?.getString(key(SRK), null)?.let(::unb64)?.let { runCatching { wrapper.unwrap(it) }.getOrNull() }

    fun saveChain(chain: CredentialChainRecord) {
        p().edit().putString(key(CHAIN), json.encodeToString(chain)).apply()
    }

    fun chain(): CredentialChainRecord? = prefs()?.getString(key(CHAIN), null)?.let { runCatching { json.decodeFromString<CredentialChainRecord>(it) }.getOrNull() }

    /** The stored chain as a session (null when this profile has no credential). */
    fun session(now: Long = System.currentTimeMillis()): CredentialSession? = chain()?.let { CredentialSession(it, now) }

    /** The provider token this credential registered by `com.push-token` (`<platform>|<token>`), kept to revoke it. */
    var pushRegistration: String?
        get() = prefs()?.getString(key(PUSH), null)
        set(v) {
            prefs()?.edit()?.apply { if (v == null) remove(key(PUSH)) else putString(key(PUSH), v) }?.apply()
        }

    /** Opens the four seeds; outside the wrap key's window it asks once ([reason]) and tries again. */
    private suspend fun open(reason: String): SoftwareCredentialSecrets {
        val blob = prefs()?.getString(key(SEEDS), null)?.let(::unb64) ?: throw CredentialSessionException("credential-unavailable")
        val raw = try {
            wrapper.unwrap(blob)
        } catch (_: Exception) {
            authenticate(reason)
            wrapper.unwrap(blob)
        }
        return split(raw)
    }

    /** The seeds when the wrap key's window is open, else null: never asks (background work waits instead). */
    private fun openQuietly(): SoftwareCredentialSecrets? {
        val blob = prefs()?.getString(key(SEEDS), null)?.let(::unb64) ?: return null
        val raw = runCatching { wrapper.unwrap(blob) }.getOrNull() ?: return null
        return split(raw)
    }

    private fun split(raw: ByteArray): SoftwareCredentialSecrets {
        try {
            if (raw.size != 128 && raw.size != 96) throw CredentialSessionException("bad-encoding")
            val part = { i: Int -> raw.copyOfRange(32 * i, 32 * i + 32) }
            return SoftwareCredentialSecrets(part(0), part(1), part(2), if (raw.size == 128) part(3) else null)
        } finally {
            raw.fill(0)
        }
    }

    /** The credential's signer for one operation (the caller drops it afterwards). */
    suspend fun signer(reason: String): CredentialSigner = open(reason)

    /** Whether the credential's keys open now without a prompt (the wrap key's window is open). */
    fun isOpen(): Boolean = openQuietly()?.also { it.wipe() } != null

    /** The unlock KEM seed, to open this credential's own start-up wrap (pq-suites.md §30.2; Q01 P20). */
    suspend fun kemUnlockSeed(reason: String): ByteArray {
        val s = open(reason)
        try {
            return s.kemUnlockSeed.copyOf()
        } finally {
            s.wipe()
        }
    }

    /** The kemBackup seed, to open this credential's stored enrolment secrets. */
    suspend fun kemBackupSeed(reason: String): ByteArray = backupOf(open(reason))

    /** The kemBackup seed without a prompt (the wrap key's window is open), else null. */
    fun kemBackupSeedIfOpen(): ByteArray? = openQuietly()?.let { runCatching { backupOf(it) }.getOrNull() }

    private fun backupOf(s: SoftwareCredentialSecrets): ByteArray {
        try {
            return s.kemBackupSeed?.copyOf() ?: throw CredentialSessionException("bad-encoding")
        } finally {
            s.wipe()
        }
    }
}
