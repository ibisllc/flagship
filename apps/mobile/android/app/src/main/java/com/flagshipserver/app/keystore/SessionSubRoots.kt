package com.flagshipserver.app.keystore

import com.flagshipserver.app.R
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.ServerKeys
import com.flagshipserver.app.core.pq.CredentialSession
import com.flagshipserver.app.core.pq.SubRootException
import com.flagshipserver.app.core.pq.SubRoots
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** This credential was not granted the `use:*` (or `wallet`) permission a flow needs: an admin device must allow it. */
class NeedsAdminApproval(val need: String) : Exception() {
    override val message: String
        get() = runCatching { FSStrings.get(R.string.subroot_needs_approval) }.getOrDefault(need)
}

/**
 * The seed each P15 derivation starts from in the open app session (docs/architecture-v2/pq-suites.md §26.3.1, §34.5;
 * Q01 P15).
 *
 * On a profile with its own credential ([PhoneCredentialStore]) the stored enrolment secrets are re-verified against the
 * credential's chain (§31.5) and opened with its kemBackup seed once per unlocked session; the sub-roots (from the SRK on
 * an admin phone, as delivered on a member phone) stay in memory until the session closes (lock, background, sign-out,
 * wipe: [Keystore.sessionClosed], [Keystore.wipe]). Background work reads only what is open ([rootIfOpen]) and never
 * prompts. A missing root is [NeedsAdminApproval].
 *
 * A profile without a credential (created on this phone before Android's v3 genesis, or a demo profile) still derives
 * from its UMK with the old formulas, so its ids and keys stay what they were; the genesis package and P42 remove that.
 */
object SessionSubRoots {
    interface Source {
        fun profileTag(): String
        fun session(): CredentialSession?
        suspend fun kemBackupSeed(reason: String): ByteArray
        fun kemBackupSeedIfOpen(): ByteArray?
        /** The founding phone's own sub-root key (nothing was delivered to it); null on any other device. */
        suspend fun founderSrk(reason: String): ByteArray? = null
        fun founderSrkIfOpen(): ByteArray? = null
        suspend fun legacyUmk(reason: String): ByteArray
        fun legacyUmkIfOpen(): ByteArray?
        fun now(): Long = System.currentTimeMillis()
    }

    object KeystoreSource : Source {
        override fun profileTag() = Keystore.activeProfileTag()
        override fun session(): CredentialSession? =
            if (PhoneCredentialStore.shared.hasCredential()) PhoneCredentialStore.shared.session() else null
        override suspend fun kemBackupSeed(reason: String) = PhoneCredentialStore.shared.kemBackupSeed(reason)
        override fun kemBackupSeedIfOpen() = PhoneCredentialStore.shared.kemBackupSeedIfOpen()
        override suspend fun founderSrk(reason: String) = PhoneCredentialStore.shared.founderSrk(reason)
        override fun founderSrkIfOpen() = PhoneCredentialStore.shared.founderSrkIfOpen()
        override suspend fun legacyUmk(reason: String): ByteArray {
            Keystore.ensureUnlocked(reason)
            return Keystore.loadOrCreateUmkSeed()
        }
        override fun legacyUmkIfOpen() = Keystore.umkSeedIfOpen()
    }

    private class Held(val profile: String, val credId: String, val roots: Map<String, ByteArray>)

    @Volatile var source: Source = KeystoreSource

    @Volatile private var held: Held? = null
    private val lock = Mutex()

    /** True when the active profile signs with its own credential (no UMK on a member phone). */
    fun hasCredential(): Boolean = runCatching { source.session() != null }.getOrDefault(false)

    /** Forget every opened root (the session closed, the profile was wiped or switched). */
    fun clear() {
        held?.roots?.values?.forEach { it.fill(0) }
        held = null
    }

    private fun cached(s: CredentialSession): Map<String, ByteArray>? =
        held?.takeIf { it.profile == source.profileTag() && it.credId == s.credId }?.roots

    /**
     * The delivered secrets by their §34.4 names: the founder's own sub-root key and UMK, else the stored enrolment seals
     * re-verified against the chain (§31.5) and opened with the kemBackup seed.
     */
    suspend fun secrets(s: CredentialSession, reason: String): Map<String, ByteArray> {
        if (s.chain.enrolSecrets == null) {
            source.founderSrk(reason)?.let { return mapOf("srk" to it, "umk" to source.legacyUmk(reason)) }
        }
        val seed = source.kemBackupSeed(reason)
        return try {
            s.openEnrolSecrets(seed, source.now())
        } finally {
            seed.fill(0)
        }
    }

    private fun secretsIfOpen(s: CredentialSession): Map<String, ByteArray>? {
        if (s.chain.enrolSecrets == null) {
            source.founderSrkIfOpen()?.let { srk -> return source.legacyUmkIfOpen()?.let { mapOf("srk" to srk, "umk" to it) } }
        }
        val seed = source.kemBackupSeedIfOpen() ?: return null
        return try {
            runCatching { s.openEnrolSecrets(seed, source.now()) }.getOrNull()
        } finally {
            seed.fill(0)
        }
    }

    private fun keep(s: CredentialSession, opened: Map<String, ByteArray>): Map<String, ByteArray> {
        try {
            val roots = SubRoots.heldSubRoots(opened)
            clear()
            held = Held(source.profileTag(), s.credId, roots)
            return roots
        } finally {
            opened.values.forEach { it.fill(0) }
        }
    }

    /** Every root the credential holds, opening the stored secrets once (one unlock prompt at most). */
    suspend fun heldRoots(reason: String): Map<String, ByteArray>? {
        val s = source.session() ?: return null
        cached(s)?.let { return it }
        return lock.withLock { cached(s) ?: keep(s, secrets(s, reason)) }
    }

    /** The roots when they can be had without a prompt (open already, or the wrap key's window is open). */
    fun heldRootsIfOpen(): Map<String, ByteArray>? {
        val s = runCatching { source.session() }.getOrNull() ?: return null
        cached(s)?.let { return it }
        return secretsIfOpen(s)?.let { keep(s, it) }
    }

    private fun fromUmk(umk: ByteArray, name: String): ByteArray = try {
        when (name) {
            SubRoots.HOUSEHOLD -> ServerKeys.deriveHouseholdKey(umk)
            SubRoots.WALLET -> SubRoots.walletKeyFromUmk(umk)
            else -> umk.copyOf()
        }
    } finally {
        umk.fill(0)
    }

    private fun pick(roots: Map<String, ByteArray>, name: String): ByteArray = try {
        SubRoots.requireSubRoot(roots, name).copyOf()
    } catch (e: SubRootException) {
        if (e.code == "needs-approval") throw NeedsAdminApproval(e.need ?: name)
        throw e
    }

    /**
     * The seed for [name] ([SubRoots.VISITOR], [SubRoots.DIRECTORY], [SubRoots.HOUSEHOLD], [SubRoots.THREAD],
     * [SubRoots.VAULT], [SubRoots.WALLET]): a copy the caller may wipe. On a legacy profile the UMK-based equivalent.
     */
    suspend fun root(name: String, reason: String = FSStrings.get(R.string.authorize_flagship)): ByteArray {
        val roots = heldRoots(reason) ?: return fromUmk(source.legacyUmk(reason), name)
        return pick(roots, name)
    }

    /** [root] without a prompt: null while nothing is open; [NeedsAdminApproval] when the credential lacks it. */
    fun rootIfOpen(name: String): ByteArray? {
        if (!hasCredential()) return source.legacyUmkIfOpen()?.let { fromUmk(it, name) }
        val roots = heldRootsIfOpen() ?: return null
        return pick(roots, name)
    }

    /** True when the active profile can reach [name] at all (a legacy profile always can). */
    fun grants(name: String): Boolean {
        val s = runCatching { source.session() }.getOrNull() ?: return true
        val perm = SubRoots.PERMISSION[name] ?: return false
        return if (s.isAdmin && s.kind == "phone") true else s.holds(perm)
    }
}
