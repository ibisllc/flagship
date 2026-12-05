package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.ServerKeys
import com.flagshipserver.app.core.payments.VoucherWallets
import com.flagshipserver.app.core.vault.FlagshipVault
import com.flagshipserver.app.core.vault.VaultKeys
import com.flagshipserver.app.core.voici.VoiciCallHoursSettings
import com.flagshipserver.app.core.voici.VoiciKeyPair
import com.flagshipserver.app.core.voici.VoiciMessages
import com.google.crypto.tink.subtle.Ed25519Sign
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class SubRootException(val code: String, val need: String? = null) : Exception("sub-roots: $code${need?.let { " ($it)" } ?: ""}")

/**
 * Purpose sub-roots and what each one derives (docs/architecture-v2/pq-suites.md §26.3.1, §28.1.1, §34.5; Q01 P15).
 *
 * A member phone never holds the UMK. It holds only the sub-roots its credential was delivered at enrolment, and every
 * derivation that used to start from the UMK starts from one of them with the same formula and label: the sub-root goes
 * where the UMK went. An admin phone derives the sub-roots from its SRK ([heldSubRoots]) and runs the same functions, so
 * every device of an account reaches the same per-app ids and keys.
 *
 *   visitor root      → AID, per-app visitor ids (`flagship/app-aid/v2`)
 *   directory key     → the account profile key, the device-directory key, credential and person labels (§28.1.1)
 *   household key     → itself (invite bundles, share owner notes)
 *   thread-seed root  → voi.ci: messages secret, inbox and owner keys, drafts, messages state, call settings
 *   vault root        → Vault id, owner key, per-server slot
 *   wallet key        → itself (O-9)
 *
 * Kotlin port of `packages/protocol/src/subRoots.ts`.
 */
object SubRoots {
    const val TAG_CREDENTIAL_LABEL = "flagship/credential-label/v1"
    const val TAG_PERSON_LABEL = "flagship/person-label/v1"

    /** The profile's key version while the SRK has no generation of its own (P27 bumps it with a fresh SRK). */
    const val PROFILE_KEY_VERSION = 1L

    const val VISITOR = "visitor-root"
    const val DIRECTORY = "directory-key"
    const val HOUSEHOLD = "household-key"
    const val THREAD = "thread-seed-root"
    const val VAULT = "vault-root"
    const val WALLET = "wallet"

    /** The sub-root (or wallet key) each `use:*` / `wallet` permission unlocks (§34.5). */
    val PERMISSION: Map<String, String> = mapOf(
        DIRECTORY to "use:directory",
        HOUSEHOLD to "use:household",
        THREAD to "use:calls",
        VAULT to "use:vault",
        VISITOR to "use:apps",
        WALLET to "wallet",
    )

    private fun need32(root: ByteArray?): ByteArray {
        if (root == null || root.size != 32) throw SubRootException("bad-encoding")
        return root
    }

    /**
     * The sub-roots and wallet key a device holds, by name, from what it was delivered (§34.4) or, on an admin phone,
     * from the UMK and SRK it keeps. Anything else in [delivered] (the UMK, the SRK) stays out.
     */
    fun heldSubRoots(delivered: Map<String, ByteArray>): Map<String, ByteArray> {
        val out = HashMap<String, ByteArray>()
        delivered["srk"]?.let { out.putAll(EnrolmentV3.deriveSubRoots(need32(it))) }
        for (name in PERMISSION.keys) delivered[name]?.let { out[name] = need32(it).copyOf() }
        if (out[WALLET] == null) delivered["umk"]?.let { out[WALLET] = walletKeyFromUmk(need32(it)) }
        return out
    }

    /** The named root, or `needs-approval` naming the permission an admin device must grant first. */
    fun requireSubRoot(held: Map<String, ByteArray>, name: String): ByteArray {
        val v = held[name] ?: throw SubRootException("needs-approval", PERMISSION[name] ?: name)
        return need32(v)
    }

    /** The voucher wallet key from a UMK (O-9): HKDF-SHA256(UMK, empty salt, "flagship/voucher-wallet/v1"). */
    fun walletKeyFromUmk(umk: ByteArray): ByteArray = VoucherWallets.deriveKey(need32(umk))

    // ── visitor root (`use:apps`) ──────────────────────────────────────────

    fun visitorAccountId(visitorRoot: ByteArray): Ed25519Sign = ServerKeys.deriveAccountId(need32(visitorRoot))

    fun visitorAccountIdPub(visitorRoot: ByteArray): ByteArray = ServerKeys.deriveAccountIdPub(need32(visitorRoot))

    fun visitorAppAccountId(visitorRoot: ByteArray, accountZone: String, appRef: String): Ed25519Sign =
        ServerKeys.deriveAppAccountId(need32(visitorRoot), accountZone, appRef)

    fun visitorAppAccountIdSeed(visitorRoot: ByteArray, accountZone: String, appRef: String): ByteArray =
        ServerKeys.deriveAppAccountIdSeed(need32(visitorRoot), accountZone, appRef)

    fun visitorAppAccountIdPub(visitorRoot: ByteArray, accountZone: String, appRef: String): ByteArray =
        ServerKeys.deriveAppAccountIdPub(need32(visitorRoot), accountZone, appRef)

    // ── directory key (`use:directory`) ────────────────────────────────────

    fun directoryProfileKey(directoryKey: ByteArray): ByteArray = AccountMetadata.deriveAccountProfileKey(need32(directoryKey))

    fun directoryDeviceKey(directoryKey: ByteArray): ByteArray = AccountMetadata.deriveDeviceDirectoryKey(need32(directoryKey))

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    private fun labelKey(directoryKey: ByteArray, info: String): ByteArray {
        val prk = hmac(ByteArray(32), need32(directoryKey))
        try {
            return hmac(prk, info.toByteArray(Charsets.UTF_8) + byteArrayOf(1))
        } finally {
            prk.fill(0)
        }
    }

    private val LOWER_HEX = Regex("^(?:[0-9a-f]{2})+$")

    private fun isLowerHex(s: String, bytes: Int? = null): Boolean =
        LOWER_HEX.matches(s) && (bytes == null || s.length == 2 * bytes)

    private fun idBytes(id: String, n: Int): ByteArray {
        if (!isLowerHex(id, n)) throw SubRootException("bad-encoding")
        return PqHex.decode(id) ?: throw SubRootException("bad-encoding")
    }

    private fun labelAad(accountId: String, subjectId: String, subjectBytes: Int): ByteArray =
        idBytes(accountId, 16) + idBytes(subjectId, subjectBytes)

    private fun validName(name: String): String = try {
        AccountMetadata.validateDisplayName(name)
    } catch (_: IllegalArgumentException) {
        throw SubRootException("bad-encoding")
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }

    private fun sealLabel(key: ByteArray, aad: ByteArray, name: String, nonce: ByteArray?): String {
        val n = nonce ?: ByteArray(12).also(SecureRandom()::nextBytes)
        if (n.size != 12) throw SubRootException("bad-encoding")
        val ct = gcm(Cipher.ENCRYPT_MODE, key, n, aad).doFinal(validName(name).toByteArray(Charsets.UTF_8))
        return PqHex.encode(n) + PqHex.encode(ct)
    }

    private fun openLabel(key: ByteArray, aad: ByteArray, label: String): String {
        if (!isLowerHex(label) || label.length < 2 * (12 + 16 + 1)) throw SubRootException("bad-encoding")
        val b = PqHex.decode(label) ?: throw SubRootException("bad-encoding")
        val pt = try {
            gcm(Cipher.DECRYPT_MODE, key, b.copyOfRange(0, 12), aad).doFinal(b, 12, b.size - 12)
        } catch (_: AEADBadTagException) {
            throw SubRootException("decrypt-failed")
        } catch (_: java.security.GeneralSecurityException) {
            throw SubRootException("decrypt-failed")
        }
        val text = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(pt)).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw SubRootException("bad-encoding")
        }
        return validName(text)
    }

    /** §28.1.1: `nonce(12) ‖ AES-256-GCM(key, nonce, aad = accountId(16) ‖ credId(32), utf8(name))`, hex. */
    fun sealCredentialLabel(directoryKey: ByteArray, accountId: String, credId: String, name: String, nonce: ByteArray? = null): String =
        sealLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), name, nonce)

    fun openCredentialLabel(directoryKey: ByteArray, accountId: String, credId: String, label: String): String =
        openLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), label)

    /** §28.1: a person's sealed name, as §28.1.1 with `flagship/person-label/v1` and `aad = accountId(16) ‖ personId(16)`. */
    fun sealPersonLabel(directoryKey: ByteArray, accountId: String, personId: String, name: String, nonce: ByteArray? = null): String =
        sealLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), name, nonce)

    fun openPersonLabel(directoryKey: ByteArray, accountId: String, personId: String, label: String): String =
        openLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), label)

    private fun sha256Hex(b: ByteArray): String = PqHex.encode(MessageDigest.getInstance("SHA-256").digest(b))

    /** The digest a `com.profile-write` command names: SHA-256(nonce ‖ ciphertext) of the sealed profile. */
    fun profileDigest(nonceHex: String, ciphertextHex: String): String {
        if (!isLowerHex(nonceHex, 12) || !isLowerHex(ciphertextHex)) throw SubRootException("bad-encoding")
        return sha256Hex(PqHex.decode(nonceHex)!! + PqHex.decode(ciphertextHex)!!)
    }

    /** The digest a `com.device-label` command names: SHA-256 of the sealed label's bytes. */
    fun labelDigest(label: String): String {
        if (!isLowerHex(label)) throw SubRootException("bad-encoding")
        return sha256Hex(PqHex.decode(label)!!)
    }

    /** The digest a `com.push-token` command names: SHA-256 of the provider token's UTF-8 bytes. */
    fun pushTokenDigest(providerToken: String): String {
        if (providerToken.isEmpty()) throw SubRootException("bad-encoding")
        return sha256Hex(providerToken.toByteArray(Charsets.UTF_8))
    }

    // ── vault root (`use:vault`) ───────────────────────────────────────────

    fun vaultKeysOf(vaultRoot: ByteArray, serverDomain: String? = null): VaultKeys = FlagshipVault.keys(need32(vaultRoot), serverDomain)

    // ── thread-seed root (`use:calls`) ─────────────────────────────────────

    class ThreadKeys(val messagesSecret: ByteArray, val draftsKey: ByteArray, val messagesStateKey: ByteArray, val callSettingsKey: ByteArray)

    fun threadKeysOf(threadSeedRoot: ByteArray): ThreadKeys {
        val k = need32(threadSeedRoot)
        return ThreadKeys(
            VoiciMessages.deriveMessagesSecret(k), VoiciMessages.deriveVoiciDraftsKey(k),
            VoiciMessages.deriveMessagesStateKey(k), VoiciCallHoursSettings.deriveKey(k),
        )
    }

    fun threadInboxKey(threadSeedRoot: ByteArray, pageId: String, inboxEpoch: Long): VoiciKeyPair =
        VoiciMessages.deriveVoiciInboxKey(need32(threadSeedRoot), pageId, inboxEpoch)

    fun threadOwnerSignKey(threadSeedRoot: ByteArray, pageId: String, inboxEpoch: Long): VoiciKeyPair =
        VoiciMessages.deriveVoiciOwnerSignKey(need32(threadSeedRoot), pageId, inboxEpoch)
}
