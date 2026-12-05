// The admin's optional code check on the cloud-recovery download (docs/recovery-passkey-gate.md).
// Kotlin mirror of @flagship/protocol recoveryTotp.ts; shared vectors in
// packages/protocol/test-vectors/recovery-totp/vectors.json.
//
//   flagship/recovery-totp/v1|<username lowercase>|<on|off>|<secretDigestHex|none>|<issuedAt>|<nonceHex>
//
// `.com` holds the authenticator secret: it only gates the download, never decryption. The digest
// names the exact secret an "on" turns on.

package com.flagshipserver.app.core

import java.security.MessageDigest
import java.security.SecureRandom
import kotlinx.serialization.Serializable

@Serializable
data class RecoveryTotpChange(
    val username: String,
    val enabled: Boolean,
    val secretDigestHex: String,
    val issuedAt: Long,
    val nonceHex: String,
) {
    fun canonicalBytes(): ByteArray {
        require(USERNAME.matches(username)) { "invalid username" }
        require(if (enabled) HEX64.matches(secretDigestHex) else secretDigestHex == "none") { "bad secretDigestHex" }
        require(issuedAt >= 0) { "invalid issuedAt" }
        require(NONCE.matches(nonceHex)) { "bad nonceHex" }
        return listOf(TAG, username.lowercase(), if (enabled) "on" else "off", secretDigestHex, issuedAt.toString(), nonceHex)
            .joinToString("|").toByteArray(Charsets.UTF_8)
    }

    companion object {
        const val TAG = "flagship/recovery-totp/v1"
        private val USERNAME = Regex("^[a-zA-Z0-9_.-]{1,64}$")
        private val HEX64 = Regex("^[0-9a-f]{64}$")
        private val NONCE = Regex("^[0-9a-f]{32}$")

        /** SHA-256 (hex) of the authenticator secret's base32 text, upper case without spaces or padding. */
        fun secretDigestHex(secretBase32: String): String {
            val norm = secretBase32.replace(Regex("[\\s=]"), "").uppercase()
            return HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(norm.toByteArray(Charsets.UTF_8)))
        }

        fun turnOn(username: String, secretBase32: String, issuedAt: Long, nonce: ByteArray = randomNonce()) =
            RecoveryTotpChange(username.lowercase(), true, secretDigestHex(secretBase32), issuedAt, HexUtil.encode(nonce))

        fun turnOff(username: String, issuedAt: Long, nonce: ByteArray = randomNonce()) =
            RecoveryTotpChange(username.lowercase(), false, "none", issuedAt, HexUtil.encode(nonce))

        private fun randomNonce() = ByteArray(16).also { SecureRandom().nextBytes(it) }
    }
}
