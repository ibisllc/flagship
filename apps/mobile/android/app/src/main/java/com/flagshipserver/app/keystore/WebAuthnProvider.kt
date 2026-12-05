// E4 — Kotlin mirror of FlagshipUI's WebAuthnProvider abstraction.
//
// Live production impl wraps androidx.credentials.CredentialManager.
// Tests + previews use the Mock which derives a deterministic PRF
// secret per credentialId so the wrap+unwrap round-trip is stable.

package com.flagshipserver.app.keystore

import com.google.crypto.tink.subtle.Hkdf
import java.security.SecureRandom
import java.util.UUID

interface WebAuthnProvider {
    /** Register a new platform passkey (RP ID `recovery.<apex>`) whose PRF is evaluated with
     *  [prfSalt], the passphrase-derived salt. Returns the new credentialId (hex-encoded). */
    suspend fun register(prfSalt: ByteArray): String

    /** PRF-assert against [credentialId] with [prfSalt] as the WebAuthn `prf.eval.first` input
     *  (the passphrase-derived salt; Q01 P11 removed the fixed one). Returns the 32-byte
     *  hmac-secret output. */
    suspend fun prfAssertWithSalt(credentialId: String, prfSalt: ByteArray): ByteArray

    /** SEC-REPAIR-001: one assertion that evaluates the PRF with [prfSalt] and signs `.com`'s
     *  [challenge]. Returns the PRF output and the authentication response JSON (null from a
     *  provider that can't sign a server challenge). */
    suspend fun prfAssertWithChallenge(credentialId: String, prfSalt: ByteArray, challenge: String): Pair<ByteArray, String?> =
        prfAssertWithSalt(credentialId, prfSalt) to null

    /** The attestation object (base64url) of a credential [register] just made, when known. */
    fun attestationFor(credentialId: String): String? = null
}
