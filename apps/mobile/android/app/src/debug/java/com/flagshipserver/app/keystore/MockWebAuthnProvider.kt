package com.flagshipserver.app.keystore

import com.google.crypto.tink.subtle.Hkdf
import java.security.SecureRandom

class MockWebAuthnProvider : WebAuthnProvider {
    private val rng = SecureRandom()
    /** Salts the mock passkey was registered with, so tests can check what the PRF was keyed on. */
    val registeredSalts = mutableListOf<ByteArray>()

    override suspend fun register(prfSalt: ByteArray): String {
        // A plain 32-byte hex id (the Worker validates 8–256 hex bytes).
        registeredSalts += prfSalt.copyOf()
        val bytes = ByteArray(32).also(rng::nextBytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
    override suspend fun prfAssertWithSalt(credentialId: String, prfSalt: ByteArray): ByteArray {
        // Fold the prfSalt into the deterministic secret so a Mock
        // enrollment + restore that share the same (credentialId, prfSalt)
        // round-trip the AES-GCM wrap, while a different salt yields a
        // different secret (mirrors a real authenticator's PRF coupling).
        return Hkdf.computeHkdf(
            /* macAlgorithm = */ "HMACSHA256",
            /* ikm = */ credentialId.toByteArray(Charsets.UTF_8),
            /* salt = */ "flagship/mock-prf/v1".toByteArray(Charsets.UTF_8),
            /* info = */ prfSalt,
            /* size = */ 32,
        )
    }

    /** One mock sheet: the salted PRF secret plus an authentication response over [challenge] in
     *  CredentialManager's JSON shape, so `.com`'s (and the mock's) passkey check sees an assertion. */
    override suspend fun prfAssertWithChallenge(credentialId: String, prfSalt: ByteArray, challenge: String): Pair<ByteArray, String?> {
        val b64 = { b: ByteArray -> java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b) }
        val idBytes = com.flagshipserver.app.core.HexUtil.decode(credentialId) ?: credentialId.toByteArray(Charsets.UTF_8)
        val id = b64(idBytes)
        val clientData = b64("""{"type":"webauthn.get","challenge":"$challenge"}""".toByteArray())
        val json = """{"id":"$id","rawId":"$id","response":{"authenticatorData":"${b64(ByteArray(37) { 1 })}","clientDataJSON":"$clientData","signature":"${b64(ByteArray(64) { 2 })}"}}"""
        return prfAssertWithSalt(credentialId, prfSalt) to json
    }
}
