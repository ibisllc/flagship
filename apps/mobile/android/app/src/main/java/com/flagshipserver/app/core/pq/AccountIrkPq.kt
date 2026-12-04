package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.ServerKeys

/**
 * The account key's (IRK's) ML-DSA-65 half, derived (pq-suites.md §25, 0.5 gate B-1, Q-B1-1 (c)):
 *   accountIrkMldsaSeed = HKDF-SHA256(IKM = the IRK's Ed25519 seed, salt "", info "flagship/account-irk-mldsa/v1", 32)
 * The IRK seed is itself HKDF(UMK), so every device of the account (and the webapp) signs as the account key under
 * strict, and each IRK (a new version, a new account root) has its own ML-DSA key. `.com` keeps the first ML-DSA key
 * per Ed25519 key, so an IRK bound to a random key before 0.5 keeps it until the account's next IRK.
 * Vectors: packages/protocol/test-vectors/account-irk-pq/vectors.json.
 */
object AccountIrkPq {
    const val INFO = "flagship/account-irk-mldsa/v1"

    fun mldsaSeed(irkSeed: ByteArray): ByteArray {
        require(irkSeed.size == 32) { "account-irk-seed" }
        return ServerKeys.hkdf32(irkSeed, INFO)
    }

    fun mldsaPubHex(irkSeed: ByteArray): String {
        val seed = mldsaSeed(irkSeed)
        try {
            return PqHex.encode(PqHybrid.mldsa65PublicKey(seed))
        } finally {
            seed.fill(0)
        }
    }
}
