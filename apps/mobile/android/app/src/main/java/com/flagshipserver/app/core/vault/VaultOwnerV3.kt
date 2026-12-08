package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.ServerKeys
import com.flagshipserver.app.core.pq.PqHybrid

/** Per-Vault owner identity; never present it alongside an account or registered-box identity. */
object VaultOwnerV3 {
    fun derive(umk: ByteArray, vaultId: String, generation: Long): PqHybrid.KeyPair {
        require(umk.size == 32 && vaultId.length == 32 && vaultId.matches(Regex("^[0-9a-f]{32}$")) && generation in 0..PqHybrid.MAX_SAFE_INTEGER) { "bad-owner-derivation-input" }
        val context = "flagship/vault-owner-key/v3|$vaultId|ed25519-mldsa65-v1|$generation"
        val edSeed = ServerKeys.hkdf32(umk, "$context|ed25519")
        val mlSeed = ServerKeys.hkdf32(umk, "$context|ml-dsa-65")
        return try { PqHybrid.hybridSigKeygen(edSeed, mlSeed) } finally { edSeed.fill(0); mlSeed.fill(0) }
    }
}
