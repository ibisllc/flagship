package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.pq.PqHybrid
import java.security.MessageDigest

data class VaultGenesisV3(val vaultId: String, val ownerPub: String, val ownerGeneration: Long, val policyDigest: String, val recoveryPub: String)
data class VaultWriterEnrollmentV3(val vaultId: String, val genesisDigest: String, val stateDigest: String, val grantId: String, val writerPub: String, val permissionsDigest: String, val pairingSession: String, val challenge: String)

/** Byte/signature primitives only. Pairing must authenticate the owner/genesis and exact intended writer key. */
object VaultAuthorityV3 {
    const val GENESIS_TAG = "flagship/vault-genesis/v3"
    const val ENROLLMENT_TAG = "flagship/vault-writer-enrollment/v3"
    private fun hex(value: String, size: Int) = value.length == size && value.all { it in '0'..'9' || it in 'a'..'f' }
    fun genesisCanonical(g: VaultGenesisV3): ByteArray {
        require(hex(g.vaultId, 32) && hex(g.ownerPub, PqHybrid.HYBRID_SIG_PUBLIC_KEY_LEN * 2) && g.ownerGeneration in 0..PqHybrid.MAX_SAFE_INTEGER &&
            hex(g.policyDigest, 64) && (g.recoveryPub.isEmpty() || hex(g.recoveryPub, PqHybrid.HYBRID_SIG_PUBLIC_KEY_LEN * 2))) { "vault-genesis-malformed" }
        return listOf(GENESIS_TAG, g.vaultId, "hybrid-ed25519-mldsa65/v1", g.ownerPub, g.ownerGeneration.toString(), g.policyDigest, g.recoveryPub).joinToString("|").toByteArray(Charsets.UTF_8)
    }
    fun genesisDigest(g: VaultGenesisV3) = HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(genesisCanonical(g)))
    fun signGenesis(g: VaultGenesisV3, ownerSecret: ByteArray) = HexUtil.encode(PqHybrid.hybridSign(ownerSecret, GENESIS_TAG, genesisCanonical(g)))
    fun verifyGenesis(g: VaultGenesisV3, signature: String): Boolean = try {
        require(hex(signature, PqHybrid.HYBRID_SIG_LEN * 2))
        PqHybrid.hybridVerify(HexUtil.decode(g.ownerPub)!!, GENESIS_TAG, genesisCanonical(g), HexUtil.decode(signature)!!); true
    } catch (_: Exception) { false }
    fun enrollmentCanonical(e: VaultWriterEnrollmentV3): ByteArray {
        require(hex(e.vaultId, 32) && hex(e.grantId, 32) && hex(e.writerPub, PqHybrid.HYBRID_SIG_PUBLIC_KEY_LEN * 2) &&
            listOf(e.genesisDigest, e.stateDigest, e.permissionsDigest, e.pairingSession, e.challenge).all { hex(it, 64) }) { "vault-enrollment-malformed" }
        return listOf(ENROLLMENT_TAG, e.vaultId, e.genesisDigest, e.stateDigest, e.grantId, e.writerPub, e.permissionsDigest, e.pairingSession, e.challenge).joinToString("|").toByteArray(Charsets.UTF_8)
    }
    fun verifyWriterPossession(e: VaultWriterEnrollmentV3, signature: String): Boolean = try {
        require(hex(signature, PqHybrid.HYBRID_SIG_LEN * 2))
        PqHybrid.hybridVerify(HexUtil.decode(e.writerPub)!!, ENROLLMENT_TAG, enrollmentCanonical(e), HexUtil.decode(signature)!!); true
    } catch (_: Exception) { false }
}
