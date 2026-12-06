package com.flagshipserver.app.core.pq

object PushSeal {
    const val PURPOSE = "flagship/push-seal/v1"
    const val PUBLIC_KEY_BYTES = 1216
    private val tokenPattern = Regex("^[0-9a-f]{32}$")

    fun publicKey(seed: ByteArray): ByteArray = PqHybrid.hybridSealKeygen(seed).publicKey

    fun open(seed: ByteArray, tokenId: String, sealed: ByteArray): ByteArray {
        require(tokenPattern.matches(tokenId) && sealed.size <= 4096)
        val opened = PqHybrid.hybridOpen(seed, PURPOSE, listOf(tokenId.encodeToByteArray()), sealed)
        require(opened.plaintext.size <= 2048)
        return opened.plaintext
    }
}
