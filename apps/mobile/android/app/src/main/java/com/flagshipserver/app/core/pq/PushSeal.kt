package com.flagshipserver.app.core.pq

import java.util.Base64
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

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

    fun fields(seed: ByteArray, tokenId: String, encoded: String): Map<String, String> {
        require(encoded.length in 1..3584 && encoded.all { it in '0'..'9' || it in 'A'..'Z' || it in 'a'..'z' || it == '-' || it == '_' })
        val sealed = Base64.getUrlDecoder().decode(encoded)
        return Json.decodeFromString(MapSerializer(String.serializer(), String.serializer()), open(seed, tokenId, sealed).decodeToString(throwOnInvalidSequence = true))
    }

}
