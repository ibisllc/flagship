// Runs packages/protocol/test-vectors/passphrase-strength.json, the same cases the webapp and iOS pass.

package com.flagshipserver.app.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class PassphraseStrengthTest {
    private fun vectors() = run {
        val rel = "packages/protocol/test-vectors/passphrase-strength.json"
        var dir: File? = File(System.getProperty("user.dir")!!).absoluteFile
        var found: File? = null
        var hops = 0
        while (dir != null && hops < 14 && found == null) {
            val f = File(dir, rel)
            if (f.isFile) found = f
            dir = dir.parentFile
            hops += 1
        }
        Json.parseToJsonElement(requireNotNull(found) { "could not locate $rel" }.readText()).jsonObject
    }

    @Test
    fun matchesSharedVectors() {
        for (c in vectors()["cases"]!!.jsonArray) {
            val o = c.jsonObject
            val p = o["passphrase"]!!.jsonPrimitive.content
            val a = PassphraseStrength.assess(p)
            assertEquals(p, o["weak"]!!.jsonPrimitive.content.toBoolean(), a.weak)
            assertEquals(p, o["reasons"]!!.jsonArray.map { it.jsonPrimitive.content }, a.reasons)
        }
    }
}
