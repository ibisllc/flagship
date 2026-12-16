package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.AuthCode
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.InstallBlob
import com.flagshipserver.app.core.InstallBlobBundle
import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.Credential
import com.flagshipserver.app.core.pq.CredentialSessionException
import com.flagshipserver.app.core.pq.RecipeSigner
import com.flagshipserver.app.core.pq.StrictJson
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

/** pq-suites.md §31.9: Kotlin's blob digest and signer delegation are what the installer verifies (shared TS vectors). */
class RecipeProducerTest {
    private val path = "packages/protocol/test-vectors/recipe-producer/vectors.json"
    private val v: JsonObject by lazy {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, path).exists()) dir = dir.parentFile
        Json.parseToJsonElement(File(dir, path).readText()).jsonObject
    }

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.opt(k: String) = this[k]?.jsonPrimitive?.content
    private fun JsonObject.n(k: String) = this[k]!!.jsonPrimitive.long
    private fun hex(s: String) = requireNotNull(HexUtil.decode(s))

    private fun blob(w: JsonObject): InstallBlob {
        val a = w["authCode"]!!.jsonObject
        return InstallBlob(
            version = w.n("version").toInt(), serverDomain = w.s("serverDomain"), username = w.s("username"), serverName = w.s("serverName"),
            phoneDelegatedPubKey = hex(w.s("phoneDelegatedPubKey")), registrationUrl = w.s("registrationUrl"),
            authCode = AuthCode(
                version = a.n("version").toInt(), serial = a.s("serial"), username = a.s("username"), serverName = a.s("serverName"),
                serverDomain = a.s("serverDomain"), delegatedPubKey = hex(a.s("delegatedPubKey")), userPubKey = hex(a.s("userPubKey")),
                issuedAt = a.n("issuedAt"), expiresAt = a.n("expiresAt"), adminRootPubKey = a.opt("adminRootPubKey")?.let(::hex),
            ),
            authCodeUserSignature = hex(w.s("authCodeUserSignature")), installerGitRef = w.s("installerGitRef"), rckPubKey = hex(w.s("rckPubKey")),
            bootUnlockMode = w.opt("bootUnlockMode"), diskEncryption = w.opt("diskEncryption"),
        )
    }

    @Test fun blobDigestMatchesTheSharedVector() {
        for (c in v["blobs"]!!.jsonArray.map { it.jsonObject }) assertEquals(c.s("digest"), blob(c["blob"]!!.jsonObject).digestHex())
    }

    @Test fun delegationMatchesTheSharedVector() {
        val record = Credential.parseRecord(StrictJson.parse(v["credential"]!!.toString()))
        val expected = v["delegation"]!!.jsonObject
        val accountKey = v["accountKey"]!!.jsonObject
        fun make(headKeyId: String) = RecipeSigner.make(hex(v.s("umkHex")), expected.s("accountId"), headKeyId, v.s("credId"), record, v.n("now"))
        val signer = make(accountKey.s("id"))
        val body = JsonObject(signer.delegation - "sig")
        assertEquals(AuthState.canonicalJson(JsonObject(expected - "sig")), AuthState.canonicalJson(body))
        assertEquals(v.s("recordHash"), body.s("recordHash"))
        assertEquals(expected["sig"]!!.jsonObject.s("ed"), signer.delegation["sig"]!!.jsonObject.s("ed"))
        assertEquals("ok", AuthState.verifyCredentialSignature(
            accountKey.s("edPub"), accountKey.s("mldsaPub"), RecipeSigner.TAG,
            AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8), signer.delegation["sig"]!!.jsonObject,
        ))
        assertEquals(record.canonicalJson, AuthState.canonicalJson(signer.credential))
        // A key the head does not name signs nothing.
        assertThrows(CredentialSessionException::class.java) { make("00".repeat(32)) }
    }

    @Test fun recipeTrustIsComAccountPlusThisPhonesHalf() {
        val signer = RecipeSigner(JsonObject(mapOf("d" to JsonPrimitive(1))), JsonObject(mapOf("c" to JsonPrimitive(2))))
        val trust = signer.trust(JsonObject(mapOf("v" to JsonPrimitive(1), "account" to JsonObject(emptyMap()))))
        assertEquals(setOf("v", "account", "delegation", "credential"), trust.keys)
        // The signer itself never leaves the phone.
        val bundle = InstallBlobBundle(blob = wire(), blobSignature = "00", recipeSigner = signer)
        val out = Json.encodeToString(InstallBlobBundle.serializer(), bundle)
        assertEquals(false, out.contains("recipeSigner") || out.contains("recipeTrust"))
    }

    private fun wire() = Json.decodeFromString(
        com.flagshipserver.app.core.WireBlob.serializer(), v["blobs"]!!.jsonArray[0].jsonObject["blob"].toString(),
    )
}
