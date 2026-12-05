package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.AccountMetadata
import com.flagshipserver.app.core.AccountMetadataCoordinates
import com.flagshipserver.app.core.AccountMetadataRecordType
import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/sub-roots/vectors.json (pq-suites.md §26.3.1, §28.1.1, §34.5): each
// case runs the app's own derivation with the sub-root where the UMK went.
class SubRootsVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/sub-roots/vectors.json")

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun obj(m: Map<String, String>): JsonObject = JsonObject(m.mapValues { JsonPrimitive(it.value) })

    private fun run(kind: String, i: JsonObject): JsonElement? = when (kind) {
        "sub-roots" -> obj(EnrolmentV3.deriveSubRoots(h(i.s("srk"))).mapValues { x(it.value) })
        "visitor" -> {
            val root = h(i.s("visitorRoot"))
            obj(
                mapOf(
                    "accountIdPub" to x(SubRoots.visitorAccountIdPub(root)),
                    "appAccountIdPub" to x(SubRoots.visitorAppAccountIdPub(root, i.s("accountZone"), i.s("appRef"))),
                    "appAccountIdSeed" to x(SubRoots.visitorAppAccountIdSeed(root, i.s("accountZone"), i.s("appRef"))),
                ),
            )
        }
        "directory" -> {
            val d = h(i.s("directoryKey"))
            val n = h(i.s("nonce"))
            val acct = i.s("accountId")
            val label = SubRoots.sealCredentialLabel(d, acct, i.s("credId"), i.s("deviceName"), n)
            assertEquals(i.s("deviceName"), SubRoots.openCredentialLabel(d, acct, i.s("credId"), label))
            val person = SubRoots.sealPersonLabel(d, acct, i.s("personId"), i.s("personName"), n)
            assertEquals(i.s("personName"), SubRoots.openPersonLabel(d, acct, i.s("personId"), person))
            val coords = AccountMetadataCoordinates(acct, AccountMetadataRecordType.ACCOUNT_PROFILE, 1, SubRoots.PROFILE_KEY_VERSION)
            val profile = AccountMetadata.encrypt(i.s("displayName"), SubRoots.directoryProfileKey(d), coords, n)
            assertEquals(i.s("displayName"), AccountMetadata.decrypt(profile, SubRoots.directoryProfileKey(d), coords))
            obj(
                mapOf(
                    "profileKey" to x(SubRoots.directoryProfileKey(d)),
                    "deviceDirectoryKey" to x(SubRoots.directoryDeviceKey(d)),
                    "credentialLabel" to label,
                    "credentialLabelDigest" to SubRoots.labelDigest(label),
                    "personLabel" to person,
                    "profileCiphertext" to profile.ciphertextHex,
                    "profileDigest" to SubRoots.profileDigest(profile.nonceHex, profile.ciphertextHex),
                ),
            )
        }
        "label-open" -> JsonPrimitive(
            if (i["personId"] != null) SubRoots.openPersonLabel(h(i.s("directoryKey")), i.s("accountId"), i.s("personId"), i.s("label"))
            else SubRoots.openCredentialLabel(h(i.s("directoryKey")), i.s("accountId"), i.s("credId"), i.s("label")),
        )
        "household" -> obj(mapOf("householdKey" to x(SubRoots.requireSubRoot(mapOf(SubRoots.HOUSEHOLD to h(i.s("householdRoot"))), SubRoots.HOUSEHOLD))))
        "vault" -> {
            val k = SubRoots.vaultKeysOf(h(i.s("vaultRoot")), i.s("serverDomain"))
            obj(mapOf("vaultId" to k.vaultId, "ownerPub" to k.ownerPub, "slot" to k.slot!!))
        }
        "thread" -> {
            val t = h(i.s("threadSeedRoot"))
            val k = SubRoots.threadKeysOf(t)
            val epoch = i["inboxEpoch"]!!.jsonPrimitive.long
            obj(
                mapOf(
                    "messagesSecret" to x(k.messagesSecret), "draftsKey" to x(k.draftsKey),
                    "messagesStateKey" to x(k.messagesStateKey), "callSettingsKey" to x(k.callSettingsKey),
                    "inboxSeed" to x(SubRoots.threadInboxKey(t, i.s("pageId"), epoch).seed),
                    "ownerSignPub" to x(SubRoots.threadOwnerSignKey(t, i.s("pageId"), epoch).publicKey),
                ),
            )
        }
        "held" -> obj(SubRoots.heldSubRoots(i["delivered"]!!.jsonObject.mapValues { h(it.value.jsonPrimitive.content) }).mapValues { x(it.value) })
        "digest" -> obj(mapOf("tokenDigest" to SubRoots.pushTokenDigest(i.s("providerToken"))))
        else -> error("unknown kind $kind")
    }

    @Test
    fun everyCase() {
        val cases = v["cases"]!!.jsonArray
        check(cases.size >= 15)
        for (c in cases.map { it.jsonObject }) {
            val name = c.s("name")
            val expect = c.s("expect")
            if (expect == "ok") {
                assertEquals(name, c["output"], run(c.s("kind"), c["input"]!!.jsonObject))
            } else {
                val got = try {
                    run(c.s("kind"), c["input"]!!.jsonObject); "ok"
                } catch (e: SubRootException) {
                    e.code
                }
                assertEquals(name, expect, got)
            }
        }
    }

    @Test
    fun missingRootNamesThePermission() {
        try {
            SubRoots.requireSubRoot(emptyMap(), SubRoots.VISITOR)
            fail("no refusal")
        } catch (e: SubRootException) {
            assertEquals("needs-approval", e.code)
            assertEquals("use:apps", e.need)
        }
    }
}
