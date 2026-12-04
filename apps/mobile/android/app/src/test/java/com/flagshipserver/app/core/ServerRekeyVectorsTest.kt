package com.flagshipserver.app.core

import com.flagshipserver.app.core.pq.BoxKem
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqHybrid
import com.flagshipserver.app.core.pq.PqVectors
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

// The Kotlin half of packages/protocol/test-vectors/server-rekey/vectors.json: the SWK commitment and
// each re-key carrier, its canonical bytes, admin-root signature and seal, byte for byte.
class ServerRekeyVectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/server-rekey/vectors.json")
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun JsonObject.o(k: String) = this[k]!!.jsonObject
    private fun JsonObject.b(k: String) = PqVectors.h(s(k))
    private val keys get() = v.o("keys")

    @Test
    fun swkCommitments() {
        for (c in v["swkCommit"]!!.jsonArray.map { it.jsonObject }) assertEquals(c.s("commitHex"), AccountKeyRotation.swkCommitHex(c.b("swkHex")))
    }

    @Test
    fun carriersByteForByte() {
        val root = keys.b("adminRootSeedHex")
        val sign = { m: ByteArray -> PqHybrid.ed25519Sign(root, m) }
        for (case in v["carriers"]!!.jsonArray.map { it.jsonObject }) {
            val want = case.o("carrier")
            val r = want.o("rekey")
            val seal = case.o("seal")
            val built = if (want.s("kind") == "cgk-rekey") {
                AccountKeyRotation.cgkRekeyCarrier(r.s("serverDomain"), r["toEpoch"]!!.jsonPrimitive.long, seal.b("plainHex"), keys.b("boxKemPubHex"),
                    r["issuedAt"]!!.jsonPrimitive.long, sign, null, seal.b("eseedHex"))
            } else {
                AccountKeyRotation.swkRekeyCarrier(r.s("serverDomain"), r["toEpoch"]!!.jsonPrimitive.long, case.b("oldSwkHex"), seal.b("plainHex"), keys.b("boxKemPubHex"),
                    r["issuedAt"]!!.jsonPrimitive.long, sign, null, seal.b("eseedHex"))
            }
            assertEquals(want, Json.parseToJsonElement(built.toString()))
            val opened = BoxKem.openAtBox(keys.b("boxKemSeedHex"), seal.s("purpose"), r.s("serverDomain"), seal["toEpoch"]!!.jsonPrimitive.long, PqHex.decode(r.s("sealedHex"))!!)
            assertEquals(seal.s("plainHex"), PqHex.encode(opened))
        }
    }

    @Test
    fun diskCarrierByteForByte() {
        val root = keys.b("adminRootSeedHex")
        val irk = keys.b("newIrkSeedHex")
        for (case in v["diskCarriers"]!!.jsonArray.map { it.jsonObject }) {
            val want = case.o("carrier")
            val r = want.o("rekey")
            val seal = case.o("seal")
            val epoch = r["toEpoch"]!!.jsonPrimitive.long
            assertEquals(seal.s("plainHex"), PqHex.encode(AccountKeyRotation.diskRekeyKeyPlain(r.s("serverDomain"), epoch, case.b("diskKeyHex"))))
            val built = AccountKeyRotation.diskRekeyCarrier(r.s("serverDomain"), epoch, case.b("diskKeyHex"), keys.b("boxKemPubHex"), r["issuedAt"]!!.jsonPrimitive.long,
                { m -> PqHybrid.ed25519Sign(root, m) }, { m -> PqHybrid.ed25519Sign(irk, m) }, null, seal.b("eseedHex"))
            assertEquals(want, Json.parseToJsonElement(built.toString()))
            assertEquals(case.s("canonical"), String(AccountKeyRotation.canonicalDiskRekey(r.s("serverDomain"), epoch, r.s("sealedHex"), r["issuedAt"]!!.jsonPrimitive.long), Charsets.UTF_8))
        }
    }

    @Test
    fun resendsOnlyWhatAServerStillListsForThisChange() {
        fun st(epoch: Long?, due: List<String>) = com.flagshipserver.app.api.AccountKeyBoxStatus(trustedEpoch = epoch, rekeyDue = due)
        val due = ServerRekeys.dueFamilies(mapOf("A.x" to st(3, listOf("cgk", "disk")), "b.x" to st(2, listOf("cgk")), "c.x" to st(3, emptyList())), 3, emptySet())
        assertEquals(mapOf("a.x" to setOf("cgk", "disk")), due)
        assertTrue(ServerRekeys.dueFamilies(mapOf("a.x" to st(3, listOf("cgk"))), 3, setOf("a.x")).isEmpty())
        val box = ByteArray(32) { 0x71 }
        val disk = ByteArray(64) { 0x72 }
        val kemSeed = ByteArray(32) { 0x73 }
        val items = ServerRekeys.build(listOf(ServerRekeys.Target("home.alice.flagship.services", PqHybrid.ed25519PublicKey(box), PqHybrid.hybridSealKeygen(kemSeed).publicKey)), 3, null, ByteArray(32) { 2 }, 9,
            { m -> PqHybrid.ed25519Sign(ByteArray(32) { 3 }, m) }, null, families = mapOf("home.alice.flagship.services" to due["a.x"]!!), diskKeys = mapOf("home.alice.flagship.services" to disk),
            newIrk = { m -> PqHybrid.ed25519Sign(ByteArray(32) { 4 }, m) })
        assertEquals(listOf("cgk-rekey", "disk-rekey"), items.map { it.carrier["kind"]!!.jsonPrimitive.content })
        val sealed = PqHex.decode(items[1].carrier.o("rekey").s("sealedHex"))!!
        assertEquals(
            "flagship/disk-rekey-key/v1|home.alice.flagship.services|3|${PqHex.encode(disk)}",
            String(BoxKem.openAtBox(kemSeed, BoxKem.PURPOSE_DISK_REKEY, "home.alice.flagship.services", null, sealed), Charsets.UTF_8),
        )
        // A server without a verified receive key gets no re-key.
        assertTrue(ServerRekeys.build(listOf(ServerRekeys.Target("home.alice.flagship.services", PqHybrid.ed25519PublicKey(box))), 3, null, ByteArray(32) { 2 }, 9,
            { m -> PqHybrid.ed25519Sign(ByteArray(32) { 3 }, m) }, null).isEmpty())
    }

    @Test
    fun resealConfirmsUnderTheNewKey() {
        val oldIrk = ByteArray(32) { 0x61 }
        val newIrk = ByteArray(32) { 0x62 }
        val oldUmk = ByteArray(32) { 0x64 }
        val newUmk = ByteArray(32) { 0x65 }
        val diskKey = ByteArray(32) { 0x63 }
        val dd = com.flagshipserver.app.core.pq.DiskDeposit
        // A pre-0.5 copy and a hybrid one under the old account root both move to the new account root (pq-suites.md §24).
        val classical = SecretSeal.sealForEd25519Recipient(diskKey, PqHybrid.ed25519PublicKey(oldIrk))
        val hybridOld = dd.seal(dd.accountKemPublicKey(dd.accountKemSeed(oldUmk)), "home.alice.flagship.services", diskKey, 1)
        for (onFile in listOf(classical, hybridOld)) {
            val body = ServerRekeys.resealBody("Home.alice.flagship.services", onFile, oldIrk, oldUmk, newIrk, newUmk, 2, 99)!!
            val again = PqHex.decode(body.s("sealedKey"))!!
            assertTrue(dd.isHybrid(again))
            assertEquals(PqHex.encode(diskKey), PqHex.encode(dd.open(dd.accountKemSeed(newUmk), "home.alice.flagship.services", again)))
            val c = body.o("confirm")
            assertEquals(PqHex.encode(MessageDigest.getInstance("SHA-256").digest(again)), c.s("sealedKeyDigestHex"))
            val canonical = AccountKeyRotation.canonicalLuksRekeyConfirm(c.s("serverDomain"), 2, c.s("sealedKeyDigestHex"), 99)
            assertTrue(AccountKeyRotation.verifyRekey({ canonical }, body.s("signatureHex"), PqHex.encode(PqHybrid.ed25519PublicKey(newIrk))))
            // A copy already under the new account root is left alone.
            assertNull(ServerRekeys.resealBody("home.alice.flagship.services", again, oldIrk, oldUmk, newIrk, newUmk, 2, 99))
        }
    }
}
