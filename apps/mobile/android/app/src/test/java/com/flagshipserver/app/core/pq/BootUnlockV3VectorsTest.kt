package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * The phone side of unlock v3 against packages/protocol/test-vectors/boot-unlock-v3 (Q01 P20; pq-suites.md §30): the
 * request cases run as the app runs them (same codes); the replies and leases the box would open are checked from the
 * app's side (seal context, canonical statement and signature), and what the app builds is checked the same way.
 */
class BootUnlockV3VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/boot-unlock-v3/vectors.json")
    private val fx = v["fixtures"]!!.jsonObject
    private val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
    private fun s(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content
    private fun l(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.long
    private fun code(f: () -> Unit): String = try { f(); "ok" } catch (e: BootUnlockV3.Failure) { e.code }

    @Test fun requestCases() {
        for (c in cases.filter { s(it, "kind") == "request" }) {
            val i = c["input"]!!.jsonObject
            val got = code { BootUnlockV3.verifyRequest(i["wire"], PqVectors.h(s(i, "bootHybridPub")), l(i, "now")) }
            assertEquals(s(c, "name"), s(c, "expect"), got)
            if (s(c, "expect") == "ok") {
                val r = BootUnlockV3.verifyRequest(i["wire"], PqVectors.h(s(i, "bootHybridPub")), l(i, "now"))
                assertEquals(s(c["output"]!!.jsonObject, "replyKemKeyId"), BootUnlockV3.kemKeyId(PqVectors.h(r.replyKemPub)))
            }
        }
    }

    private fun projectionRows(name: String): JsonObject = fx["projections"]!!.jsonObject[name]!!.jsonObject["body"]!!.jsonObject

    private fun keysOf(body: JsonObject, signer: String, perm: String): Pair<ByteArray, ByteArray> {
        if (signer.startsWith("recovery-authority:")) {
            val a = body["recoveryAuthorities"]!!.jsonArray.map { it.jsonObject }.first { s(it, "person") == signer.removePrefix("recovery-authority:") }
            return PqVectors.h(s(a, "edPub")) to PqVectors.h(s(a, "mldsaPub"))
        }
        val r = body["unlockers"]!!.jsonArray.map { it.jsonObject }.first { s(it, "id") == signer && s(it, "perm") == perm }
        return PqVectors.h(s(r, "edPub")) to PqVectors.h(s(r, "mldsaPub"))
    }

    private fun sha256Hex(b: ByteArray) = PqVectors.x(MessageDigest.getInstance("SHA-256").digest(b))

    private fun verifySig(keys: Pair<ByteArray, ByteArray>, purpose: String, payload: ByteArray, sig: JsonObject) {
        val fixed = if (sig.containsKey("role")) {
            JsonObject(mapOf("cred" to JsonPrimitive(PqVectors.x(Credential.credentialId(keys.first, keys.second))), "ed" to sig["ed"]!!, "mldsa" to sig["mldsa"]!!))
        } else sig
        Credential.verifySignature(keys.first, keys.second, purpose, payload, fixed)
    }

    @Test fun theRepliesTheBoxOpensAreWhatTheAppBuilds() {
        val live = fx["live"]!!.jsonObject
        val replySeed = PqVectors.h(s(live, "replyKemSeed"))
        val replyPub = PqHybrid.hybridSealKeygen(replySeed).publicKey
        val kBoot = PqVectors.h(s(fx, "kBoot"))
        var checked = 0
        for (c in cases.filter { s(it, "kind") == "reply" && s(it, "expect") == "ok" }) {
            val i = c["input"]!!.jsonObject
            val reply = i["reply"]!!.jsonObject
            val body = projectionRows(s(i, "projection"))
            val kind = s(reply, "kind")
            val signer = s(reply, "signer")
            val sealed = PqVectors.h(s(reply, "sealed"))
            val secret = PqHybrid.hybridOpen(
                replySeed, BootUnlockV3.TAG_BOOT_REPLY_V3,
                listOf(PqVectors.h(s(reply, "accountId")), PqVectors.h(s(reply, "serverId")), kind.toByteArray(), PqVectors.h(s(live, "nonce")), java.nio.ByteBuffer.allocate(8).putLong(l(reply, "shareGen")).array()),
                sealed,
            ).plaintext
            val p = if (kind == "restore") secret else ByteArray(64) { (secret[it].toInt() xor kBoot[it].toInt()).toByte() }
            assertEquals(s(c, "name"), s(c["output"]!!.jsonObject, "P"), PqVectors.x(p))
            val statement = BootUnlockV3.canonicalBootReply(
                BootUnlockV3.ReplyStatement(
                    kind, s(reply, "accountId"), s(reply, "serverId"), s(live, "bootKeyId"), s(live, "nonce"), BootUnlockV3.kemKeyId(replyPub), signer,
                    l(reply, "authVersion"), s(body, "stateHash"), l(reply, "shareGen"), sha256Hex(sealed), l(reply, "issuedAt"),
                ),
            )
            verifySig(keysOf(body, signer, if (kind == "unlock") "unlock" else "restore-unlock"), BootUnlockV3.TAG_BOOT_REPLY_V3, statement, reply["sig"]!!.jsonObject)
            checked++
        }
        assertTrue("replies checked", checked >= 3)
    }

    @Test fun theLeasesTheBoxOpensAreWhatTheAppBuilds() {
        val leaseSeed = PqVectors.h(s(fx, "leaseKemSeed"))
        val leasePub = PqHybrid.hybridSealKeygen(leaseSeed).publicKey
        val kBoot = PqVectors.h(s(fx, "kBoot"))
        var checked = 0
        for (c in cases.filter { s(it, "kind") == "lease" && s(it, "expect") == "ok" }) {
            val i = c["input"]!!.jsonObject
            val lease = i["lease"]!!.jsonObject
            val body = projectionRows(s(i, "projection"))
            val sealed = PqVectors.h(s(lease, "sealed"))
            val share = PqHybrid.hybridOpen(
                leaseSeed, BootUnlockV3.TAG_AUTO_UNLOCK_LEASE_V4,
                listOf(PqVectors.h(s(lease, "accountId")), PqVectors.h(s(lease, "serverId")), PqVectors.h(s(lease, "leaseId")), java.nio.ByteBuffer.allocate(8).putLong(l(lease, "shareGen")).array()),
                sealed,
            ).plaintext
            val p = ByteArray(64) { (share[it].toInt() xor kBoot[it].toInt()).toByte() }
            assertEquals(s(c, "name"), s(c["output"]!!.jsonObject, "P"), PqVectors.x(p))
            val statement = BootUnlockV3.canonicalLease(
                s(lease, "accountId"), s(lease, "serverId"), BootUnlockV3.kemKeyId(leasePub), s(lease, "leaseId"), l(lease, "shareGen"), s(lease, "credId"),
                l(lease, "authVersion"), s(body, "stateHash"), sha256Hex(sealed), l(lease, "issuedAt"), l(lease, "expiresAt"), l(lease, "maxUses").toInt(),
            )
            verifySig(keysOf(body, s(lease, "credId"), "lease"), BootUnlockV3.TAG_AUTO_UNLOCK_LEASE_V4, statement, lease["sig"]!!.jsonObject)
            checked++
        }
        assertTrue("leases checked", checked >= 2)
    }

    // ── what the app builds opens the same way ─────────────────────────────────

    private class World {
        val edSeed = ByteArray(32) { 1 }
        val mldsaSeed = ByteArray(32) { 2 }
        val secrets = SoftwareCredentialSecrets(edSeed.copyOf(), mldsaSeed.copyOf(), ByteArray(32) { 3 }, ByteArray(32) { 4 })
        val credId = PqVectors.x(Credential.credentialId(secrets.edPub, secrets.mldsaPub))
        val boot = PqHybrid.hybridSigKeygen(ByteArray(32) { 5 }, ByteArray(32) { 6 })
        val replySeed = ByteArray(32) { 7 }
        val sign = BootUnlockV3.Sign { purpose, payload -> Credential.sign(secrets, purpose, payload) }
    }

    @Test fun aBuiltReplyIsSealedToTheRequestAndSignedByTheCredential() {
        val w = World()
        val now = 1_790_000_000_000L
        val replyPub = PqHybrid.hybridSealKeygen(w.replySeed).publicKey
        val req = BootUnlockV3.Request(
            "home.quiet-harbour.flagship.services", PqVectors.x(w.boot.publicKey.copyOfRange(0, 32)), BootUnlockV3.sigKeyId(w.boot.publicKey), "4e".repeat(32),
            PqVectors.x(replyPub), now, now + BootUnlockV3.REQUEST_LIFETIME_MS, 7, "7e".repeat(32), 1, "",
        )
        val accountId = "79".repeat(16)
        val serverId = "0b".repeat(32)
        val share = ByteArray(64) { it.toByte() }
        val reply = BootUnlockV3.buildReply("unlock", accountId, serverId, req, w.credId, share, now, w.sign)
        val sealed = PqVectors.h(reply["sealed"]!!.jsonPrimitive.content)
        val opened = PqHybrid.hybridOpen(
            w.replySeed, BootUnlockV3.TAG_BOOT_REPLY_V3,
            listOf(PqVectors.h(accountId), PqVectors.h(serverId), "unlock".toByteArray(), PqVectors.h(req.nonce), java.nio.ByteBuffer.allocate(8).putLong(1).array()), sealed,
        )
        assertEquals(PqVectors.x(share), PqVectors.x(opened.plaintext))
        assertEquals(req.nonce, PqVectors.x(opened.header.sessionNonce!!))
        val statement = BootUnlockV3.canonicalBootReply(
            BootUnlockV3.ReplyStatement("unlock", accountId, serverId, req.bootKeyId, req.nonce, BootUnlockV3.kemKeyId(replyPub), w.credId, 7, req.projHash, 1, sha256Hex(sealed), now),
        )
        Credential.verifySignature(w.secrets.edPub, w.secrets.mldsaPub, BootUnlockV3.TAG_BOOT_REPLY_V3, statement, reply["sig"])
    }

    @Test fun aBuiltLeaseOpensWithTheBoxsLeaseKey() {
        val w = World()
        val now = 1_790_000_000_000L
        val leaseSeed = ByteArray(32) { 9 }
        val leasePub = PqHybrid.hybridSealKeygen(leaseSeed).publicKey
        val accountId = "79".repeat(16)
        val serverId = "0b".repeat(32)
        val leaseId = "1e".repeat(16)
        val share = ByteArray(64) { (it * 3).toByte() }
        val lease = BootUnlockV3.sealLease(accountId, serverId, leasePub, leaseId, 2, w.credId, 7, "7e".repeat(32), share, now, now + 86_400_000, 16, w.sign)
        val sealed = PqVectors.h(lease["sealed"]!!.jsonPrimitive.content)
        val opened = PqHybrid.hybridOpen(
            leaseSeed, BootUnlockV3.TAG_AUTO_UNLOCK_LEASE_V4,
            listOf(PqVectors.h(accountId), PqVectors.h(serverId), PqVectors.h(leaseId), java.nio.ByteBuffer.allocate(8).putLong(2).array()), sealed,
        )
        assertEquals(PqVectors.x(share), PqVectors.x(opened.plaintext))
        val statement = BootUnlockV3.canonicalLease(accountId, serverId, BootUnlockV3.kemKeyId(leasePub), leaseId, 2, w.credId, 7, "7e".repeat(32), sha256Hex(sealed), now, now + 86_400_000, 16)
        Credential.verifySignature(w.secrets.edPub, w.secrets.mldsaPub, BootUnlockV3.TAG_AUTO_UNLOCK_LEASE_V4, statement, lease["sig"])
        // A lease may be used at most 16 times and a share is exactly 64 bytes.
        assertEquals("bad-encoding", code { BootUnlockV3.sealLease(accountId, serverId, leasePub, leaseId, 2, w.credId, 7, "7e".repeat(32), share, now, now + 1, 17, w.sign) })
        assertEquals("bad-encoding", code { BootUnlockV3.sealLease(accountId, serverId, leasePub, leaseId, 2, w.credId, 7, "7e".repeat(32), ByteArray(63), now, now + 1, 3, w.sign) })
    }

    @Test fun theCredentialsOwnWrapOpensAndRefusesAnotherCredentialOrAChangedWrap() {
        val unlockSeed = ByteArray(32) { 11 }
        val unlockPub = PqHybrid.hybridSealKeygen(unlockSeed).publicKey
        val accountId = "79".repeat(16)
        val stk = PqHybrid.hybridSigKeygen(ByteArray(32) { 12 }, ByteArray(32) { 13 })
        val serverId = BootUnlockV3.sigKeyId(stk.publicKey)
        val credId = "cd".repeat(32)
        val share = ByteArray(64) { (it + 1).toByte() }
        fun wrap(shareGen: Long): JsonObject {
            val ctx = listOf(PqVectors.h(accountId), PqVectors.h(serverId), java.nio.ByteBuffer.allocate(8).putLong(3).array(), PqVectors.h(credId), java.nio.ByteBuffer.allocate(8).putLong(5).array())
            val sealed = PqHybrid.hybridSeal(unlockPub, PqHybrid.HybridSealOptions(BootUnlockV3.TAG_DISK_UNLOCK_WRAP, PqVectors.h(serverId), 1_790_000_000_000L), ctx, share)
            return JsonObject(mapOf(
                "v" to JsonPrimitive(1), "accountId" to JsonPrimitive(accountId), "serverId" to JsonPrimitive(serverId), "credId" to JsonPrimitive(credId),
                "shareGen" to JsonPrimitive(shareGen), "shareId" to JsonPrimitive("aa".repeat(16)), "authVersion" to JsonPrimitive(5), "sealed" to JsonPrimitive(PqVectors.x(sealed)),
            ))
        }
        val ok = BootUnlockV3.openUnlockWrap(unlockSeed, wrap(3), accountId, serverId, credId)
        assertEquals(PqVectors.x(share), PqVectors.x(ok.share))
        assertEquals(3L, ok.wrap.shareGen)
        assertEquals("wrong-server", code { BootUnlockV3.openUnlockWrap(unlockSeed, wrap(3), accountId, serverId, "ef".repeat(32)) })
        assertEquals("decrypt-failed", code { BootUnlockV3.openUnlockWrap(unlockSeed, wrap(4), accountId, serverId, credId) })
        assertEquals("decrypt-failed", code { BootUnlockV3.openUnlockWrap(ByteArray(32) { 99 }, wrap(3), accountId, serverId, credId) })
    }
}
