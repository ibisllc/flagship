// Flagship Vault from the phone (docs/plans-and-backup-offer.md §10.4), the Kotlin port of the webapp's lib/vault.js:
// the ids and keys from the account's UMK, the signed calls to `.com`, setting a server up to write its slot, the
// included space and the copies to restore.
//
//   vaultId   = first 16 bytes of HKDF(UMK, "flagship/vault-id/v1")
//   owner key = Ed25519 from HKDF(UMK, "flagship/vault-owner-key/v1")
//   slot      = first 16 bytes of HKDF(UMK, "flagship/vault-slot/v1|<serverDomain>")
//
// Must pass packages/protocol/test-vectors/vault/vectors.json.

package com.flagshipserver.app.core.vault

import com.flagshipserver.app.core.AccountReadTokens
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.JsonHttpTransport
import com.flagshipserver.app.core.ServerKeys
import com.flagshipserver.app.core.payments.VoucherKey
import com.flagshipserver.app.core.payments.Vouchers
import com.flagshipserver.app.core.pq.PqHybrid
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.net.URLEncoder

class VaultKeys(val vaultId: String, val seed: ByteArray, val ownerPub: String, val slot: String?)

data class VaultRequest(
    val vaultId: String,
    val signerPub: String,
    val op: String,
    val slot: String = "",
    val obj: String = "",
    val arg: String = "",
    val issuedAt: Long,
) {
    fun toJson() = JsonObject(
        linkedMapOf(
            "vaultId" to JsonPrimitive(vaultId),
            "signerPub" to JsonPrimitive(signerPub),
            "op" to JsonPrimitive(op),
            "slot" to JsonPrimitive(slot),
            "object" to JsonPrimitive(obj),
            "arg" to JsonPrimitive(arg),
            "issuedAt" to JsonPrimitive(issuedAt),
        ),
    )
}

/** A `.com` refusal for a vault call ([code] is the machine code: `vault-full`, `vault-not-found`, ...). */
class VaultError(val code: String, val status: Int = 0) : RuntimeException(code)

/** What a vault is at `.com` (control-plane vault.ts vaultView). */
data class VaultView(
    val state: String,
    val capacityBytes: Long,
    val usedBytes: Long,
    val paidBlocks: Long,
    val paidUntil: Long,
    val includedBlocks: Long,
    val includedUntil: Long,
    val restoreUntil: Long?,
    val deleteAt: Long?,
) {
    companion object {
        fun from(o: JsonObject?): VaultView? {
            o ?: return null
            fun n(k: String) = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.contentOrNull?.toDoubleOrNull()?.toLong()
            return VaultView(
                state = (o["state"] as? JsonPrimitive)?.contentOrNull ?: "active",
                capacityBytes = n("capacityBytes") ?: 0,
                usedBytes = n("usedBytes") ?: 0,
                paidBlocks = n("paidBlocks") ?: 0,
                paidUntil = n("paidUntil") ?: 0,
                includedBlocks = n("includedBlocks") ?: 0,
                includedUntil = n("includedUntil") ?: 0,
                restoreUntil = n("restoreUntil"),
                deleteAt = n("deleteAt"),
            )
        }
    }
}

/** One copy in the vault; [server] is the account's server whose slot it is, when it is one of those asked about. */
data class VaultCopy(val slot: String, val obj: String, val bytes: Long, val createdAt: Long, val server: String?)

object FlagshipVault {
    /** Copies are padded with zeros to this step; the backup's metadata names the real size. */
    const val PAD_BYTES = 64L * 1024 * 1024

    fun slot(umk: ByteArray, serverDomain: String): String =
        HexUtil.encode(ServerKeys.hkdf32(umk, "flagship/vault-slot/v1|${serverDomain.lowercase()}").copyOf(16))

    fun keys(umk: ByteArray, serverDomain: String? = null): VaultKeys {
        val vaultId = HexUtil.encode(ServerKeys.hkdf32(umk, "flagship/vault-id/v1").copyOf(16))
        val seed = ServerKeys.hkdf32(umk, "flagship/vault-owner-key/v1")
        return VaultKeys(vaultId, seed, HexUtil.encode(PqHybrid.ed25519PublicKey(seed)), serverDomain?.let { slot(umk, it) })
    }

    fun openCanonical(vaultId: String, ownerPub: String, issuedAt: Long): ByteArray =
        listOf("flagship/vault-open/v1", vaultId, ownerPub, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    fun writerCanonical(vaultId: String, slot: String, writerPub: String, issuedAt: Long): ByteArray =
        listOf("flagship/vault-writer/v1", vaultId, slot, writerPub, issuedAt.toString()).joinToString("|").toByteArray(Charsets.UTF_8)

    fun requestCanonical(r: VaultRequest): ByteArray =
        listOf("flagship/vault-request/v1", r.vaultId, r.signerPub, r.op, r.slot, r.obj, r.arg, r.issuedAt.toString())
            .joinToString("|").toByteArray(Charsets.UTF_8)

    fun sign(seed: ByteArray, bytes: ByteArray): String = HexUtil.encode(PqHybrid.ed25519Sign(seed, bytes))
}

/** The vault's `.com` routes. Refusals are [VaultError]. */
interface VaultTransport {
    /** POST [path] with no credentials at all: a vault call names the vault, never the account. */
    suspend fun post(path: String, body: JsonObject): JsonObject

    /** `POST /api/accounts/<u>/vault-included` with the account read token: blind signatures for this month. */
    suspend fun included(username: String, body: JsonObject): JsonObject
}

class LiveVaultTransport(
    private val transport: JsonHttpTransport,
    private val base: () -> String = { Endpoints.controlBaseUrl.trimEnd('/') },
) : VaultTransport {
    private fun parse(b: ByteArray): JsonObject = runCatching { Json.parseToJsonElement(b.decodeToString()) as? JsonObject }.getOrNull() ?: JsonObject(emptyMap())

    private suspend fun call(block: suspend () -> JsonObject): JsonObject = try {
        block()
    } catch (e: HttpException) {
        val body = runCatching { Json.parseToJsonElement(e.body) as? JsonObject }.getOrNull()
        throw VaultError((body?.get("code") as? JsonPrimitive)?.contentOrNull ?: "http-${e.status}", e.status)
    }

    override suspend fun post(path: String, body: JsonObject): JsonObject = call {
        parse(transport.execute("POST", base() + path, body.toString().toByteArray(), "application/json; charset=utf-8", mapOf("cache-control" to "no-store"), setOf(200)).body)
    }

    override suspend fun included(username: String, body: JsonObject): JsonObject = call {
        val u = username.lowercase()
        AccountReadTokens.authorize(u) { auth ->
            parse(transport.execute("POST", "${base()}/api/accounts/${URLEncoder.encode(u, "UTF-8")}/vault-included", body.toString().toByteArray(), "application/json; charset=utf-8", auth, setOf(200)).body)
        }
    }
}

/** The owner's side of the vault, keyed by the account's UMK. */
class VaultService(private val transport: VaultTransport, private val now: () -> Long = System::currentTimeMillis) {
    /** One owner-signed call (`op` on [slot]/[obj]). */
    suspend fun ownerRequest(keys: VaultKeys, op: String, slot: String = "", obj: String = "", arg: String = "", extra: Map<String, JsonElement> = emptyMap()): JsonObject {
        val r = VaultRequest(keys.vaultId, keys.ownerPub, op, slot, obj, arg, now())
        val body = LinkedHashMap<String, JsonElement>()
        body["request"] = r.toJson()
        body["signature"] = JsonPrimitive(FlagshipVault.sign(keys.seed, FlagshipVault.requestCanonical(r)))
        body.putAll(extra)
        return transport.post("/api/vault/request", JsonObject(body))
    }

    /** Open the vault (the same owner key again is fine) and let [writerPub] write [slot]. */
    suspend fun openFor(keys: VaultKeys, slot: String, writerPub: String) {
        val t = now()
        transport.post(
            "/api/vault/open",
            JsonObject(
                linkedMapOf(
                    "vaultId" to JsonPrimitive(keys.vaultId),
                    "ownerPub" to JsonPrimitive(keys.ownerPub),
                    "issuedAt" to JsonPrimitive(t),
                    "signature" to JsonPrimitive(FlagshipVault.sign(keys.seed, FlagshipVault.openCanonical(keys.vaultId, keys.ownerPub, t))),
                ),
            ),
        )
        val w = writerPub.lowercase()
        transport.post(
            "/api/vault/writers",
            JsonObject(
                linkedMapOf(
                    "vaultId" to JsonPrimitive(keys.vaultId),
                    "slot" to JsonPrimitive(slot),
                    "writerPub" to JsonPrimitive(w),
                    "issuedAt" to JsonPrimitive(t),
                    "signature" to JsonPrimitive(FlagshipVault.sign(keys.seed, FlagshipVault.writerCanonical(keys.vaultId, slot, w, t))),
                ),
            ),
        )
    }

    suspend fun status(umk: ByteArray): VaultView =
        VaultView.from(ownerRequest(FlagshipVault.keys(umk), "status")) ?: throw VaultError("failed")

    /** Every copy, newest first, with the server each slot belongs to when it is one of [servers]. */
    suspend fun list(umk: ByteArray, servers: List<String>): List<VaultCopy> {
        val slots = servers.associateBy { FlagshipVault.slot(umk, it) }
        val r = ownerRequest(FlagshipVault.keys(umk), "list")
        return (r["objects"] as? JsonArray).orEmpty().mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val slot = (o["slot"] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            val obj = (o["object"] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            VaultCopy(slot, obj, (o["bytes"] as? JsonPrimitive)?.longOrNull ?: 0, (o["createdAt"] as? JsonPrimitive)?.longOrNull ?: 0, slots[slot])
        }.sortedByDescending { it.createdAt }
    }

    /** A presigned download of one copy (the provider's URL, good for a few minutes) and its padded size. */
    suspend fun download(umk: ByteArray, slot: String, obj: String): Pair<String, Long> {
        val r = ownerRequest(FlagshipVault.keys(umk), "download", slot = slot, obj = obj)
        val url = (r["url"] as? JsonPrimitive)?.contentOrNull ?: throw VaultError("download-failed")
        return url to ((r["bytes"] as? JsonPrimitive)?.longOrNull ?: 0)
    }

    /**
     * This month's included space: blind tokens from `.com` under the account's read token, then redeemed for the vault
     * by [redeem] (through the private relay), with no account named.
     */
    suspend fun claimIncluded(umk: ByteArray, username: String, blocks: Int, includedKeys: List<VoucherKey>, redeem: suspend (JsonObject) -> JsonObject): JsonObject {
        val key = includedKeys.firstOrNull { Vouchers.rsa(it) != null }
        if (key == null || blocks <= 0) throw VaultError("no-included-space")
        val reqs = (0 until blocks).map { Vouchers.request(key) }
        val r = transport.included(
            username,
            JsonObject(mapOf("k" to JsonPrimitive(key.keyId), "blinded" to JsonArray(reqs.map { JsonPrimitive(it.second) }))),
        )
        val sigs = (r["sigs"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
        if (sigs.size != reqs.size) throw VaultError("failed")
        val tokens = reqs.mapIndexed { i, q -> Vouchers.finalize(key, q.first, sigs[i]).toJson() }
        return redeem(
            JsonObject(
                linkedMapOf(
                    "v" to JsonPrimitive(1),
                    "vault" to JsonPrimitive(FlagshipVault.keys(umk).vaultId),
                    "for" to JsonPrimitive("vault-included"),
                    "vouchers" to JsonArray(tokens),
                ),
            ),
        )
    }

    companion object {
        /** The app-wide service, set by MainActivity; null when the app has none (previews). */
        @Volatile var shared: VaultService? = null
    }
}

/** A vault copy from the storage provider's presigned URL (a third-party https host, checked by the system trust store). */
object VaultDownload {
    suspend fun fetch(url: String, into: java.io.File, progress: (Long) -> Unit) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        val conn = java.net.URL(url).openConnection() as javax.net.ssl.HttpsURLConnection
        conn.connectTimeout = 30_000
        conn.readTimeout = 120_000
        try {
            if (conn.responseCode != 200) throw VaultError("download-failed", conn.responseCode)
            conn.inputStream.use { input ->
                into.outputStream().use { out ->
                    val buf = ByteArray(256 * 1024)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        total += n
                        progress(total)
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
    }
}
