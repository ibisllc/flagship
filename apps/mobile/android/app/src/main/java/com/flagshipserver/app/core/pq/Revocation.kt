package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Revocation as a `change` (docs/architecture-v2/pq-suites.md §33.1 R2, owner decisions O-1 and O-11; Q01 P28). Kotlin
 * port of packages/protocol/src/revocation.ts; test-vectors/revocation pins both.
 *
 * Removing a credential, narrowing its permissions or naming it is an admin-signed `change`: [credentialEdit] builds the
 * next `credentials`, [credentialChange] signs the body and the shared `verifyHop` runs before publishing. A credential
 * that never held the UMK needs no account-wide rotation (re-review finding 7); [report] says what it was delivered,
 * what ends each copy and the rotation advice.
 */
object Revocation {
    class Failure(val code: String) : Exception("revocation: $code")

    sealed interface Edit {
        val credId: String
        data class Revoke(override val credId: String) : Edit
        data class Permissions(override val credId: String, val permissions: List<String>) : Edit
        /** null clears the entry's label (its own name shows again). */
        data class Label(override val credId: String, val label: String?) : Edit
    }

    private val HEX = Regex("^(?:[0-9a-f]{2})+$")
    private fun idOf(e: JsonObject) = CredentialSession.str(e["id"]) ?: ""

    /** The `credentials` of the next `change` after [edit]; `signer-unknown`, `bad-encoding`, `no-admin-left` refused. */
    fun credentialEdit(credentials: List<JsonObject>, edit: Edit): List<JsonObject> {
        if (credentials.none { idOf(it) == edit.credId }) throw Failure("signer-unknown")
        val next: List<JsonObject> = when (edit) {
            is Edit.Revoke -> credentials.filter { idOf(it) != edit.credId }
            is Edit.Permissions -> {
                val perms = edit.permissions.toSortedSet().toList()
                if (perms.isEmpty() || perms.any { AuthState.parsePermission(it) == null }) throw Failure("bad-encoding")
                credentials.map { if (idOf(it) == edit.credId) JsonObject(it + ("permissions" to JsonArray(perms.map { JsonPrimitive(it) }))) else it }
            }
            is Edit.Label -> {
                if (edit.label != null && !HEX.matches(edit.label)) throw Failure("bad-encoding")
                credentials.map {
                    if (idOf(it) != edit.credId) it
                    else JsonObject(it.filterKeys { k -> k != "label" } + (edit.label?.let { l -> mapOf("label" to JsonPrimitive(l)) } ?: emptyMap()))
                }
            }
        }
        if (next.none { "admin" in CredentialSession.perms(it) }) throw Failure("no-admin-left")
        return next.sortedBy { idOf(it) }
    }

    /** The credential ids in [prev] and gone from [next], sorted. */
    fun revoked(prev: List<JsonObject>, next: List<JsonObject>): List<String> {
        val kept = next.map(::idOf).toSet()
        return prev.map(::idOf).filter { it !in kept }.sorted()
    }

    data class Item(val item: String, val action: String)

    /** [rotation] is "required" | "recommended" | "offered" | "none". */
    data class Report(val rotation: String, val items: List<Item>)

    private val USE_ITEMS = listOf(
        "use:apps" to "visitor-root", "use:directory" to "directory-key", "use:household" to "household-key",
        "use:calls" to "thread-seed-root", "use:vault" to "vault-root",
    )

    fun heldUmk(kind: String, permissions: List<String>) = "admin" in permissions && (kind == "phone" || kind == "key-surface")

    /** What the revoked credential was delivered (§34.5), what ends each copy, and the UMK-rotation advice (O-1). */
    fun report(kind: String, custody: String, permissions: List<String>, compromise: Boolean = false): Report {
        val items = mutableListOf<Item>()
        val umk = heldUmk(kind, permissions)
        if (umk) items += listOf(Item("umk", "umk-rotate"), Item("srk", "umk-rotate"))
        val delivers = kind != "watch" && kind != "share"
        if (delivers) for ((perm, item) in USE_ITEMS) if (umk || perm in permissions) items += Item(item, "umk-rotate")
        if (delivers && (umk || "wallet" in permissions)) items += Item("wallet-key", "wallet-reissue")
        val names = permissions.mapNotNull { AuthState.parsePermission(it)?.first }
        if (names.any { it == "unlock" || it == "lease" }) items += Item("unlock-wraps", "automatic")
        if ("backup-open" in names) items += Item("backup-wraps", "later-backups-only")
        val rotation = when {
            umk -> if (compromise || custody == "software") "required" else "recommended"
            items.any { it.action == "umk-rotate" } -> if (compromise) "recommended" else "offered"
            else -> "none"
        }
        return Report(rotation, items)
    }

    /**
     * §28.4 kind limits for one permission of an entry of [kind] whose person has [level] ([servers]: a share's): what
     * the permission editor offers when an admin widens (P28 follow-up).
     */
    fun permissionAllowed(kind: String, level: String?, permission: String, servers: List<String> = emptyList()): Boolean {
        val (name, server) = AuthState.parsePermission(permission) ?: return false
        if (kind == "share") {
            if (name == "unlock") return server != "*" && server in servers
            return name in setOf("order:apps", "order:members", "order:lifecycle")
        }
        if (kind == "watch") return name == "unlock"
        if (kind == "browser" && (name == "admin" || name == "restore-unlock")) return false
        if (name == "admin") return (kind == "phone" || kind == "key-surface") && level == "admin"
        return true
    }

    /** The secrets a permission change newly allows the entry (§34.5), sorted: what the approver delivers. */
    fun widenedSecrets(kind: String, before: List<String>, after: List<String>): List<String> {
        val had = EnrolmentV3.secretsAllowed(kind, before).toSet()
        return EnrolmentV3.secretsAllowed(kind, after).filter { it !in had }
    }

    /** O-11 (§30.7 R2): the servers whose unattended lease [credId] re-deposits on [body] (fresh receipt: the caller's). */
    fun unattendedRedeposits(body: JsonObject, credId: String, now: Long): List<String> {
        val c = (body["credentials"] as? JsonArray)?.mapNotNull { it as? JsonObject }?.firstOrNull { idOf(it) == credId } ?: return emptyList()
        val exp = CredentialSession.long(c["expiresAt"])
        if (exp != null && now > exp) return emptyList()
        val perms = CredentialSession.perms(c).toSet()
        return (body["servers"] as? JsonArray).orEmpty().mapNotNull { s ->
            val o = s as? JsonObject ?: return@mapNotNull null
            val id = CredentialSession.str(o["serverId"]) ?: return@mapNotNull null
            id.takeIf { CredentialSession.str(o["unlockMode"]) == "lease" && "lease:$id" in perms }
        }.sorted()
    }

    /** A `change` on [prev] whose only difference is `credentials` (§33.1), signed by this device's admin credential. */
    fun credentialChange(prev: AuthState.State, signer: CredentialSigner, signerCredId: String, credentials: List<JsonObject>, now: Long): JsonObject {
        val prevVersion = CredentialSession.long(prev.body["version"]) ?: 0L
        val prevIssued = CredentialSession.long(prev.body["issuedAt"]) ?: 0L
        val body = JsonObject(prev.body + mapOf<String, JsonElement>(
            "version" to JsonPrimitive(prevVersion + 1), "prevHash" to JsonPrimitive(prev.stateHash), "transition" to JsonPrimitive("change"),
            "issuedAt" to JsonPrimitive(maxOf(now, prevIssued + 1)), "credentials" to JsonArray(credentials),
        ))
        val s = Credential.sign(signer, AuthState.TAG_AUTH_STATE, AuthState.canonicalJson(body).toByteArray(Charsets.UTF_8))
        if (s.cred != signerCredId) throw CredentialSessionException("signer-unknown")
        return JsonObject(mapOf(
            "body" to body,
            "sigs" to JsonArray(listOf(JsonObject(mapOf("role" to JsonPrimitive("credential"), "cred" to JsonPrimitive(s.cred), "ed" to JsonPrimitive(s.ed), "mldsa" to JsonPrimitive(s.mldsa))))),
            "records" to JsonArray(emptyList()),
        ))
    }
}
