// Kotlin mirror of Flagship/InstallBlob.swift.
//
// Phone-issued InstallBlob — the on-wire shape that mirrors
// apps/web/public/webapp/lib/buildDraft.js `canonicalInstallBlob`.
// Both mobile clients derive their signature input from
// `canonicalBytes()` so the wire-format bytes are guaranteed
// identical.

package com.flagshipserver.app.core

// v2: blob.issuedAt + blob.expiresAt dropped. authCode.expiresAt is
// the sole TTL on the recipe.
data class InstallBlob(
    var version: Int = 2,
    var serverDomain: String,
    var username: String,
    var serverName: String,
    var phoneDelegatedPubKey: ByteArray,
    var registrationUrl: String = Endpoints.registrationUrl,
    var authCode: AuthCode,
    var authCodeUserSignature: ByteArray,
    var installerGitRef: String = BoxRelease.COMMIT,
    var rckPubKey: ByteArray,
    // Boot-unlock policy from server creation: "auto" (box-sealed lease
    // self-unlock, default) or "approve" (phone-gated every boot). Optional +
    // conditionally appended below — null ⇒ legacy bytes (absence == "auto").
    var bootUnlockMode: String? = null,
    // Disk-encryption policy from server creation: "luks" (default — LUKS
    // full-disk encryption with a phone-/box-managed unlock key) or "none"
    // (plaintext disk, for boxes that can't keep network at boot). Optional +
    // conditionally appended LAST below — null ⇒ legacy bytes (absence ==
    // "luks"). MUST match the TS `de=<mode>` bytes.
    var diskEncryption: String? = null,
) {
    companion object {
        // Tag stays v1 — the inner `version` field discriminates the
        // v1-vs-v2 inputs by byte difference. MUST match the TS
        // canonicalInstallBlob byte-for-byte.
        const val CANONICAL_TAG = "flagship/install-blob/v1"
    }

    fun canonicalBytes(): ByteArray {
        val parts = mutableListOf(
            CANONICAL_TAG,
            version.toString(),
            serverDomain,
            username,
            serverName,
            HexUtil.encode(phoneDelegatedPubKey),
            registrationUrl,
            authCode.serial,
            HexUtil.encode(authCode.userPubKey),
            HexUtil.encode(authCodeUserSignature),
            installerGitRef,
            HexUtil.encode(rckPubKey),
        )
        // Backward-compatible: absent ⇒ exact legacy bytes; present ⇒ appended
        // last so the signer commits to it. MUST match TS canonicalInstallBlob.
        bootUnlockMode?.let { parts.add(it) }
        // diskEncryption appended LAST (after bootUnlockMode) with a `de=` prefix
        // that can't collide with bootUnlockMode ("auto"/"approve").
        // The signer commits to it, so a relay can't strip it (sig fails) nor
        // flip "luks"→"none" to downgrade an encrypted box to plaintext. MUST
        // match TS canonicalInstallBlob (`de=${diskEncryption}`).
        diskEncryption?.let { parts.add("de=$it") }
        return parts.joinToString("|").toByteArray()
    }

    /**
     * The whole install blob as one value: these canonical bytes and the AuthCode's own, each length-prefixed. What a
     * recipe pin signs (packages/protocol installBlobDigest). Vectors: test-vectors/recipe-producer/.
     */
    fun digestHex(): String {
        val h = java.security.MessageDigest.getInstance("SHA-256")
        for (part in listOf(canonicalBytes(), authCode.canonicalBytes())) {
            h.update("${part.size}|".toByteArray())
            h.update(part)
        }
        return HexUtil.encode(h.digest())
    }
}

data class AuthCode(
    var version: Int = 1,
    var serial: String,
    var username: String,
    var serverName: String,
    var serverDomain: String,
    var delegatedPubKey: ByteArray,
    var userPubKey: ByteArray,
    var issuedAt: Long,
    var expiresAt: Long,
    // Slice D (D-1) — the account's ADMIN MASTER ROOT pubkey (32 bytes). Null ⇒
    // the canonical bytes are byte-identical to a pre-D AuthCode. When present
    // it is appended LAST with an `ar=` prefix, so the signer commits to it (a
    // relay can neither strip nor swap the admin anchor). MUST match the TS
    // canonicalAuthCode `ar=${hex(adminRootPubKey)}`.
    var adminRootPubKey: ByteArray? = null,
) {
    companion object {
        const val CANONICAL_TAG = "flagship/auth-code/v1"
        const val ADMIN_CANONICAL_TAG = "flagship/auth-code-admin/v1"
    }

    fun canonicalBytes(): ByteArray {
        val parts = mutableListOf(
            CANONICAL_TAG,
            version.toString(),
            serial,
            username,
            serverName,
            serverDomain,
            HexUtil.encode(delegatedPubKey),
            HexUtil.encode(userPubKey),
            issuedAt.toString(),
            expiresAt.toString(),
        )
        adminRootPubKey?.let { parts.add("ar=${HexUtil.encode(it)}") }
        return parts.joinToString("|").toByteArray()
    }

    /**
     * An admin device's approval of this new server: adding a server is
     * admin-only (owner rule 2026-10-16) and `.com` refuses an AuthCode on an
     * admin-pinned account without it. The admin root signs
     * `flagship/auth-code-admin/v1|<canonicalBytes()>`, which commits to the
     * `ar=` root the box will pin; an AuthCode without one has no admin form.
     * Pinned by packages/protocol/test-vectors/add-server/vectors.json.
     */
    fun adminCanonicalBytes(): ByteArray {
        val ar = adminRootPubKey
        require(ar != null && ar.size == 32) { "auth-code admin approval needs the AuthCode's admin root" }
        return "$ADMIN_CANONICAL_TAG|".toByteArray() + canonicalBytes()
    }
}

/** The IRK-signed username claim. v2 binds the AID and admin-root keys the body carries (an absent one is the empty
 *  field), so a captured claim can't be replayed with other keys. Pinned by
 *  packages/protocol/test-vectors/claim-username/vectors.json. */
object UsernameClaim {
    const val CANONICAL_TAG = "flagship/claim-username/v2"
    fun canonicalBytes(
        username: String,
        irkPubHex: String,
        aidPubHex: String?,
        adminRootPubHex: String?,
        issuedAt: Long,
    ): ByteArray =
        listOf(
            CANONICAL_TAG, username, irkPubHex.lowercase(), aidPubHex?.lowercase() ?: "",
            adminRootPubHex?.lowercase() ?: "", issuedAt.toString(),
        ).joinToString("|").toByteArray()
}

object RckRegister {
    const val CANONICAL_TAG = "flagship/rck-register/v1"
    fun canonicalBytes(username: String, subdomain: String, rckPubHex: String, issuedAt: Long): ByteArray =
        listOf(CANONICAL_TAG, username, subdomain, rckPubHex, issuedAt.toString())
            .joinToString("|").toByteArray()

    /** The `server` of a `com.rck-register` command (pq-suites §36.2; protocol `rckRegisterServerRef`). */
    fun serverRef(subdomain: String): String = ServerCreateCommands.sha256Hex(
        "flagship/rck-server/v1|${subdomain.lowercase()}".toByteArray(),
    )
}

/**
 * The two `.com` commands that create a server (Q01 P34, pq-suites §36): `com.server-create` names the label and
 * commits to the exact AuthCode, `com.rck-register` registers its routing key. The phone's own credential signs them
 * (permission `admin`); the AuthCode then carries 64 zero bytes where the IRK signature was.
 */
object ServerCreateCommands {
    /** The signature field of a code `.com` admitted on a command (`COMMAND_AUTH_CODE_SIGNATURE`). */
    val AUTH_CODE_MARKER: ByteArray get() = ByteArray(64)

    fun sha256Hex(b: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    fun serverCreatePayload(code: AuthCode): kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(
        mapOf(
            "name" to kotlinx.serialization.json.JsonPrimitive(code.serverName),
            "authCodeDigest" to kotlinx.serialization.json.JsonPrimitive(sha256Hex(code.canonicalBytes())),
        ),
    )

    fun rckRegisterPayload(subdomain: String, rckPubHex: String): kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(
        mapOf(
            "server" to kotlinx.serialization.json.JsonPrimitive(RckRegister.serverRef(subdomain)),
            "rckPub" to kotlinx.serialization.json.JsonPrimitive(rckPubHex),
        ),
    )
}

object AuthCodeRevoke {
    const val CANONICAL_TAG = "flagship/auth-code-revoke/v1"
    fun canonicalBytes(serial: String, username: String, issuedAt: Long): ByteArray =
        listOf(CANONICAL_TAG, serial, username, issuedAt.toString())
            .joinToString("|").toByteArray()
}

/** Release a reserved server name so it can be claimed again. An
 *  abandoned/failed install leaves the name pinned by its RCK routing
 *  record; revoking the auth-code alone doesn't free it. The IRK-signed
 *  envelope POSTs to `.com`'s `/api/server/release`, which drops the
 *  routing record + active auth-codes + the server record. The
 *  protocol-level tag matches packages/protocol/src/auth.ts
 *  `TAG_RELEASE_SERVER_NAME` (`tag|username|serverDomain|issuedAt`) +
 *  the iOS `ReleaseServerName.canonicalBytes` byte-for-byte. */
object ReleaseServerName {
    const val CANONICAL_TAG = "flagship/release-server-name/v1"
    fun canonicalBytes(username: String, serverDomain: String, issuedAt: Long): ByteArray =
        listOf(CANONICAL_TAG, username, serverDomain, issuedAt.toString())
            .joinToString("|").toByteArray()
}

/** P13 — per-server kill-switch envelope. Signed by the sensitive-order
 *  key to lock a server out: it can't connect or unlock until the owner
 *  un-revokes it ([ServerUnrevocation]). Unlike ReleaseServerName (which
 *  frees the name so it can be re-claimed), the name stays reserved. Used
 *  when a box is lost, stolen, or being decommissioned. The protocol-level tag matches
 *  packages/protocol/src/auth.ts `TAG_REVOKE`
 *  (`tag|userId|revokedServerId|reason|issuedAt`) + the iOS
 *  `ServerRevocationClaim.canonicalBytes` + the webapp
 *  `canonicalRevokeBytes` byte-for-byte. */
object ServerRevocationClaim {
    const val CANONICAL_TAG = "flagship/revoke/v1"
    /** Fixed reason vocabulary. Must match @flagship/protocol's
     *  RevocationReason + the iOS `ServerRevocationClaim.reasons`
     *  + the webapp REVOCATION_REASONS constant. */
    val REASONS: List<String> = listOf("lost", "stolen", "decommissioned")
    fun canonicalBytes(
        userId: String,
        revokedServerId: String,
        reason: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        userId,
        revokedServerId,
        reason,
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

/** Undo a lost / stolen / decommissioned revocation of the same box. Its own
 *  tag (not a revocation with a "restore" reason) so a signature that locks
 *  a box out can never be replayed to revive one. Signed by the
 *  sensitive-order key. Matches @flagship/protocol installBlob.ts
 *  `TAG_SERVER_UNREVOKE` (`tag|username|serverDomain|issuedAt`). */
object ServerUnrevocation {
    const val CANONICAL_TAG = "flagship/server-unrevoke/v1"
    fun canonicalBytes(username: String, serverDomain: String, issuedAt: Long): ByteArray =
        listOf(CANONICAL_TAG, username, serverDomain, issuedAt.toString())
            .joinToString("|").toByteArray()
}

/** V3 — Service URL-stem rename envelope. Signed by the user's CURRENT
 *  IRK. The internal serviceId is preserved across renames; only the
 *  user-visible newDisplayLabel changes. Mirrors
 *  packages/protocol/src/auth.ts TAG_SERVICE_RENAME. */
object ServiceRenameClaim {
    const val CANONICAL_TAG = "flagship/service-rename/v1"
    fun canonicalBytes(
        username: String,
        serviceId: String,
        newDisplayLabel: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        username,
        serviceId,
        newDisplayLabel.lowercase(),
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

/** #79A — attach an external (custom) domain to a service. Signed by the
 *  user's current IRK. Mirrors @flagship/protocol
 *  canonicalSetCustomDomain (auth.ts TAG_SET_CUSTOM_DOMAIN) and the
 *  iOS / webapp clients byte-for-byte so Live == Mock on the wire. */
object SetCustomDomainClaim {
    const val CANONICAL_TAG = "flagship/custom-domain/v1"
    fun canonicalBytes(
        username: String,
        serviceId: String,
        fqdn: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        username,
        serviceId,
        fqdn.lowercase(),
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

/** C7 — Re-pair initiate envelope. Signed by the NEW IRK. Mirrors
 *  packages/protocol/src/auth.ts TAG_RE_PAIR_INITIATE. */
object RePairInitiateClaim {
    const val CANONICAL_TAG = "flagship/re-pair-initiate/v1"
    fun canonicalBytes(
        username: String,
        newIrkPubHex: String,
        oldIrkPubHex: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        username,
        newIrkPubHex.lowercase(),
        oldIrkPubHex.lowercase(),
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

/** Re-pair COMPLETE envelope. Signed by the NEW IRK — the key the
 *  pending row installs — so `.com` finalizes a rotation only on the
 *  instruction of whoever holds it. Mirrors
 *  packages/protocol/src/recovery.ts TAG_RE_PAIR_COMPLETE.
 *
 *  Identical field shape to the re-pair OBJECT (self-cancel) envelope,
 *  signed by the same key, so the TAG is the only thing separating
 *  "finish this recovery" from "abandon it". Never reuse one signature
 *  as the other. */
object RePairCompleteClaim {
    const val CANONICAL_TAG = "flagship/re-pair-complete/v1"
    fun canonicalBytes(
        username: String,
        newIrkPubHex: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        username,
        newIrkPubHex.lowercase(),
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

/** E4 — Wipe & restart envelope. Signed by the OLD IRK. Mirrors
 *  packages/protocol/src/auth.ts TAG_WIPE_RESTART. */
object WipeRestartClaim {
    const val CANONICAL_TAG = "flagship/wipe-restart/v1"
    fun canonicalBytes(
        username: String,
        oldIrkPubHex: String,
        newIrkPubHex: String,
        newCredentialIdHex: String,
        newWrappedUmkHashHex: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG,
        username,
        oldIrkPubHex.lowercase(),
        newIrkPubHex.lowercase(),
        newCredentialIdHex.lowercase(),
        newWrappedUmkHashHex.lowercase(),
        issuedAt.toString(),
    ).joinToString("|").toByteArray()
}

object PushTokenRegister {
    const val CANONICAL_TAG = "flagship/push-token-register/v2"

    /**
     * Field order must match the Worker's canonicalPushTokenRegister
     * in packages/protocol/src/auth.ts. The `label` field was added
     * pre-launch (no v2 bump needed); it slots between pushX25519Pub
     * and issuedAt on both sides.
     */
    fun canonicalBytes(
        username: String,
        deviceId: String,
        platform: String,
        providerToken: String,
        pushX25519PubHex: String,
        issuedAt: Long,
    ): ByteArray = listOf(
        CANONICAL_TAG, username, deviceId, platform, providerToken, pushX25519PubHex, issuedAt.toString()
    ).joinToString("|").toByteArray()
}

/**
 * Push-token REVOKE canonical bytes — mirror of packages/protocol/src/auth.ts
 * `TAG_PUSH_TOKEN_REVOKE`. Revoke is IRK-signed (SEC): `.com` resolves the
 * token's owner from the stored row, looks up that user's registered IRK pub,
 * and verifies this signature before deleting the device's push tether — a
 * tokenId-knower can no longer silently kill a device's push registration.
 *
 *   flagship/push-token-revoke/v1|<tokenId>|<issuedAt>
 *
 * Byte-identical to the TS + Swift mirrors + the webapp — pinned by
 * PushTokenRevokeCanonicalBytesTest here and
 * packages/protocol/tests/pushTokenRevoke.test.ts.
 */
object PushTokenRevoke {
    const val CANONICAL_TAG = "flagship/push-token-revoke/v1"

    fun canonicalBytes(tokenId: String, issuedAt: Long): ByteArray = listOf(
        CANONICAL_TAG, tokenId, issuedAt.toString()
    ).joinToString("|").toByteArray()
}

object HexUtil {
    fun encode(data: ByteArray): String {
        val sb = StringBuilder(data.size * 2)
        for (b in data) sb.append(String.format("%02x", b.toInt() and 0xff))
        return sb.toString()
    }
    fun decode(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        return try {
            ByteArray(hex.length / 2) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        } catch (e: NumberFormatException) { null }
    }
}

object SerialGen {
    private val rng = java.security.SecureRandom()
    fun random(): String {
        val raw = ByteArray(10).also(rng::nextBytes)
        return "01" + raw.joinToString("") { String.format("%02X", it.toInt() and 0xff) }
    }
}
