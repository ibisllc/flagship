package com.flagshipserver.app.core.pq

import kotlinx.serialization.json.JsonObject
import java.security.MessageDigest

/**
 * Kotlin twin of packages/protocol/src/orgPage.ts and orgPageContent.ts: the two signed records of a company's
 * voi.ci page. The index (settings, the key callers seal to) takes an org admin; the content an admin or the page
 * editor. Pinned by packages/protocol/test-vectors/desk-device.
 */
object OrgPage {
    const val TAG_PAGE = "flagship/org-page/v1"
    const val TAG_CONTENT = "flagship/org-page-content/v1"
    const val CONTENT_MAX_BYTES = 256 * 1024
    const val PAGE_REF = "voici.page"

    fun sha256Hex(b: ByteArray): String = PqHex.encode(MessageDigest.getInstance("SHA-256").digest(b))
    fun jsonBytes(o: JsonObject): ByteArray = AuthState.canonicalJson(o).toByteArray(Charsets.UTF_8)

    fun canonicalPage(orgId: String, account: String, version: Long, settings: JsonObject, oarVersion: Long, issuedAt: Long): ByteArray =
        listOf(TAG_PAGE, orgId, account, version, sha256Hex(jsonBytes(settings)), oarVersion, issuedAt).joinToString("|").toByteArray(Charsets.UTF_8)

    fun canonicalContent(orgId: String, version: Long, contentSha256: String, oarVersion: Long, issuedAt: Long): ByteArray =
        listOf(TAG_CONTENT, orgId, version, contentSha256, oarVersion, issuedAt).joinToString("|").toByteArray(Charsets.UTF_8)
}
