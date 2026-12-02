package com.flagshipserver.app.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Domain Connect (docs/app-sync-and-failover.md §6a): after the custom domain is
 * ordered, `.com` finds the domain's DNS host and signs a link that host opens;
 * the host signs the owner in and applies Flagship's fixed records itself. No DNS
 * token exists anywhere and this phone never reaches the DNS account.
 *
 * `POST /api/users/<u>/apps/<serviceId>/custom-domain/domain-connect` `{apex}`
 * answers 200 `{provider, applyUrl}`; 404 (`no-order`, `no-domain-connect`,
 * `template-not-supported`) and 503 mean the records are added by hand, which
 * the wizard always shows anyway.
 */
object DomainConnect {
    data class Link(val provider: String, val applyUrl: String)

    /** The one-click link from an answer, or null for any other answer (including a link that isn't plain https). */
    fun parse(status: Int, body: String): Link? {
        if (status != 200) return null
        val o = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
        fun str(k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val provider = str("provider")?.trim()?.takeIf { it.isNotEmpty() && it.length <= 100 } ?: return null
        val url = str("applyUrl") ?: return null
        val uri = runCatching { java.net.URI(url) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true) || uri.host.isNullOrEmpty() || uri.userInfo != null) return null
        return Link(provider, url)
    }
}
