// Kotlin mirror of FlagshipUI/TrustChecker.swift.
//
// Fetches GET /api/maintainer-blessing from `.com` and yields the verdict to
// the TrustCenter. The client runs the full BAKED_PIN ->
// verifyMandateChainFromPin -> authorizedCaKeys(now) check ITSELF (over the
// served chain), at the CALLER's clock, and requires the served CA pubkey to be
// authorized live now.
//
// Failure-class discipline: a NETWORK error is NO verdict — we never brick on
// the absence of a verdict, only on a valid response that fails verification.

package com.flagshipserver.app.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

class TrustChecker(
    private val transport: JsonHttpTransport,
    private val baseUrl: String = Endpoints.controlBaseUrl,
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    @Serializable
    private data class SigJson(val pubkey: String, val sig: String)

    @Serializable
    private data class ApprovalJson(val kind: String, val threshold: Int)

    @Serializable
    private data class ProjectJson(
        val name: String? = null,
        val contact: String? = null,
        val homepage: String? = null,
        val tracks: List<String>? = null,
    )

    @Serializable
    private data class MandateJson(
        val kind: String,
        val version: Int,
        val mandateId: String,
        val track: String,
        val holder: String,
        val issuedAt: String,
        val expiresAt: String,
        val successors: List<String>,
        val approvalRule: ApprovalJson,
        val minSuccessors: Int,
        val maxDurationSeconds: Int,
        val defaultDurationSeconds: Int,
        val project: ProjectJson? = null,
        val signedBy: String,
        val signatures: List<SigJson>,
    )

    @Serializable
    private data class CaEndorsementJson(
        val kind: String,
        val version: Int,
        val endorsementId: String,
        val track: String,
        val caPubkey: String,
        val scope: String,
        val notBefore: String,
        val notAfter: String,
        val issuedAt: String,
        val signedBy: String,
        val signatures: List<SigJson>,
    )

    @Serializable
    private data class BlessingJson(
        val version: Int,
        val pinnedMandateHash: String,
        val caPubkey: String,
        val mandates: List<MandateJson>,
        val caEndorsements: List<CaEndorsementJson>,
        val caLeasePq: kotlinx.serialization.json.JsonElement? = null,
    )

    private fun toMandate(j: MandateJson) = Mandate(
        kind = j.kind, version = j.version, mandateId = j.mandateId, track = j.track,
        holder = j.holder, issuedAt = j.issuedAt, expiresAt = j.expiresAt,
        successors = j.successors,
        approvalRule = MaintainersApprovalRule(j.approvalRule.kind, j.approvalRule.threshold),
        minSuccessors = j.minSuccessors, maxDurationSeconds = j.maxDurationSeconds,
        defaultDurationSeconds = j.defaultDurationSeconds,
        project = j.project?.let { MaintainersProject(it.name, it.contact, it.homepage, it.tracks) },
        signedBy = j.signedBy,
        signatures = j.signatures.map { MaintainersSignature(it.pubkey, it.sig) },
    )

    private fun toEndorsement(j: CaEndorsementJson) = CaEndorsement(
        kind = j.kind, version = j.version, endorsementId = j.endorsementId, track = j.track,
        caPubkey = j.caPubkey, scope = j.scope, notBefore = j.notBefore, notAfter = j.notAfter,
        issuedAt = j.issuedAt, signedBy = j.signedBy,
        signatures = j.signatures.map { MaintainersSignature(it.pubkey, it.sig) },
    )

    sealed interface Outcome {
        data object Trusted : Outcome
        data class Untrusted(val failure: TrustFailure) : Outcome
        data object NoVerdict : Outcome
    }

    private val parser = Json { ignoreUnknownKeys = true }

    /** The CA key `.com`'s CA-signed artifacts verify under (voi.ci attestations), checked from the baked pin
     *  through the served chain at this clock; empty when it can't be fetched or doesn't verify. */
    suspend fun verifiedCaKeys(): List<String> = runCatching {
        val resp = transport.execute("GET", "$baseUrl/api/maintainer-blessing")
        val j = parser.decodeFromString(BlessingJson.serializer(), String(resp.body, Charsets.UTF_8))
        val blessing = MaintainerBlessing(
            pinnedMandateHash = j.pinnedMandateHash,
            caPubkey = j.caPubkey,
            mandates = j.mandates.map(::toMandate),
            caEndorsements = j.caEndorsements.map(::toEndorsement),
            caLeasePq = j.caLeasePq,
        )
        if (MaintainersComTrust.verifyComBlessing(blessing, now())) listOf(blessing.caPubkey.lowercase()) else emptyList()
    }.getOrDefault(emptyList())

    /**
     * What the signed feature rights verify under (FeatureRights.kt): the CA key the full chain authorizes now and the
     * ca-track holder's bindings served beside the leases. Null when the blessing can't be read or doesn't verify.
     */
    suspend fun rightsTrust(): FeatureRights.Trust? = runCatching {
        val resp = transport.execute("GET", "$baseUrl/api/maintainer-blessing")
        val j = parser.decodeFromString(BlessingJson.serializer(), String(resp.body, Charsets.UTF_8))
        val blessing = MaintainerBlessing(
            pinnedMandateHash = j.pinnedMandateHash,
            caPubkey = j.caPubkey,
            mandates = j.mandates.map(::toMandate),
            caEndorsements = j.caEndorsements.map(::toEndorsement),
            caLeasePq = j.caLeasePq,
        )
        if (!MaintainersComTrust.verifyComBlessing(blessing, now())) return@runCatching null
        val bindings = ((j.caLeasePq as? kotlinx.serialization.json.JsonObject)?.get("bindings") as? kotlinx.serialization.json.JsonArray)?.toList().orEmpty()
        FeatureRights.Trust(listOf(blessing.caPubkey.lowercase()), bindings)
    }.getOrNull()

    /** Fetch + verify. Trusted/Untrusted on a VALID response; NoVerdict on a
     *  network/parse failure (caller leaves the center untouched). */
    suspend fun check(): Outcome {
        val blessing: MaintainerBlessing
        try {
            val resp = transport.execute("GET", "$baseUrl/api/maintainer-blessing")
            val j = parser.decodeFromString(BlessingJson.serializer(), String(resp.body, Charsets.UTF_8))
            blessing = MaintainerBlessing(
                pinnedMandateHash = j.pinnedMandateHash,
                caPubkey = j.caPubkey,
                mandates = j.mandates.map(::toMandate),
                caEndorsements = j.caEndorsements.map(::toEndorsement),
                caLeasePq = j.caLeasePq,
            )
        } catch (_: Throwable) {
            return Outcome.NoVerdict // network/parse/non-2xx → no verdict
        }

        return if (MaintainersComTrust.verifyComBlessing(blessing, now())) {
            Outcome.Trusted
        } else {
            Outcome.Untrusted(
                TrustFailure(
                    certClass = TrustCertClass.CONTROL,
                    certHash = TrustException.certHashForCaPubkey(blessing.caPubkey),
                    caPubkey = blessing.caPubkey,
                ),
            )
        }
    }
}
