// Shared passphrase-gated cloud-recovery ceremony, factored out of the
// enroll screen (RecoveryScreen) and the restore
// path (LoginViewModel) so the security-critical derive → wrap → sign →
// upload logic lives in ONE place and is unit-tested once.
//
// CANONICAL reference is apps/web/public/recovery/recovery.js — the enroll
// flow mirrors its #enroll branch, the restore flow its #recover branch:
//
//   ENROLL:
//     1. derivePassphraseSecrets(passphrase, username) → prfSalt
//     2. create a passkey with PRF input = prfSalt
//     3. wrap the UMK seed under the PRF-derived secret
//     4. escrow the ACME account key under the same secret (#28; optional)
//     5. IRK-sign + POST the v3 record with the passkey's attestation
//
//   RESTORE:
//     1. derivePassphraseSecrets(passphrase, username) → prfSalt (never leaves the device)
//     2. metadata; the authenticator code when the admin turned the code check on
//     3. `.com`'s challenge, then ONE passkey sheet: PRF(prfSalt) + the challenge's signature
//     4. gated fetch with the assertion (+ code) → {wrappedUmk, …}
//     5. unwrap wrappedUmk → UMK seed; an AES-GCM failure means a wrong passphrase
//
// `.com` keeps nothing derived from the passphrase (owner decision 2026-12-04).
//
// The Argon2id step (~1-2s) is the caller's responsibility to run off the
// main thread; these functions are plain suspend fns that block on the CPU.

package com.flagshipserver.app.keystore

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.RecoveryEnvelopeRequest
import com.flagshipserver.app.core.AcmeAccountKey
import com.flagshipserver.app.core.AdminRootEscrow
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.RecoveryPasskey
import com.flagshipserver.app.core.RecoveryPasskeyText
import com.flagshipserver.app.core.RecoveryRecordChain
import com.flagshipserver.app.core.SignedRecoveryRecord
import com.google.crypto.tink.subtle.Ed25519Sign

object CloudRecoveryEnrollment {
    const val MIN_PASSPHRASE = 8

    /** Thrown for the user-facing validation failures so callers can map
     *  to the approved copy without string-sniffing. */
    class ValidationError(message: String) : Exception(message)

    /** A passkey ceremony seam — production passes [PasskeyRecoveryManager]
     *  bound to an Activity; tests pass a fake. Both create/assert take the
     *  prfSalt as the PRF eval input. */
    interface PasskeyCeremony {
        /** Create a passkey, return (credentialIdHex, prfSecret). */
        suspend fun create(username: String, prfEvalInput: ByteArray): Pair<String, ByteArray>

        /** PRF-assert an existing credentialId, return the prfSecret. */
        suspend fun assert(credentialId: String, prfEvalInput: ByteArray): ByteArray

        /** [create], plus the platform's attestation object (base64url) `.com` reads the
         *  passkey's public key from. A ceremony that has none returns null. */
        suspend fun createWithAttestation(username: String, prfEvalInput: ByteArray): CreatedCredential =
            create(username, prfEvalInput).let { CreatedCredential(it.first, it.second, null) }

        /** One sheet that evaluates the PRF and signs `.com`'s [challenge]: the PRF secret and the
         *  authentication response JSON (null from a ceremony that can't sign one). */
        suspend fun assertForRecovery(credentialId: String, prfEvalInput: ByteArray, challenge: String): Pair<ByteArray, String?> =
            assert(credentialId, prfEvalInput) to null
    }

    data class CreatedCredential(val credentialId: String, val prfSecret: ByteArray, val attestationObject: String?)

    /** A code `.com` refused is asked for again this many times (same passkey answer each time). */
    const val MAX_CODE_RETRIES = 3

    /** Result of a successful enroll — surfaced so callers can mirror the
     *  webapp's local Block Store save (Android keeps a Block Store copy). */
    data class EnrollResult(
        val credentialId: String,
        val wrappedUmk: String,
        /** The record went up with the passkey's attestation, so `.com` checks the passkey. */
        val passkeyChecked: Boolean = false,
        /** An admin key was given and the record holds it (false: given but not backed up). */
        val adminRootEscrowed: Boolean = false,
    )

    /**
     * Validate the passphrase pair, derive the secrets, run the passkey
     * ceremony with PRF input = prfSalt, wrap the UMK + escrow the ACME
     * key, then IRK-sign and upload with the gate hashes.
     *
     * @throws ValidationError when the passphrase is too short / mismatched.
     */
    suspend fun enroll(
        server: FlagshipServerClient,
        passkeys: PasskeyCeremony,
        irk: Ed25519Sign,
        /** The account key's public half, hex: the record names its signer. */
        irkPubHex: String,
        username: String,
        umkSeed: ByteArray,
        passphrase: String,
        passphraseConfirm: String,
        acmeScalar: ByteArray?,
        now: Long,
        /** Slice D (D-3) — the admin master root seed to escrow alongside the
         *  UMK, or null on a legacy account with no admin root. */
        adminRootSeed: ByteArray? = null,
    ): EnrollResult {
        if (passphrase.length < MIN_PASSPHRASE) {
            throw ValidationError(FSStrings.get(R.string.passphrase_must_be_at_least_characters, MIN_PASSPHRASE))
        }
        if (passphrase != passphraseConfirm) {
            throw ValidationError("Passphrases don't match.")
        }

        val secrets = RecoveryDerivation.derivePassphraseSecrets(passphrase, username)
        // PRF input = prfSalt, exactly like recovery.js's createPasskey.
        val created = passkeys.createWithAttestation(username, secrets.prfSalt)
        val credentialId = created.credentialId
        val prfSecret = created.prfSecret
        val wrappedUmk = Recovery.wrap(umkSeed = umkSeed, prfSecret = prfSecret)

        // #28 — escrow the ACME account key under the same PRF secret (own
        // HKDF salt). Non-fatal: a failure here never blocks the UMK escrow.
        val wrappedAcme: String? = acmeScalar?.let { scalar ->
            try {
                AcmeAccountKey.wrapForEscrow(scalar, prfSecret)
            } catch (_: Throwable) {
                null
            }
        }

        // Slice D (D-3) — escrow the admin master root under the same PRF secret
        // (own HKDF salt). Non-fatal: a failure never blocks the UMK escrow.
        val wrappedAdminRoot: String? = adminRootSeed?.let { seed ->
            try {
                AdminRootEscrow.wrapForEscrow(seed, prfSecret)
            } catch (_: Throwable) {
                null
            }
        }

        // N03 — sign the COMPLETE record: every ciphertext digest, the versions and policy, the record's generation and the digest of the record it
        // replaces. An escrow not re-sent is keep:<held digest> (or none), never silently inherited.
        postRecord(
            server, irk, irkPubHex, username, credentialId, wrappedUmk, wrappedAdminRoot, wrappedAcme, now,
            passkeyAttestationObject = created.attestationObject,
        )
        return EnrollResult(credentialId = credentialId, wrappedUmk = wrappedUmk, passkeyChecked = created.attestationObject != null,
            adminRootEscrowed = wrappedAdminRoot != null)
    }

    /** Recovered material from a gated restore: the UMK seed + the optional
     *  escrowed ACME scalar (null when the account never escrowed one). */
    data class RestoreResult(
        val umkSeed: ByteArray,
        val acmeScalar: ByteArray?,
        /** Slice D (D-3) — the recovered admin master root seed, or null when
         *  the account never escrowed one. The caller re-establishes admin via
         *  Keystore.importAdminRoot. */
        val adminRootSeed: ByteArray? = null,
        /** `.com` held the admin-root escrow back: this passkey's wrap key for it, kept for the release after the wait
         *  (docs/account-key-rotation.md "Lost the device that held the admin key"), and the digest the record names. */
        val adminRootWrapKey: ByteArray? = null,
        val adminRootDigestHex: String? = null,
        /** `.com`'s attestation that this restore cleared the passkey
         *  gate. The caller carries it into a follow-on re-pair, which
         *  `.com` refuses without a credential. Null on a deployment
         *  that mints none (the re-pair then fails closed). */
        val recoveryProofToken: String? = null,
        /** True when the record came from a v1 row whose escrow extras carry no signature. */
        val recordWasLegacy: Boolean = false,
        /** The record holds an admin key (whether or not it unwrapped into [adminRootSeed]). */
        val adminRootEscrowed: Boolean = false,
    )

    /**
     * The gated restore: derive the PRF salt, fetch with the recovery passkey's assertion (and the
     * authenticator code when the admin turned the code check on), check every ciphertext against
     * the signed record, then unwrap the UMK (+ escrows). A wrong passphrase selects another PRF
     * salt, so it shows up here as an AES-GCM failure on the device, never at `.com`.
     *
     * @throws ValidationError on a too-short or wrong passphrase.
     */
    suspend fun restore(
        server: FlagshipServerClient,
        passkeys: PasskeyCeremony,
        username: String,
        passphrase: String,
        now: Long,
        /** Where the authenticator code comes from while the admin's code check is on: called with the
         *  sentence for a code `.com` just refused (null on the first ask); null back = the owner cancelled. */
        codes: suspend (error: String?) -> String? = { com.flagshipserver.app.core.RecoveryCodePrompt.code(it) },
    ): RestoreResult {
        if (passphrase.length < MIN_PASSPHRASE) {
            throw ValidationError(FSStrings.get(R.string.passphrase_must_be_at_least_characters, MIN_PASSPHRASE))
        }
        val secrets = RecoveryDerivation.derivePassphraseSecrets(passphrase, username)

        val (fetched, prfSecret) = gatedFetch(server, passkeys, username, secrets.prfSalt, now, codes)

        // N03 — a signed record names the digest of every ciphertext it covers. Refuse before any
        // unwrap if `.com` returned a different one (swapped, dropped or added). A legacy record has
        // no such signature; it is recovered but reported as carrying unsigned extras.
        fetched.signed?.let { signed ->
            val bad = signed.claim.ciphertextMismatch(fetched.wrappedUmk, fetched.wrappedAdminRoot, fetched.wrappedAcmeAccountKey, fetched.adminRootHeldBack)
            if (bad != null) {
                throw ValidationError("The stored recovery record does not match its signed digest ($bad); refusing to unwrap it.")
            }
        }

        val umkSeed = unwrapOrWrongPassphrase(fetched.wrappedUmk, prfSecret)
        // …and the signature itself, now that the recovered key can verify it.
        fetched.signed?.let { signed ->
            if (!recoveredKeySigned(umkSeed, signed)) {
                throw ValidationError(FSStrings.get(R.string.the_stored_recovery_record_was_not))
            }
        }
        // #28 — recover the escrowed ACME account key under the same PRF
        // secret if present. Non-fatal: a failure here is recoverable via a
        // surviving admin device, so swallow it (caller imports if non-null).
        val acmeScalar: ByteArray? = fetched.wrappedAcmeAccountKey?.let { wrapped ->
            try {
                AcmeAccountKey.unwrapFromEscrow(wrapped, prfSecret)
            } catch (_: Throwable) {
                null
            }
        }
        // Slice D (D-3) — recover the escrowed admin master root under the same
        // PRF secret if present. Non-fatal (a surviving admin device can
        // re-establish); the caller imports it via Keystore.importAdminRoot.
        val adminRootSeed: ByteArray? = fetched.wrappedAdminRoot?.let { wrapped ->
            try {
                AdminRootEscrow.unwrapFromEscrow(wrapped, prfSecret)
            } catch (_: Throwable) {
                null
            }
        }
        return RestoreResult(
            umkSeed = umkSeed,
            acmeScalar = acmeScalar,
            adminRootSeed = adminRootSeed,
            adminRootWrapKey = if (fetched.adminRootHeldBack) AdminRootEscrow.wrapKey(prfSecret) else null,
            adminRootDigestHex = fetched.signed?.claim?.adminRoot?.digestHex,
            recoveryProofToken = fetched.recoveryProof?.token,
            recordWasLegacy = fetched.signed == null,
            adminRootEscrowed = fetched.wrappedAdminRoot != null,
        )
    }

    /** The UMK under the asserted PRF secret. The passphrase picked the PRF salt, so an AES-GCM tag
     *  failure here means the passphrase was wrong. */
    private fun unwrapOrWrongPassphrase(wrappedUmk: String, prfSecret: ByteArray): ByteArray = try {
        Recovery.unwrap(wrappedUmkBase64 = wrappedUmk, prfSecret = prfSecret)
    } catch (_: javax.crypto.AEADBadTagException) {
        throw ValidationError(FSStrings.get(R.string.that_passphrase_didnt_match))
    }

    /**
     * SEC-REPAIR-001 for every record: the metadata (a record set up before the passkey check is
     * refused here: it must be set up again), the authenticator code when the admin's code check is
     * on (asked before the passkey sheet), `.com`'s challenge, ONE passkey sheet that evaluates the
     * PRF and signs the challenge, then the fetch carrying that assertion. A code `.com` refuses is
     * asked for again with the same assertion: `.com` checks the code before it spends the challenge.
     * Returns the fetched record and the PRF secret.
     */
    private suspend fun gatedFetch(
        server: FlagshipServerClient,
        passkeys: PasskeyCeremony,
        username: String,
        prfSalt: ByteArray,
        now: Long,
        codes: suspend (String?) -> String?,
    ): Pair<com.flagshipserver.app.api.GatedRecoveryEnvelope, ByteArray> {
        // A state this session already read (Home's check) saves a second GET; the credential check below
        // still catches a record that changed since.
        val known = com.flagshipserver.app.core.RecoveryStatusCache.known(username)
        try {
            val meta = known ?: server.recoveryRecordState(username)
                ?: throw ValidationError(FSStrings.get(R.string.we_couldnt_find_a_recovery_passkey))
            if (meta.passkeyMissing) throw RecoveryPasskeyText.error(RecoveryPasskeyText.SET_UP_AGAIN)
            var code: String? = if (meta.totpRequired) askCode(codes, null) else null
            val challenge = server.recoveryChallenge(username)?.challenge
                ?: throw RecoveryPasskeyText.error(RecoveryPasskeyText.UNAVAILABLE)
            val (prf, responseJson) = passkeys.assertForRecovery(meta.credentialId, prfSalt, challenge)
            // `.com` releases nothing without the assertion; a ceremony that can't sign one can't recover.
            val passkeyField = RecoveryPasskey.fetchPasskeyField(challenge, responseJson ?: throw RecoveryPasskeyText.error(RecoveryPasskeyText.REQUIRED))
            var retries = 0
            while (true) {
                val fetched = try {
                    server.fetchRecovery(username, now, passkeyField, code)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    val c = RecoveryPasskeyText.codeOf(t)
                    if ((c == RecoveryPasskeyText.TOTP_REQUIRED || c == RecoveryPasskeyText.TOTP_INVALID) && retries < MAX_CODE_RETRIES) {
                        retries += 1
                        code = askCode(codes, RecoveryPasskeyText.forCode(c))
                        continue
                    }
                    throw t
                }
                if (!fetched.credentialId.equals(meta.credentialId, ignoreCase = true)) {
                    com.flagshipserver.app.core.RecoveryStatusCache.invalidate(username)
                    throw ValidationError(FSStrings.get(R.string.the_recovery_record_changed_while_it))
                }
                return fetched to prf
            }
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            // A refused passkey or code, or a rate limit, says nothing about the record; anything else may be a stale read.
            val status = (t as? com.flagshipserver.app.core.HttpException)?.status
            if (known != null && status != 403 && status != 429) com.flagshipserver.app.core.RecoveryStatusCache.invalidate(username)
            throw RecoveryPasskeyText.translate(t)
        }
    }

    /** Six digits from [codes], or the "enter the code" refusal when the owner gave none. */
    private suspend fun askCode(codes: suspend (String?) -> String?, error: String?): String {
        val typed = codes(error)?.filterNot { it.isWhitespace() }
        if (typed == null || !Regex("^[0-9]{6}$").matches(typed)) throw RecoveryPasskeyText.error(RecoveryPasskeyText.TOTP_REQUIRED)
        return typed
    }

    /** Does a key derived from the recovered UMK verify the owner's signed record? It was signed by
     *  the key in force when it was written, by whichever client wrote it (IrkLineage: every
     *  client's derivation, any version). */
    internal fun recoveredKeySigned(umkSeed: ByteArray, signed: SignedRecoveryRecord): Boolean {
        val key = IrkLineage.findRegistered(umkSeed, signed.claim.irkPubHex) ?: return false
        val pub = Ed25519Sign.KeyPair.newKeyPairFromSeed(key.seed).publicKey
        return signed.claim.verify(signed.signatureHex, pub)
    }

    private suspend fun postRecord(
        server: FlagshipServerClient,
        irk: Ed25519Sign,
        irkPubHex: String,
        username: String,
        credentialId: String,
        wrappedUmk: String,
        wrappedAdminRoot: String?,
        wrappedAcme: String?,
        now: Long,
        passkeyAttestationObject: String? = null,
    ) {
        val current = server.recoveryRecordState(username)
        val claim = RecoveryRecordChain.next(
            username = username,
            irkPubHex = irkPubHex,
            adminRootPubHex = server.pinnedAdminRoot(username),
            current = current,
            credentialIdHex = credentialId,
            wrappedUmk = wrappedUmk,
            wrappedAdminRoot = wrappedAdminRoot,
            wrappedAcmeAccountKey = wrappedAcme,
            issuedAt = now,
        )
        server.registerRecoveryEnvelope(
            RecoveryEnvelopeRequest(
                claim = claim,
                signature = HexUtil.encode(irk.sign(claim.canonicalBytes())),
                adminSignature = if (Keystore.isAdminDevice()) HexUtil.encode(Keystore.adminSigningKey().sign(claim.canonicalBytes())) else null,
                wrappedUmk = wrappedUmk,
                wrappedAdminRoot = wrappedAdminRoot,
                wrappedAcmeAccountKey = wrappedAcme,
                passkeyAttestationObject = passkeyAttestationObject,
            ),
        )
    }

    /**
     * Slice D (D-3) post-rotation re-escrow: re-wrap the ROTATED admin master
     * root under the EXISTING recovery credential so a later credential
     * recovery restores the NEW root, not the dead pre-rotation one. No new
     * passkey is created — the wrap key is the same PRF secret, reached the
     * same way as restore: passphrase → gated fetch → PRF assert. The fetched
     * wrappedUmk / wrappedAcmeAccountKey are passed through UNCHANGED and the
     * envelope is re-posted under the SAME credentialId, so the Worker
     * replaces the record in place.
     *
     * The fetched wrappedUmk MUST unwrap under the asserted PRF secret before
     * we post — that proves we hold the right wrap key and can't brick the
     * escrow by overwriting it with a blob wrapped under a different secret.
     *
     * @throws ValidationError on a too-short/wrong passphrase; rethrows any
     *   wrap/unwrap failure WITHOUT posting (the stored record is never
     *   touched on any failure path).
     */
    suspend fun reEscrowAdminRoot(
        server: FlagshipServerClient,
        passkeys: PasskeyCeremony,
        irk: Ed25519Sign,
        irkPubHex: String,
        username: String,
        passphrase: String,
        newAdminRootSeed: ByteArray,
        now: Long,
        /** Where the authenticator code comes from while the admin's code check is on: called with the
         *  sentence for a code `.com` just refused (null on the first ask); null back = the owner cancelled. */
        codes: suspend (error: String?) -> String? = { com.flagshipserver.app.core.RecoveryCodePrompt.code(it) },
    ) {
        if (passphrase.length < MIN_PASSPHRASE) {
            throw ValidationError(FSStrings.get(R.string.passphrase_must_be_at_least_characters, MIN_PASSPHRASE))
        }
        val secrets = RecoveryDerivation.derivePassphraseSecrets(passphrase, username)

        val (fetched, prfSecret) = gatedFetch(server, passkeys, username, secrets.prfSalt, now, codes)

        // Sanity gate BEFORE overwriting the stored record: the fetched UMK blob must unwrap under
        // this PRF secret (the EXISTING credential, asserted above; a wrong passphrase aborts here).
        unwrapOrWrongPassphrase(fetched.wrappedUmk, prfSecret)

        val wrappedAdminRoot = AdminRootEscrow.wrapForEscrow(newAdminRootSeed, prfSecret)

        // N03 — chain a new signed record onto the stored one: the UMK is passed through
        // unchanged, the ACME escrow is keep:<digest>, the admin root is replace:<digest>.
        postRecord(
            server, irk, irkPubHex, username, fetched.credentialId, fetched.wrappedUmk, wrappedAdminRoot, null, now,
        )
    }
}
