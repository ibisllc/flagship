// Production WebAuthnProvider — adapts the real PasskeyRecoveryManager
// (CredentialManager + PRF) to the register()/prfAssert() seam that the
// Wipe & restart and Login-takeover ceremonies consume.
//
// WHY THIS EXISTS: WipeRestartViewModel and LoginViewModel default their
// `webAuthn` to MockWebAuthnProvider. The Recovery + Secure-account flows
// already drive the REAL PasskeyRecoveryManager directly, but those two
// ceremonies (Wipe and credentialed login-takeover) were left on the Mock
// at their production call sites — so the atomic UMK+IRK+recovery-passkey
// rotation minted a FAKE credential and sealed cloud recovery under a
// passkey that doesn't exist (unrecoverable after a wipe), and "credentialed"
// takeover login wasn't actually credentialed. This adapter lets those
// production call sites inject the same real provider Recovery uses, while
// the Mock stays the default for previews + unit tests.
//
// SEAM BRIDGE: the interface splits register(prfSalt) (mint → return credentialId)
// from prfAssertWithSalt(credentialId, prfSalt) (re-derive the secret), but
// PasskeyRecoveryManager.createPasskey() does BOTH in one ceremony (it
// harvests the PRF secret immediately on create). To avoid a second
// biometric prompt during Wipe, register() stashes the harvested secret
// keyed by credentialId; the paired prfAssertWithSalt() returns it. One
// for a credential we didn't just mint (the login-takeover path, asserting
// against an existing cloud credential) falls through to a real assertion.
//
// MIRRORS: apps/mobile/ios/Sources/FlagshipUI/Components/PlatformWebAuthnProvider.swift.

package com.flagshipserver.app.keystore

import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.R
import android.app.Activity

class PlatformWebAuthnProvider(
    /** Foreground activity to host the CredentialManager UI. Supplied
     *  lazily so the provider can be constructed before the Activity is
     *  resolved (and so a backgrounded host fails closed rather than
     *  crashing). */
    private val activity: () -> Activity?,
    /** The relying-party username embedded in a freshly-minted passkey.
     *  Defaults to the iOS placeholder when no account handle is known. */
    private val username: () -> String? = { null },
    private val manager: PasskeyRecoveryManager,
) : WebAuthnProvider {

    /** PRF secret harvested by [register]'s create ceremony, keyed by the
     *  new credentialId so the immediately-following [prfAssert] reuses it
     *  instead of prompting the user a second time. */
    private val freshSecrets = HashMap<String, ByteArray>()
    private val attestations = HashMap<String, String>()

    override suspend fun register(prfSalt: ByteArray): String {
        val act = activity()
            ?: throw IllegalStateException(FSStrings.get(R.string.open_this_screen_from_the_foreground))
        val created = manager.createPasskey(act, username() ?: "you", prfSalt)
        freshSecrets[created.credentialId] = created.prfSecret
        created.attestationObject?.let { attestations[created.credentialId] = it }
        return created.credentialId
    }

    override suspend fun prfAssertWithSalt(credentialId: String, prfSalt: ByteArray): ByteArray {
        // Reuse the secret captured during register() for this credential (Wipe path: created
        // with the same salt a moment ago) so we don't re-prompt; otherwise assert for real
        // (login-takeover against an existing cloud credential).
        freshSecrets.remove(credentialId)?.let { return it }
        val act = activity()
            ?: throw IllegalStateException(FSStrings.get(R.string.open_this_screen_from_the_foreground))
        return manager.assertPrf(act, credentialId, prfSalt)
    }

    override suspend fun prfAssertWithChallenge(credentialId: String, prfSalt: ByteArray, challenge: String): Pair<ByteArray, String?> {
        val act = activity()
            ?: throw IllegalStateException(FSStrings.get(R.string.open_this_screen_from_the_foreground))
        val a = manager.assertWithChallenge(act, credentialId, prfSalt, challenge)
        return a.prfSecret to a.responseJson
    }

    override fun attestationFor(credentialId: String): String? = attestations[credentialId]
}
