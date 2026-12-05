// SEC-REPAIR-001 on the phone: `.com` checks the recovery passkey's signature before it releases
// every recovery record (0.5), and the admin's optional authenticator code on top. What the app says
// when those checks refuse, the once-per-account prompt to set up again a record made before the
// passkey check (it can never be downloaded), and the code prompt the recovery flow asks through.
// Wording matches the webapp and iOS.

package com.flagshipserver.app.core

import android.content.Context
import android.content.SharedPreferences
import com.flagshipserver.app.R
import com.flagshipserver.app.api.ScreensError
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** `.com` refused the passkey part of a recovery; [message] is the sentence to show. */
class PasskeyCheckError(val code: String, message: String) : Exception(message)

object RecoveryPasskeyText {
    const val REQUIRED = "passkey-required"
    const val CHALLENGE = "passkey-challenge"
    const val INVALID = "passkey-invalid"
    const val UNAVAILABLE = "passkey-unavailable"
    /** 409: a record set up before the passkey check; it can never be downloaded. */
    const val SET_UP_AGAIN = "recovery-set-up-again"
    const val TOTP_REQUIRED = "recovery-totp-required"
    const val TOTP_INVALID = "recovery-totp-invalid"
    const val TOTP_UNAVAILABLE = "recovery-totp-unavailable"

    private val CODES = setOf(REQUIRED, CHALLENGE, INVALID, UNAVAILABLE, SET_UP_AGAIN, TOTP_REQUIRED, TOTP_INVALID, TOTP_UNAVAILABLE)

    fun forCode(code: String?): String? = when (code) {
        REQUIRED -> FSStrings.get(R.string.recovery_passkey_required)
        CHALLENGE -> FSStrings.get(R.string.recovery_passkey_challenge)
        INVALID -> FSStrings.get(R.string.recovery_passkey_invalid)
        UNAVAILABLE -> FSStrings.get(R.string.recovery_passkey_unavailable)
        SET_UP_AGAIN -> FSStrings.get(R.string.recovery_set_up_again_refusal)
        TOTP_REQUIRED -> FSStrings.get(R.string.enter_the_6_digit_code_from)
        TOTP_INVALID -> FSStrings.get(R.string.recovery_totp_invalid)
        TOTP_UNAVAILABLE -> FSStrings.get(R.string.recovery_totp_unavailable)
        else -> null
    }

    /** The error the screens show for [code] (one of the constants above). */
    fun error(code: String): PasskeyCheckError = PasskeyCheckError(code, forCode(code) ?: code)

    /** The recovery `code` of a `.com` refusal body (`{error, code}`), when there is one. */
    fun codeOf(t: Throwable): String? {
        if (t is PasskeyCheckError) return t.code
        val body = when (t) {
            is HttpException -> t.body
            is ScreensError.Http -> t.body
            else -> return null
        }
        return runCatching {
            Json.parseToJsonElement(body).jsonObject["code"]?.jsonPrimitive?.content
        }.getOrNull()?.takeIf { it in CODES }
    }

    /** A passkey or code refusal turned into the error the screens show; anything else unchanged. */
    fun translate(t: Throwable): Throwable {
        if (t is PasskeyCheckError) return t
        val code = codeOf(t) ?: return t
        return PasskeyCheckError(code, forCode(code) ?: return t)
    }
}

/**
 * The authenticator code the recovery flow asks for while the admin's code check is on. A host
 * dialog ([com.flagshipserver.app.ui.screens.RecoveryCodePromptHost]) answers; with no host on
 * screen (tests, a background caller) it answers null at once, which the flow reports as "enter the code".
 */
object RecoveryCodePrompt {
    class Ask(val error: String?, internal val answer: kotlinx.coroutines.CompletableDeferred<String?>)

    private val _ask = MutableStateFlow<Ask?>(null)
    val ask: StateFlow<Ask?> = _ask.asStateFlow()

    @Volatile private var hosts = 0

    fun attachHost() { hosts += 1 }
    fun detachHost() {
        hosts = (hosts - 1).coerceAtLeast(0)
        if (hosts == 0) _ask.value?.answer?.complete(null)
    }

    suspend fun code(error: String?): String? {
        if (hosts == 0) return null
        val a = Ask(error, kotlinx.coroutines.CompletableDeferred())
        _ask.value = a
        return try {
            a.answer.await()
        } finally {
            if (_ask.value === a) _ask.value = null
        }
    }

    fun answer(code: String?) {
        _ask.value?.answer?.complete(code)
    }
}

/** What the app says when `.com` refuses a change to the code check (`POST /api/users/<u>/recovery-totp`). */
object RecoveryTotpText {
    fun forCode(code: String?): String? = when (code) {
        "recovery-totp-admin-only" -> FSStrings.get(R.string.recovery_totp_admin_only)
        "invalid-totp-code" -> FSStrings.get(R.string.recovery_totp_invalid)
        "recovery-totp-pending-expired" -> FSStrings.get(R.string.recovery_totp_pending_expired)
        "totp-not-configured" -> FSStrings.get(R.string.recovery_totp_unavailable)
        "recovery-totp-stale", "recovery-totp-secret-mismatch", "strict-requires-hybrid", "stale-request" ->
            FSStrings.get(R.string.recovery_totp_change_failed)
        else -> null
    }

    fun codeOf(t: Throwable): String? {
        val body = (t as? HttpException)?.body ?: return null
        return runCatching { Json.parseToJsonElement(body).jsonObject["code"]?.jsonPrimitive?.content }.getOrNull()
    }
}

/** "Set up cloud recovery again" is offered once per account on this device, for a record set up
 *  before the passkey check (`passkeyMissing`): `.com` will never release it. */
class RecoveryUpdatePromptStore(private val prefs: SharedPreferences) {
    private fun key(username: String) = "asked.${username.lowercase()}"

    fun asked(username: String): Boolean = prefs.getBoolean(key(username), false)

    fun markAsked(username: String) {
        prefs.edit().putBoolean(key(username), true).apply()
    }

    companion object {
        fun fromContext(ctx: Context): RecoveryUpdatePromptStore =
            RecoveryUpdatePromptStore(ctx.getSharedPreferences("flagship.recoveryUpdate", Context.MODE_PRIVATE))

        /** Whether to raise the prompt: a record exists, it predates the passkey check, and this
         *  device hasn't asked for this account. */
        fun shouldAsk(recordExists: Boolean, passkeyMissing: Boolean, asked: Boolean): Boolean =
            recordExists && passkeyMissing && !asked
    }
}

/** Bumped to look at the account's record again (a recovery finished, a test seeded one). */
object RecoveryUpdateOffer {
    private val _checks = MutableStateFlow(0)
    val checks: StateFlow<Int> = _checks.asStateFlow()

    fun recheck() {
        _checks.value += 1
    }
}
