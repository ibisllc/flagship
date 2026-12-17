package com.flagshipserver.app.desk

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.flagshipserver.app.core.Endpoints
import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.pq.DeskOrders
import com.flagshipserver.app.core.pq.PqHybrid
import com.google.crypto.tink.subtle.Ed25519Sign
import java.security.SecureRandom

/**
 * This phone's place on a helpdesk, encrypted at rest: its own random keys (never the account's), and whether it is
 * on shift. [forget] drops the keys, so a phone added again is a new desk.
 */
class DeskPhoneStore(private val prefs: SharedPreferences, private val random: SecureRandom = SecureRandom()) : DeskCounter {
    constructor(context: Context) : this(
        EncryptedSharedPreferences.create(
            context.applicationContext, "flagship.desk",
            MasterKey.Builder(context.applicationContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        ),
    )

    private fun hex(n: Int) = HexUtil.encode(ByteArray(n).also(random::nextBytes))

    private fun stored(key: String, bytes: Int): String =
        prefs.getString(key, null) ?: hex(bytes).also { prefs.edit().putString(key, it).commit() }

    private val signSeed get() = HexUtil.decode(stored("sign", 32))!!
    private val kemSeed get() = HexUtil.decode(stored("kem", 32))!!
    val desk: String get() = stored("desk", 8)
    /** The desk id if this phone has one, without making one. */
    val deskIfAny: String? get() = prefs.getString("desk", null)
    val deskPub: String get() = HexUtil.encode(Ed25519Sign.KeyPair.newKeyPairFromSeed(signSeed).publicKey)
    val kemPub: String get() = HexUtil.encode(PqHybrid.hybridSealKeygen(kemSeed).publicKey)
    val joinCode: String get() = DeskOrders.joinCode(deskPub, kemPub)

    fun sign(bytes: ByteArray): String = HexUtil.encode(Ed25519Sign(signSeed).sign(bytes))

    /** The helpdesk this phone asked to join: org id and account. */
    val asked: Pair<String, String>? get() {
        val org = prefs.getString("org", null) ?: return null
        return org to (prefs.getString("account", null) ?: return null)
    }

    fun ask(orgId: String, account: String) {
        prefs.edit().putString("org", orgId).putString("account", account).commit()
    }

    fun joined(repId: String, name: String) {
        prefs.edit().putString("rep", repId).putString("name", name).commit()
    }

    val profile: DeskProfile? get() {
        val (org, account) = asked ?: return null
        val rep = prefs.getString("rep", null) ?: return null
        return DeskProfile(account, org, desk, rep, prefs.getString("name", null).orEmpty(), signSeed, kemSeed)
    }

    var onShiftSince: Long?
        get() = prefs.getLong("since", 0).takeIf { it > 0 }
        set(value) { prefs.edit().putLong("since", value ?: 0).commit() }

    override fun next(): Long {
        val n = prefs.getLong("counter", 0) + 1
        prefs.edit().putLong("counter", n).commit()
        return n
    }

    fun forget() {
        prefs.edit().clear().commit()
    }
}

/**
 * What the admin's screen shows as a code: `https://<control>/desk-join#o=<orgId>&a=<account>`, which the app's scanner
 * and the phone's camera both open. It names the helpdesk and grants nothing.
 */
object DeskInviteCode {
    private val FRAGMENT = Regex("^o=([0-9a-f]{32})&a=([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9]))$")
    private val prefix get() = "${Endpoints.controlBaseUrl}/desk-join#"

    fun make(orgId: String, account: String) = "${prefix}o=$orgId&a=$account"

    fun parse(text: String): Pair<String, String>? {
        val link = text.trim()
        if (!link.startsWith(prefix)) return null
        return FRAGMENT.matchEntire(link.removePrefix(prefix))?.let { it.groupValues[1] to it.groupValues[2] }
    }
}
