package com.flagshipserver.app.keystore

import android.content.Context
import com.flagshipserver.app.core.pq.PqHex
import java.security.SecureRandom

/**
 * The secret half of a company page's inbox key (the key callers seal their notes to): 32 random bytes made by the
 * admin phone that first publishes the page, wrapped like the other PQ seeds. Only the public half is published.
 */
class DeskInboxKeys(
    private val persistence: PqKeyStore.Persistence,
    private val wrapper: PqSeedWrapper,
    private val rng: SecureRandom = SecureRandom(),
) {
    constructor(context: Context) : this(DeskInboxPrefs(context), SessionKekPqSeedWrapper(KeystorePqSeedWrapper()))

    private fun slot(orgId: String) = "desk-inbox.$orgId"

    /** The stored seed, or a new one saved before it is returned. The caller wipes it. */
    fun seed(orgId: String): ByteArray {
        persistence.load(slot(orgId))?.let { return wrapper.unwrap(PqHex.decode(it)!!) }
        val seed = ByteArray(32).also(rng::nextBytes)
        persistence.save(slot(orgId), PqHex.encode(wrapper.wrap(seed)))
        return seed
    }
}

private class DeskInboxPrefs(context: Context) : PqKeyStore.Persistence {
    private val prefs = context.getSharedPreferences("flagship.deskinbox.v1", Context.MODE_PRIVATE)
    override fun load(key: String): String? = prefs.getString(key, null)
    override fun save(key: String, value: String) { prefs.edit().putString(key, value).apply() }
    override fun remove(key: String) { prefs.edit().remove(key).apply() }
    override fun keys(): Set<String> = prefs.all.keys
}
