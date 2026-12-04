package com.flagshipserver.app.keystore

import android.content.Context
import com.flagshipserver.app.api.PqSignatureWire
import com.flagshipserver.app.core.BoxKeyPins
import com.flagshipserver.app.core.pq.PqChannelInterceptor
import com.flagshipserver.app.core.pq.PqHex
import com.flagshipserver.app.core.pq.PqSession
import com.flagshipserver.app.core.pq.PqTrust
import com.flagshipserver.app.core.pq.QuantumSafety
import com.google.crypto.tink.subtle.Ed25519Sign

/**
 * Architecture v2 milestone 4 on Android (the port of iOS's QuantumSafetyService): which servers
 * this phone holds as strict, the PQ tunnel to them, and the hybrid signature strict servers need
 * on sensitive orders (docs/architecture-v2/pq-suites.md §13).
 */
object QuantumSafetyService {
    @Volatile var store: QuantumSafety.Store? = null
    @Volatile var pqKeys: PqKeyStore? = null
    @Volatile var pins: BoxKeyPins? = null

    fun attach(context: Context, keys: PqKeyStore, boxPins: BoxKeyPins) {
        val prefs = context.getSharedPreferences("flagship.assurance.v1", Context.MODE_PRIVATE)
        store = QuantumSafety.Store(object : QuantumSafety.Persistence {
            override fun load(key: String) = prefs.getString(key, null)
            override fun save(key: String, value: String) { prefs.edit().putString(key, value).apply() }
            override fun keys(): Set<String> = prefs.all.keys
            override fun remove(key: String) { prefs.edit().remove(key).apply() }
        }) { Keystore.activeProfile() }
        pqKeys = keys
        pins = boxPins
    }

    /** Installs the tunnel for the signed-in account (null uninstalls it). */
    fun activate(username: String?, deviceId: String?) {
        val t = PqChannelInterceptor.shared
        t.reset()
        val user = username?.lowercase()
        val dev = deviceId?.lowercase()
        if (user.isNullOrEmpty() || dev.isNullOrEmpty()) {
            t.isStrict = { false }; t.responder = { null }; t.identity = { null }
            return
        }
        t.isStrict = { host -> store?.replayed(user, com.flagshipserver.app.core.pq.AssurancePolicy.Scope("installation", host))?.strict == true }
        t.responder = { host -> pins?.verifiedBoxPqBinding(user, host) }
        t.identity = { deviceIdentity(user, dev) }
    }

    fun forget(username: String?) {
        username?.let { store?.forget(it) }
        activate(null, null)
    }

    /** True when any server of the account is strict: always, from genesis (0.5 PQ gate B-1). */
    @Suppress("UNUSED_PARAMETER")
    fun anyStrict(username: String): Boolean = true

    /** Whether the server's installation is strict: always, from genesis (B-1); an installation scope is never a connector's. */
    fun isStrict(username: String, serverDomain: String): Boolean =
        com.flagshipserver.app.core.pq.AssurancePolicy.genesisStrict(com.flagshipserver.app.core.pq.AssurancePolicy.Scope("installation", serverDomain.lowercase()))

    /**
     * Boot unlock v2: the account key's (IRK) hybrid half on this phone as the coordinator's owner
     * signer, whatever the policy; null when this phone holds no ML-DSA key for it.
     */
    fun ownerPqSigner(username: String, irk: com.flagshipserver.app.core.IrkMaterial): com.flagshipserver.app.core.SecretRequestCoordinator.OwnerPqSigner? {
        val keys = pqKeys ?: return null
        // The derived half (§25), or a pre-0.5 key this phone bound; null when another device's old key is bound.
        val entry = runCatching { keys.adoptAccountIrk(username.lowercase(), irk.pubHex, irk.seed, System.currentTimeMillis()) }.getOrNull()
            ?: return null
        if (entry.ed25519PubHex != irk.pubHex.lowercase()) return null
        val pub = PqHex.decode(entry.ed25519PubHex + entry.mldsaPubHex) ?: return null
        return com.flagshipserver.app.core.SecretRequestCoordinator.OwnerPqSigner(pub) { purpose, payload ->
            keys.sign(entry, purpose, payload) { m -> irk.signer.sign(m) }
        }
    }

    /** This phone's device binding and hybrid signer, from keys the unlocked session holds. */
    fun deviceIdentity(user: String, deviceId: String): PqChannelInterceptor.Identity? {
        if (!SessionIrkAccess.isSessionUnlocked() || !Keystore.hasUmkSeed()) return null
        val keys = pqKeys ?: return null
        val entry = keys.entry("device", deviceId) ?: return null
        val umk = Keystore.currentUmkSeed()
        val signer = Keystore.accountDeviceSigner(umk, user, deviceId)
        val pub = PqHex.encode(Keystore.accountDevicePublicKey(umk, user, deviceId))
        if (entry.ed25519PubHex != pub) return null
        val sign = PqSession.Signer { purpose, payload -> keys.sign(entry, purpose, payload) { m -> signer.sign(m) } }
        val st = PqTrust.Statement("device", deviceId, pub, entry.mldsaPubHex, System.currentTimeMillis())
        val b = runCatching {
            PqTrust.verifyPqKeyBinding(PqTrust.signPqKeyBinding(st) { m -> sign.sign(PqTrust.TAG_PQ_KEY_BINDING, m) },
                PqTrust.Expectation("device", deviceId, pub, now = st.issuedAt))
        }.getOrNull() ?: return null
        return PqChannelInterceptor.Identity(b, sign)
    }

    /**
     * The hybrid signature over an order's canonical bytes by [key] (the admin root) and its
     * ML-DSA key on this phone, while any server is strict; null otherwise.
     */
    fun pqSignature(username: String, role: String, canonical: ByteArray, key: Ed25519Sign, keyPubHex: String, subjectId: String = username.lowercase()): PqSignatureWire? {
        if (!anyStrict(username)) return null
        val keys = pqKeys ?: return null
        val entry = keys.entry(role, subjectId) ?: return null
        if (entry.ed25519PubHex != keyPubHex.lowercase()) return null
        val purpose = PqTrust.messagePurpose(canonical)
        val sig = runCatching { keys.sign(entry, purpose, canonical) { m -> key.sign(m) } }.getOrNull() ?: return null
        return PqSignatureWire(PqTrust.SUITE_HYBRID, PqHex.encode(sig))
    }

    /**
     * The hybrid half of a sensitive order deposited through `.com` (decommission, migration, an
     * account's self-delete), by [key]: the admin root when this phone holds it, this phone's device key
     * when it is an admin by grant (its `device` ML-DSA key), else the account key. A `.com` deposit
     * reaches a strict box no quantum-safe way, so it needs this (pq-suites.md §21.1).
     */
    fun orderPqSignature(username: String, canonical: ByteArray, key: Ed25519Sign, keyPubHex: String? = null): PqSignatureWire? {
        if (!anyStrict(username)) return null
        val root = runCatching { Keystore.adminRootPubHex() }.getOrNull()
        val signer = keyPubHex?.lowercase()
        // [keyPubHex] names the key [key] is; without it, the admin root when this phone holds it, else the account key.
        if (root != null && (signer == root.lowercase() || (signer == null && runCatching { Keystore.hasAdminRoot() }.getOrDefault(false)))) {
            return pqSignature(username, "admin-root", canonical, key, root)
        }
        val grant = runCatching { Keystore.adminGrantDeviceKey() }.getOrNull()
        val grantDevice = runCatching { Keystore.adminGrantDeviceId() }.getOrNull()
        if (grant != null && grantDevice != null && signer == grant.pubHex.lowercase()) {
            return pqSignature(username, "device", canonical, key, grant.pubHex, subjectId = grantDevice)
        }
        val irk = runCatching { Keystore.irkPubHexIfKnown() }.getOrNull() ?: return null
        if (signer != null && signer != irk.lowercase()) return null
        return pqSignature(username, "account-irk", canonical, key, irk)
    }

    /**
     * The hybrid signer of a root this phone holds ([role] `admin-root` or `account-irk`), only when
     * `.com` holds this phone's ML-DSA key for it: a companion under another device's key would make
     * a box drop what it signed. [requireBound] false is for the account's creation, where this phone
     * is the only holder and its key becomes the bound one.
     */
    fun rootSigner(username: String, role: String, key: Ed25519Sign, keyPubHex: String, requireBound: Boolean = true): ((String, ByteArray) -> ByteArray)? {
        val keys = pqKeys ?: return null
        val user = username.lowercase()
        val pub = keyPubHex.lowercase()
        val entry = (if (requireBound) keys.entry(role, user) else keys.entry(role, user) ?: runCatching { keys.getOrCreate(role, user, pub, System.currentTimeMillis()) }.getOrNull())
            ?: return null
        if (entry.ed25519PubHex != pub || entry.wrappedSeedHex.isEmpty()) return null
        if (requireBound && entry.bindingState != PqKeyStore.BindingState.BOUND) return null
        return { purpose, payload -> keys.sign(entry, purpose, payload) { m -> key.sign(m) } }
    }

    /** A device grant's hybrid companion by the root that signed it (pq-suites.md §20), or null. */
    fun grantCompanion(username: String, role: String, grantBytes: ByteArray, key: Ed25519Sign, keyPubHex: String, requireBound: Boolean = true): PqSignatureWire? {
        val sign = rootSigner(username, role, key, keyPubHex, requireBound) ?: return null
        val env = runCatching { com.flagshipserver.app.core.pq.PqAuthorityRecords.signGrant(grantBytes, sign) }.getOrNull() ?: return null
        return PqSignatureWire(env.suite, env.signature)
    }

    /** A rotation's companion and the new root's fresh ML-DSA seed, to keep once `.com` accepts it. */
    class RotationDraft(val companion: kotlinx.serialization.json.JsonObject, val newMldsaSeed: ByteArray)

    /**
     * An admin-root rotation's companion (pq-suites.md §20): a fresh ML-DSA seed and binding for the
     * new root, signed by the old root's PQ half; null when this phone holds no bound PQ half for it.
     */
    fun rotationCompanion(rotation: com.flagshipserver.app.core.AdminRootRotation, oldKey: Ed25519Sign, newEdSeed: ByteArray): RotationDraft? {
        val user = rotation.username.lowercase()
        val oldSign = rootSigner(user, "admin-root", oldKey, rotation.oldAdminRootPub) ?: return null
        val newKey = Ed25519Sign(newEdSeed)
        val newPub = PqHex.decode(rotation.newAdminRootPub.lowercase()) ?: return null
        val mlSeed = ByteArray(32).also(java.security.SecureRandom()::nextBytes)
        return runCatching {
            val st = PqTrust.Statement("admin-root", user, rotation.newAdminRootPub.lowercase(),
                PqHex.encode(com.flagshipserver.app.core.pq.PqHybrid.mldsa65PublicKey(mlSeed)), System.currentTimeMillis())
            val binding = PqTrust.signPqKeyBinding(st) { m ->
                com.flagshipserver.app.core.pq.PqHybrid.hybridSignSplit(newPub, { newKey.sign(it) }, mlSeed, PqTrust.TAG_PQ_KEY_BINDING, m)
            }
            RotationDraft(com.flagshipserver.app.core.pq.PqAuthorityRecords.signRotation(rotation, binding, oldSign).toJson(), mlSeed)
        }.getOrNull()
    }

    /** After `.com` accepted the rotation: keep the new root's ML-DSA seed as its key. */
    fun keepRotatedRootSeed(username: String, newRootPubHex: String, draft: RotationDraft) {
        runCatching { pqKeys?.importSeed("admin-root", username.lowercase(), newRootPubHex, draft.newMldsaSeed, System.currentTimeMillis()) }
        draft.newMldsaSeed.fill(0)
    }
}
