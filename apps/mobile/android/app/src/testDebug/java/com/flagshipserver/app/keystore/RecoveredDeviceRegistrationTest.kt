// A phone back through cloud recovery's instant path holds the account key but no device registration: it registers
// itself with its account-key-derived key under a member grant the account key signs, once, so Trusted devices and
// the lost-device key change (docs/account-key-rotation.md "Lost the device that held the admin key") can keep it.

package com.flagshipserver.app.keystore

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.flagshipserver.app.api.AccountDirectoryAuthorization
import com.flagshipserver.app.api.AccountDirectoryDevice
import com.flagshipserver.app.api.AccountDirectoryResponse
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.core.AccountKeyRotation
import com.flagshipserver.app.core.DeviceCapabilityGrant
import com.flagshipserver.app.core.FSStrings
import com.flagshipserver.app.core.HttpException
import com.flagshipserver.app.core.PairingGrants
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.long
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RecoveredDeviceRegistrationTest {
    private val user = "plucky-avocet"
    private val id = "c".repeat(32)

    @Before fun setUp() {
        val ctx: Context = ApplicationProvider.getApplicationContext()
        FSStrings.init(ctx)
        Keystore.attachForTest(ctx.getSharedPreferences("recovered-device", Context.MODE_PRIVATE).also { it.edit().clear().commit() })
        PqSessionKek.openForTest(ByteArray(32) { 4 })
        Keystore.setActiveProfile(user)
    }

    @After fun tearDown() {
        PqSessionKek.openForTest(null)
        Keystore.setActiveProfile(null)
    }

    private inner class Server : FlagshipServerClient by MockFlagshipServerClient(simulatedLatencyMs = 0) {
        var listedPub: String? = null
        val minted = mutableListOf<JsonObject>()
        override suspend fun accountDirectory(accountId: String, authorization: AccountDirectoryAuthorization): AccountDirectoryResponse {
            val pub = listedPub ?: throw HttpException(403, "invalid device authorization")
            return AccountDirectoryResponse(user, devices = listOf(AccountDirectoryDevice(user, id, pub, "android", 1, 1, null, "cccc")))
        }
        override suspend fun mintDeviceGrant(username: String, body: JsonObject): Boolean {
            minted += body
            listedPub = ((body["grant"] as JsonObject)["devicePubKey"] as JsonPrimitive).content
            return true
        }
    }

    @Test fun aRecoveredPhoneRegistersItselfOnce() = runBlocking {
        val umk = Keystore.loadOrCreateUmkSeed().copyOf()
        val server = Server()
        assertEquals("registered", AccountKeyService.registerSelfIfMissing(server, user, id))
        val body = server.minted.single()
        val g = body["grant"] as JsonObject
        fun str(k: String) = (g[k] as JsonPrimitive).content
        val pub = str("devicePubKey")
        assertTrue("the key is the one derived from the account key", AccountKeyRotation.deviceKeyIsUmkDerived(umk, user, id, pub))
        val scopes = (g["scopes"] as JsonArray).map { (it as JsonPrimitive).content }
        assertEquals(PairingGrants.MEMBER_SCOPES, scopes)
        val bytes = DeviceCapabilityGrant.canonicalBytes(str("grantId"), user, id, pub, scopes, (g["issuedAt"] as JsonPrimitive).long, (g["expiresAt"] as JsonPrimitive).long)
        val irkPub = Keystore.irkPubHexIfKnown()
        assertNotNull(irkPub)
        assertTrue("the account key signs the member grant", AccountKeyRotation.verifyEd((body["signature"] as JsonPrimitive).content, bytes, irkPub!!))
        // Listed now: nothing more is sent.
        assertEquals("present", AccountKeyService.registerSelfIfMissing(server, user, id))
        assertEquals(1, server.minted.size)
    }
}
