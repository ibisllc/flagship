// Spends through the private relay (docs/outbound-proxy.md "Failure handling"): a relay outage never lapses a plan.
// The spend the owner just asked for goes direct, a trickle spend waits with a backoff unless the plan would lapse
// within a day, an overage block waits, a relay success resets the record, and the Plan screen's privacy line follows.

package com.flagshipserver.app.core.payments

import com.flagshipserver.app.api.MockPaymentsClient
import com.flagshipserver.app.api.PaymentsClient
import com.flagshipserver.app.api.Redeemed
import com.flagshipserver.app.api.VoiciDeviceSigner
import com.flagshipserver.app.core.ohttp.OhttpPrivacy
import com.flagshipserver.app.core.ohttp.OhttpPublicConfig
import com.flagshipserver.app.core.ohttp.RelayUnavailableException
import com.flagshipserver.app.core.voici.VoiciJs
import com.google.crypto.tink.subtle.Ed25519Sign
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PaymentsRelayTest {
    private val DAY = PaymentsConfig.DAY_MS
    private var clock = 1_763_400_000_000L
    private val keyHex = "07002036dedf3ad3da392abb9d76a42b926584935422de695e9b941ea4fa5193c7cd37000400010001"

    /** `.com` with a relay that is up or down; a direct send records its reason. */
    private class RelayCom(val inner: MockPaymentsClient, var relays: List<Triple<String, String, Boolean>>) : PaymentsClient by inner {
        var relayUp = true
        val routes = mutableListOf<String>()
        var asked: Boolean? = null

        override suspend fun config(): JsonObject {
            val base = inner.config()
            val ohttp = JsonObject(
                mapOf(
                    "v" to JsonPrimitive(1),
                    "keyConfigHex" to JsonPrimitive(XWING_KEY_CONFIG_HEX),
                    "relays" to JsonArray(relays.map { (u, op, interim) -> JsonObject(mapOf("url" to JsonPrimitive(u), "operator" to JsonPrimitive(op), "interim" to JsonPrimitive(interim))) }),
                ),
            )
            return JsonObject(base + ("ohttp" to ohttp))
        }

        override suspend fun redeemPrivately(body: JsonObject, relay: OhttpPublicConfig, mayGoDirect: (String) -> Boolean): Redeemed {
            if (relay.relays.isEmpty()) {
                routes += "direct:unconfigured"
                return Redeemed(inner.redeem(body), "direct", "unconfigured")
            }
            if (relayUp) {
                routes += "ohttp"
                return Redeemed(inner.redeem(body), "ohttp")
            }
            val ok = mayGoDirect("relay-unreachable")
            asked = ok
            if (!ok) {
                routes += "waited"
                throw RelayUnavailableException("relay-unreachable")
            }
            routes += "direct:relay-unreachable"
            return Redeemed(inner.redeem(body), "direct", "relay-unreachable")
        }
    }

    private class Keys : PaymentsKeyring {
        override fun username() = "plucky-avocet"
        override fun umk() = ByteArray(32) { 0x7a }
        override fun device(): VoiciDeviceSigner {
            val kp = Ed25519Sign.KeyPair.newKeyPair()
            return VoiciDeviceSigner("d0".repeat(16), VoiciJs.hex(kp.publicKey), Ed25519Sign(kp.privateKey))
        }
        override fun isAdmin() = true
        override suspend fun confirm(reason: String) {}
    }

    private val local = MemoryPaymentsLocalStore()

    private fun setup(
        startPlan: String? = null,
        paidUntil: Long = 0,
        relays: List<Triple<String, String, Boolean>> = listOf(Triple("https://relay.example.net/x", "Example Relay Co", false)),
    ): Pair<RelayCom, PaymentsCenter> {
        val com = RelayCom(MockPaymentsClient(now = { clock }, startPlan = startPlan, startPaidUntil = paidUntil), relays)
        return com to PaymentsCenter(com, Keys(), local, { clock }, { 0.0 }, controlApex = { "flagshipserver.com" })
    }

    @Test fun theLineNamesAThirdPartyRelay() = runBlocking {
        val (_, c) = setup()
        c.refresh()
        assertEquals(RelayPrivacyLine.ThirdParty("Example Relay Co"), RelayPrivacyLine.of(c.state.value))
        val (_, interim) = setup(relays = listOf(Triple("https://flagship-ohttp-relay.fly.dev/", "Flagship (interim)", true)))
        interim.refresh()
        assertEquals(RelayPrivacyLine.Interim, RelayPrivacyLine.of(interim.state.value))
        // A relay on Cloudflare is dropped: no relay is left.
        val (_, cf) = setup(relays = listOf(Triple("https://privacy-gateway.cloudflare.com/x", "CF", false)))
        cf.refresh()
        assertEquals(RelayPrivacyLine.None, RelayPrivacyLine.of(cf.state.value))
    }

    @Test fun theSpendTheOwnerAskedForGoesDirectWhenTheRelayFails() = runBlocking {
        val (com, c) = setup()
        com.relayUp = false
        c.refresh()
        c.addTestVouchers()
        assertTrue(c.choosePlan("pro", delayStart = false, reason = "start"))
        assertEquals(listOf("direct:relay-unreachable"), com.routes)
        assertEquals("pro", c.state.value.plan)
        assertEquals(RelayPrivacyLine.WentDirect, RelayPrivacyLine.of(c.state.value))
        // The next spend through the relay clears it.
        com.relayUp = true
        clock += 3 * DAY
        c.refresh()
        c.tick()
        assertTrue(com.routes.last() == "ohttp")
        assertEquals(RelayPrivacyLine.ThirdParty("Example Relay Co"), RelayPrivacyLine.of(c.state.value))
    }

    @Test fun aTrickleSpendWaitsWithABackoffAndThePlanStays() = runBlocking {
        val (com, c) = setup(startPlan = "pro", paidUntil = clock + 2 * DAY)
        com.relayUp = false
        c.refresh()
        c.addTestVouchers()
        c.choosePlan("pro", delayStart = true, reason = "start")
        assertEquals(listOf("waited"), com.routes)
        assertEquals(false, com.asked)
        assertEquals(30, c.state.value.balance)
        assertEquals(1, c.state.value.relay.failures)
        assertEquals(clock + OhttpPrivacy.relayRetryAfterMs(1), c.state.value.relay.retryAt)
        assertEquals(RelayPrivacyLine.Waiting, RelayPrivacyLine.of(c.state.value))
        // Before the retry time nothing is tried.
        c.tick()
        assertEquals(1, com.routes.size)
        // After it, it tries again and backs off longer.
        clock += OhttpPrivacy.relayRetryAfterMs(1) + 1
        c.tick()
        assertEquals(2, c.state.value.relay.failures)
        // Close to lapsing, it goes direct rather than let the plan lapse.
        clock = com.inner.paidUntil + 72 * 3_600_000L - DAY + 60_000
        c.refresh()
        c.tick()
        assertEquals("direct:relay-unreachable", com.routes.last())
        assertTrue(c.state.value.relay.lastSpendDirect)
        assertTrue(com.inner.paidUntil > clock)
    }

    @Test fun anOverageBlockNeverGoesDirect() = runBlocking {
        val (com, c) = setup(startPlan = "pro", paidUntil = clock + 9 * DAY)
        com.inner.remainingBytes = 0
        c.refresh()
        c.addTestVouchers()
        c.setOverageCap(10)
        com.relayUp = false
        c.tick()
        assertEquals(listOf("waited"), com.routes)
        assertFalse(com.asked!!)
        assertEquals(30, c.state.value.balance)
    }

    @Test fun noRelayGoesDirectUnmarkedAndSaysSo() = runBlocking {
        val (com, c) = setup(relays = emptyList())
        c.refresh()
        c.addTestVouchers()
        assertTrue(c.choosePlan("pro", delayStart = false, reason = "start"))
        assertEquals(listOf("direct:unconfigured"), com.routes)
        assertFalse(c.state.value.relay.lastSpendDirect)
        assertEquals(RelayPrivacyLine.None, RelayPrivacyLine.of(c.state.value))
    }
}

/** The shared ohttp vectors' X-Wing gateway key (the only KEM a client accepts). */
private val XWING_KEY_CONFIG_HEX =
    "07647a0c135f1f9c6563107a32986e274b022dd629ca709a41c27235405ab298755e5c1ce28539b5c3744eea77d680b2ff82b9feca3301" +
    "021cbfb982e702916a2980ea75b6218c7e7e673b7726599de536e391c9d995af7c281a0d51be4fa01945e69e5db48194642e0f183e9b09" +
    "cfada0a8e705b8c597357828ab5562a797c6438354096851a7781acbbd06081fda17a6ca75941408f5a91cdc1252649952c996a4846606" +
    "3c7095ada16a1d019d507947ed85ae24084f5ccb128af338702b43af1b1da991424e219cfc2c1f447c71182b0cbca946426c55bb6a6e3f" +
    "6883d2892f3e7ba2f0dc3a5b8486551bc248e84be8a4b2851517b6b78e61957b5b2c183af2cf05d3518bb750d1318aced674deb4282107" +
    "5bae69a69bf496fe8b66d898cdc10a78af5650352b162451cdb276ab3ed8203c80b52ed43082a154256ba0e54bc1721b19d652298ab40b" +
    "10c0ac791bbac0396c2b77823a686a54cc183186c46681556e77c2fcb530caa289a6e03b34477ef29216eb40125689c1187bb0ad8c41cb" +
    "ab5bb7bb6515b321088298d162161c657ecf56426bfc9919d90db923b9b12a698e3c0d36ba35a4b873a42bb83834698c7081e37a056c9c" +
    "7f00026d312a98431994dafa11150b7f92b79e528501632a368877aabdb848f879a9e46043cf113e17d0ae98cb634e785503f7655d0177" +
    "52d81efd756b705509f6295d641787bbc5090cc04d8b54721109a5d2ea5ffdb41463b08c571a0f40607f577a6cff58806fa58f6164c2be" +
    "982d4a7c2517fb3df19b491219a63bcb0ad0599bfd19431847c11cfa9e866237a718378111222368017bd651323b1fd6f86166eac977a5" +
    "5123b6361a86ae18f52576b599455460664a4913b694647924c0e86b71f65b3170a3cc3a04be30849573042f4b3cd81c8b7e6a7aaf05c3" +
    "726244cd152d60183dbf9676df3400057160aeb79a3c3cb0a36aa456716167120700a8449e3410ff0a77d30653d587322cfb2ffd03cd65" +
    "2a8038933626b831aaf5b0e80615781badd50abcefbc308f738f1c0422e84a5ab9b96b3d4c567e69ca17b15fb3aa2dddf3a4a60975db74" +
    "68b380a06b0573915b87ec51782c87055c019a6c754df86b775628275f4647a24a8845905f04906bdf8490c1899ad62cba839c2f2767be" +
    "efdc24d41c83f0b7a004b1449aaa184ceacb17903aab8b9881aa196855c2ef161644f0477e4b69725c2b2b40288606c7d8b68793a13b10" +
    "c9277e2b2d4426c03d4748b95c5386b90ec538b945193f864742d35916f60563a8f518e7c09655da4208e4494c18640a669ae9da7c9c08" +
    "acc304cfc57350d8b85019c0582893897720727a6c338706ba45c26678a7170865a8ea84b50b036e537055e6c3807a38986c034a15d97a" +
    "1448706c81cb437654fd8971db15819ff86172011ee6058fbc634b82486cbc54c2816581a2817732e420d6322cd275660865662e68c24c" +
    "1bcde813c34547b4fa70651d92834f85937c3209b766bb2527b5b517b838e6534441c7f2a825d4a68c9312039956c8d87c688fd4453077" +
    "cd425493310612e4b9a260274e46a18f5afaaa18b72cd5f4504dc4bc8e2406fc50037b6519f271679171431f053983d1831c3064a8a151" +
    "0789a65e5364e51844030ae7e0f748d435a0f66493620dfa6961b2ad71953609484215a98e41176b825912cff912152b4436f63921b17b" +
    "c0b9ad6208ca08ed71000400010001"
