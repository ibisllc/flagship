package com.flagshipserver.app.core

import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.MockFlagshipServerClient
import com.flagshipserver.app.api.ReleaseServerNameRequest
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.serialization.json.JsonPrimitive

class DeleteServerFlowTest {

    private val fqdn = "home2.harry.flagship.services"
    private val stk = "ab".repeat(32)
    private val now = 1_700_000_000_000L
    private val orderPair = Ed25519Sign.KeyPair.newKeyPair()

    private fun pod(identity: String = stk) = PodInfo(
        podId = PodInfo.podId(fqdn), name = "Home 2", fqdn = fqdn,
        status = PodInfo.Status.OFFLINE, identityPubKeyHex = identity,
    )

    private suspend fun run(
        pod: PodInfo,
        server: FlagshipServerClient,
        commander: MockBoxCommander,
        orderKeyCalls: MutableList<String> = mutableListOf(),
    ) = DeleteServerFlow.run(
        pod = pod,
        username = "harry",
        server = server,
        commander = commander,
        orderKey = { orderKeyCalls += it; Ed25519Sign(orderPair.privateKey) },
        now = { now },
    )

    @Test fun typedNameGate_matchesServerLabelTrimmedCaseInsensitive() {
        val p = pod()
        assertEquals("home2", p.serverLabel)
        assertTrue(DeleteServerFlow.confirmationMatches("home2", p))
        assertTrue(DeleteServerFlow.confirmationMatches("  HOME2 ", p))
        assertFalse(DeleteServerFlow.confirmationMatches("", p))
        assertFalse(DeleteServerFlow.confirmationMatches("Home 2", p))
        assertFalse(DeleteServerFlow.confirmationMatches(fqdn, p))
    }

    @Test fun registeredServer_sendsWipeNowThenReleases_oneKeyFetch() = runTest {
        val commander = MockBoxCommander()
        val depositsAtRelease = mutableListOf<Int>()
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val server = object : FlagshipServerClient by mock {
            override suspend fun releaseServerName(req: ReleaseServerNameRequest) {
                depositsAtRelease += commander.sent.size
                mock.releaseServerName(req)
            }
        }
        val keyCalls = mutableListOf<String>()

        val outcome = run(pod(), server, commander, keyCalls)

        assertEquals(DeleteServerFlow.Outcome.Deleted(erasureRequested = true), outcome)
        assertEquals(1, keyCalls.size)
        assertEquals(listOf(1), depositsAtRelease)

        val sent = commander.sent.single()
        assertEquals("server.decommission", sent.op)
        assertEquals(fqdn, sent.serverDomain)
        assertEquals(BoxCommandDelivery.LANE, sent.delivery)
        assertEquals(JsonPrimitive("wipe-now"), sent.payload["mode"])

        val release = mock.releasedServerNames.single()
        assertEquals(ReleaseServerNameRequest.Inner("harry", fqdn, now), release.request)
        Ed25519Verify(orderPair.publicKey).verify(
            HexUtil.decode(release.signature)!!,
            ReleaseServerName.canonicalBytes("harry", fqdn, now),
        )
    }

    @Test fun sendFailure_stillReleases_andSaysSo() = runTest {
        val commander = MockBoxCommander().apply { nextError = BoxCommandRefusal("http-503", 503) }
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)

        val outcome = run(pod(), mock, commander)

        assertEquals(DeleteServerFlow.Outcome.Deleted(erasureRequested = false), outcome)
        assertEquals(1, mock.releasedServerNames.size)
        assertEquals(
            "Deleted Home 2. It couldn't be asked to erase itself.",
            DeleteServerFlow.deletedMessage("Home 2", erasureRequested = false),
        )
        assertEquals(
            "Deleted Home 2. If it's online it will erase itself and power off.",
            DeleteServerFlow.deletedMessage("Home 2", erasureRequested = true),
        )
    }

    @Test fun neverRegistered_sendsNothing() = runTest {
        val commander = MockBoxCommander()
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)

        val outcome = run(pod(identity = ""), mock, commander)

        assertEquals(DeleteServerFlow.Outcome.Deleted(erasureRequested = false), outcome)
        assertTrue(commander.sent.isEmpty())
        assertEquals(1, mock.releasedServerNames.size)
    }

    @Test fun releaseFailure_aborts() = runTest {
        val commander = MockBoxCommander()
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)
        val server = object : FlagshipServerClient by mock {
            override suspend fun releaseServerName(req: ReleaseServerNameRequest) {
                throw HttpException(500, "boom")
            }
        }

        val outcome = run(pod(), server, commander)

        assertTrue(outcome is DeleteServerFlow.Outcome.Failed)
        assertTrue((outcome as DeleteServerFlow.Outcome.Failed).message.contains("still reserved"))
    }

    @Test fun keyFailure_touchesNothing() = runTest {
        val commander = MockBoxCommander()
        val mock = MockFlagshipServerClient(simulatedLatencyMs = 0)

        val outcome = DeleteServerFlow.run(
            pod = pod(), username = "harry", server = mock, commander = commander,
            orderKey = { throw IllegalStateException("cancelled") },
        )

        assertTrue(outcome is DeleteServerFlow.Outcome.Failed)
        assertTrue(commander.sent.isEmpty())
        assertTrue(mock.releasedServerNames.isEmpty())
    }
}
