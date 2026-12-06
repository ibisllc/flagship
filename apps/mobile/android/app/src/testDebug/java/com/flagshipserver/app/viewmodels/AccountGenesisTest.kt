package com.flagshipserver.app.viewmodels

import com.flagshipserver.app.core.pq.AccountGenesis
import com.flagshipserver.app.core.pq.AuthState
import com.flagshipserver.app.core.pq.CredentialCustody
import com.flagshipserver.app.core.pq.SoftwareCredentialSecrets
import com.flagshipserver.app.core.pq.UmkRotation
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Q01 P48: the genesis a phone founds an account with verifies as `.com` will verify it. */
class AccountGenesisTest {
    @Test fun theFoundersPhoneAloneSignsAGenesisWithNoFactorsAndNoServer() {
        val umk = ByteArray(32) { 7 }
        val seeds = SoftwareCredentialSecrets.generate("phone")
        val record = seeds.record("phone", CredentialCustody.SOFTWARE, System.currentTimeMillis())
        val made = AccountGenesis.make(umk, record, seeds)

        val state = AuthState.verifyHop(null, made.hop, now = System.currentTimeMillis())
        assertEquals(made.state.stateHash, state.stateHash)
        assertTrue(UmkRotation.candidateMatches(umk, state.body))
        assertTrue((state.body["servers"] as JsonArray).isEmpty())
        val person = (state.body["people"] as JsonArray).single() as JsonObject
        assertTrue("recovery" !in person)
        assertEquals(1, (made.hop["sigs"] as JsonArray).size)
    }
}
