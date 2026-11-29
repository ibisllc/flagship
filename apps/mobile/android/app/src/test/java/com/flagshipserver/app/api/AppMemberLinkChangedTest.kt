package com.flagshipserver.app.api

import kotlinx.serialization.json.Json
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A member who joined before the account was renamed is marked by the box (naming doc §5, "App members after a rename"). */
class AppMemberLinkChangedTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test fun theBoxsMarkIsReadAndItsAbsenceMeansUnchanged() {
        val aid = "b1".repeat(32)
        assertTrue(json.decodeFromString(AppMember.serializer(), """{"aid":"$aid","role":"member","grants":[],"direct":null,"linkChanged":true}""").linkChanged)
        assertFalse(json.decodeFromString(AppMember.serializer(), """{"aid":"$aid","role":"member","grants":[]}""").linkChanged)
    }
}
