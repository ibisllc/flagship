package com.flagshipserver.app.core

import com.flagshipserver.app.R
import com.flagshipserver.app.api.FlagshipServerClient
import com.flagshipserver.app.api.UsernameLookupResponse
import com.flagshipserver.app.viewmodels.AccountSecurityViewModel
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.add
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

/** A device back through cloud recovery: it finds its own entry again (or registers once and keeps that id), the
 *  admin key's restore and backup are never silent, and Account security reads per account. Mirror of iOS
 *  RecoveredDeviceTests. */
class RecoveredDeviceTest {
    private val user = "recov"
    private val current = "11111111111111111111111111111111"
    private val original = "22222222222222222222222222222222"
    private val other = "33333333333333333333333333333333"
    private fun pub(c: Char) = c.toString().repeat(64)

    private fun grants(vararg e: Triple<String, String, List<String>>): JsonObject = buildJsonObject {
        put("grants", buildJsonArray {
            for ((id, p, scopes) in e) add(buildJsonObject {
                put("username", user); put("deviceId", id); put("devicePubHex", p); put("expiresAt", 9_999_999_999_999L)
                put("scopes", buildJsonArray { scopes.forEach { add(it) } })
            })
        })
    }

    private class Box { val registered = mutableListOf<String>(); val saved = mutableListOf<String>(); var confirmed: String? = null; val reclaimed = mutableListOf<String>() }

    private fun deps(box: Box, body: JsonObject?, stored: Map<String, String> = emptyMap(), derived: Map<String, String> = emptyMap(),
                     former: String? = null, reclaim: Boolean = false) = RecoveredDeviceAdoption.Deps(
        confirmedId = { box.confirmed },
        formerId = { former },
        grants = { body },
        storedKeyPub = { stored[it] },
        derivedKeyPub = { derived[it] },
        reclaim = { id, _, _ -> if (reclaim) box.reclaimed += id; reclaim },
        register = { id -> box.registered += id; "registered" },
        adopt = { box.saved += it },
        confirm = { box.confirmed = it },
        now = { 1_000 },
    )

    @Test fun anEntryWhoseKeyThisPhoneHoldsIsAdoptedAndSaved() = runTest {
        val box = Box()
        val out = RecoveredDeviceAdoption.run(user, current,
            deps(box, grants(Triple(original, pub('a'), listOf("admin", "browse")), Triple(other, pub('b'), listOf("browse"))), stored = mapOf(original to pub('a'))))
        assertEquals(RecoveredDeviceAdoption.Outcome.Adopted(original), out)
        assertEquals(listOf(original), box.saved)
        assertEquals(original, box.confirmed)
        assertTrue(box.registered.isEmpty())
    }

    @Test fun theKeptIdsDerivedKeyIsAdopted_butNeverAnotherDevicesEntry() = runTest {
        val body = grants(Triple(original, pub('a'), listOf("browse")), Triple(other, pub('b'), listOf("browse")))
        val box = Box()
        assertEquals(RecoveredDeviceAdoption.Outcome.Adopted(original),
            RecoveredDeviceAdoption.run(user, current, deps(box, body, derived = mapOf(original to pub('a'), other to pub('b')), former = original)))
        val box2 = Box()
        assertEquals(RecoveredDeviceAdoption.Outcome.Registered(current),
            RecoveredDeviceAdoption.run(user, current, deps(box2, body, derived = mapOf(other to pub('b')))))
        assertEquals(listOf(current), box2.saved)
    }

    @Test fun theKeptEntryWithAnErasedKeyIsReclaimed() = runTest {
        val box = Box()
        val out = RecoveredDeviceAdoption.run(user, current, deps(box, grants(Triple(original, pub('a'), listOf("admin"))), former = original, reclaim = true))
        assertEquals(RecoveredDeviceAdoption.Outcome.Reclaimed(original), out)
        assertEquals(listOf(original), box.saved)
        assertTrue(box.registered.isEmpty())
    }

    @Test fun noMatchRegistersOnceAndSaves_andASecondUnlockDoesNotRegisterAgain() = runTest {
        val box = Box()
        val body = grants(Triple(other, pub('b'), listOf("browse")))
        assertEquals(RecoveredDeviceAdoption.Outcome.Registered(current), RecoveredDeviceAdoption.run(user, current, deps(box, body)))
        assertEquals(RecoveredDeviceAdoption.Outcome.AlreadyConfirmed, RecoveredDeviceAdoption.run(user, current, deps(box, body)))
        assertEquals(listOf(current), box.registered)
        assertEquals(listOf(current), box.saved)
    }

    @Test fun anUnreadableDeviceListRegistersNothing() = runTest {
        val box = Box()
        assertEquals(RecoveredDeviceAdoption.Outcome.Unavailable, RecoveredDeviceAdoption.run(user, current, deps(box, null)))
        assertTrue(box.registered.isEmpty())
        assertNull(box.confirmed)
    }

    @Test fun liveDevicesSkipsExpiredRevokedAndOtherAccounts() {
        val body = buildJsonObject {
            put("grants", buildJsonArray {
                add(buildJsonObject { put("username", user); put("deviceId", original); put("devicePubHex", pub('a')); put("expiresAt", 5_000L); put("scopes", buildJsonArray { add("browse") }) })
                add(buildJsonObject { put("username", user); put("deviceId", original); put("devicePubHex", pub('a')); put("expiresAt", 5_000L); put("scopes", buildJsonArray { add("admin") }) })
                add(buildJsonObject { put("username", user); put("deviceId", other); put("devicePubHex", pub('b')); put("expiresAt", 500L) })
                add(buildJsonObject { put("username", user); put("deviceId", current); put("devicePubHex", pub('c')); put("expiresAt", 5_000L); put("revokedAt", 1L) })
                add(buildJsonObject { put("username", "someone"); put("deviceId", current); put("devicePubHex", pub('c')); put("expiresAt", 5_000L) })
            })
        }
        val live = RecoveredDeviceAdoption.liveDevices(body, user, 1_000)
        assertEquals(listOf(original), live.map { it.deviceId })
        assertEquals(setOf("admin", "browse"), live.single().scopes.toSet())
    }

    // ── The admin key in cloud recovery ──

    @Test fun aFailedRestoreIsShownAndStaysRetryable() = runTest {
        val state = AdminKeyBackupState.inMemory()
        state.setRestoreNeeded(user, true)
        var tries = 0
        val c = AdminKeyBackupController({ user }, { false }, state, restore = { _, _ -> tries++; if (tries == 1) error("refused") }, backUp = { _, _ -> error("not a backup") })
        assertEquals(AdminKeyBackupNotice.RESTORE, c.notice.value)
        c.run("correcthorse")
        assertTrue(c.phase.value is AdminKeyBackupController.Phase.Failed)
        assertEquals(AdminKeyBackupNotice.RESTORE, c.notice.value)
        c.run("correcthorse")
        assertEquals(AdminKeyBackupController.Phase.Done, c.phase.value)
        assertNull(c.notice.value)
        assertFalse(state.restoreNeeded(user))
    }

    @Test fun aMissingBackupIsShownOnlyOnTheDeviceHoldingTheKey() {
        val state = AdminKeyBackupState.inMemory()
        state.setBackupMissing(user, true)
        assertEquals(AdminKeyBackupNotice.BACK_UP, state.notice(user, holdsAdminKey = true))
        assertNull(state.notice(user, holdsAdminKey = false))
        assertEquals(R.string.restore_admin_key_from_cloud_recovery, AdminKeyBackupNotice.RESTORE.actionRes)
    }

    // ── Account security ──

    private fun server(accountType: String): FlagshipServerClient = Proxy.newProxyInstance(
        FlagshipServerClient::class.java.classLoader, arrayOf(FlagshipServerClient::class.java),
    ) { _, m, _ -> if (m.name == "getUsernameRecord") UsernameLookupResponse("alice", "00", 0, accountType, null) else throw UnsupportedOperationException(m.name) } as FlagshipServerClient

    @Test fun theButtonIsEnabledOnlyOnAnAdminDevice() {
        assertFalse(AccountSecurityViewModel(server("single"), { "alice" }, canChange = { false }).codeProtectionButtonEnabled)
        assertTrue(AccountSecurityViewModel(server("single"), { "alice" }, canChange = { true }).codeProtectionButtonEnabled)
    }

    @Test fun theBadgeReadsPerAccountType() = runTest {
        val single = AccountSecurityViewModel(server("single"), { "alice" }, canChange = { true })
        single.load()
        assertEquals(R.string.single_device_account, single.badgeTitleRes)
        assertEquals(R.string.recovery_needs_passphrase_and_passkey, single.badgeDetailRes)
        val multi = AccountSecurityViewModel(server("multi"), { "alice" }, canChange = { true })
        multi.load()
        assertEquals(R.string.code_protection_is_on, multi.badgeTitleRes)
        assertEquals(R.string.recovery_needs_your_6_digit_code, multi.badgeDetailRes)
    }

    @Test fun codeProtectionSitsUnderAdvancedOnPersonalAccounts() {
        assertEquals(AccountSecurityViewModel.CodeProtectionPlacement.ADVANCED,
            AccountSecurityViewModel(server("single"), { "a" }, isOrganization = { false }).codeProtectionPlacement)
        assertEquals(AccountSecurityViewModel.CodeProtectionPlacement.VISIBLE,
            AccountSecurityViewModel(server("single"), { "a" }, isOrganization = { true }).codeProtectionPlacement)
    }
}
