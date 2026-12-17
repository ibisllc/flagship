package com.flagshipserver.app.desk

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DeskViewModelsTest {
    private val repo = MockDeskRepository(now = 10_000_000_000L)

    @Before fun main() = Dispatchers.setMain(UnconfinedTestDispatcher())
    @After fun done() = Dispatchers.resetMain()

    @Test fun clockingInShowsTheShiftOnlyWhenItReachedTheServer() {
        val vm = DeskHomeViewModel(repo).apply { load() }
        assertNull(vm.ui.value.clockedInSince)
        repo.fail = true
        vm.setClockedIn(true)
        assertNull(vm.ui.value.clockedInSince)
        assertTrue(vm.ui.value.failed)
        repo.fail = false
        vm.setClockedIn(true)
        assertNotNull(vm.ui.value.clockedInSince)
        assertFalse(vm.ui.value.failed)
        vm.setClockedIn(false)
        assertNull(vm.ui.value.clockedInSince)
    }

    @Test fun theScriptDrivesTheCallersSlide() {
        val vm = OperatorViewModel(repo, "c1", "Nadine").apply { load() }
        assertEquals("cover", vm.ui.value.slideId)
        vm.goToStep(2)
        assertEquals("claim", vm.ui.value.slideId)
        vm.goToStep(9)
        assertEquals(2, vm.ui.value.step)
        vm.show("nope")
        assertEquals("claim", vm.ui.value.slideId)
        assertEquals(listOf("cover", "claim"), repo.shown)
    }

    @Test fun aConsentBoxIsNeverPrefilled() {
        val vm = OperatorViewModel(repo, "c1", null).apply { load() }
        vm.suggest("consent", "yes")
        vm.suggest("name", "  ")
        vm.suggest("unknown", "x")
        vm.suggest("name", "Nadine M.")
        assertEquals(listOf("name" to "Nadine M."), repo.suggestions)
        assertEquals(mapOf("name" to "Nadine M."), vm.ui.value.suggested)
        assertTrue(vm.ui.value.received.isEmpty())
    }

    @Test fun hangingUpKeepsTheNotes() {
        val vm = OperatorViewModel(repo, "c1", null)
        vm.notes("windscreen")
        vm.hangUp()
        assertEquals("windscreen", repo.savedNotes)
    }

    @Test fun publishingBumpsTheVersionAndAFailureKeepsTheDraft() {
        var n = 0
        val vm = DeskEditorViewModel(repo) { "new${n++}" }.apply { load() }
        assertFalse(vm.ui.value.dirty)
        vm.publish()
        assertEquals(4, repo.publishedContent.version)
        vm.theme(PageTheme.SEA)
        assertTrue(vm.ui.value.dirty)
        repo.fail = true
        vm.publish()
        assertTrue(vm.ui.value.failed)
        assertTrue(vm.ui.value.dirty)
        repo.fail = false
        vm.publish()
        assertFalse(vm.ui.value.dirty)
        assertEquals(5, repo.publishedContent.version)
        assertEquals(PageTheme.SEA, repo.publishedContent.theme)
    }

    @Test fun slidesMoveAndRemovingOneUnlinksItsScriptStep() {
        val vm = DeskEditorViewModel(repo) { "new" }.apply { load() }
        vm.move("cover", -1)
        assertFalse(vm.ui.value.dirty)
        vm.move("cover", 1)
        assertEquals(listOf("steps", "cover"), vm.ui.value.draft!!.slides.take(2).map { it.id })
        vm.remove("claim")
        assertNull(vm.ui.value.draft!!.script[2].slideId)
        assertEquals("new", vm.addSlide(SlideLayout.LIST))
        assertEquals("new", vm.ui.value.draft!!.slides.last().id)
    }
}
