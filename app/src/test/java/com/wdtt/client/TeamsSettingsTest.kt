package com.wdtt.client

import android.app.Application
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [28])
class TeamsSettingsTest {
    @Test
    fun teamsIsTheDefaultAndCallModeIsRetained() = runBlocking {
        val store = SettingsStore(RuntimeEnvironment.getApplication())
        assertEquals(SettingsStore.VK_TEAMS, store.vkAuthMode.first())

        store.saveVkAuthMode("anonymous")
        assertEquals(SettingsStore.VK_TEAMS, store.vkAuthMode.first())
        store.saveVkTeamsEnabled(false)
        assertEquals("anonymous", store.vkAuthMode.first())

        store.saveVkAuthMode("account")
        assertEquals("account", store.vkAuthMode.first())
        store.saveVkTeamsEnabled(true)
        assertEquals(SettingsStore.VK_TEAMS, store.vkAuthMode.first())
        store.saveVkTeamsEnabled(false)
        assertEquals("account", store.vkAuthMode.first())
    }

    @Test
    fun teamsWorkerLimitDoesNotDependOnCallLinks() {
        for (hashCount in listOf(0, 1, SettingsStore.MAX_VK_HASHES)) {
            assertEquals(54, SettingsStore.maxWorkers(accountMode = false, hashCount = hashCount, teams = true))
        }
        assertEquals(10, SettingsStore.maxWorkers(accountMode = true, hashCount = 1))
        assertEquals(27, SettingsStore.maxWorkers(accountMode = false, hashCount = 1))
    }
}
