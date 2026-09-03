package com.wdtt.client

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Цикл watchdog: паузы, порядок и учёт «сколько уже нет воркеров».
 * decideWatchdogAction проверяет, ЧТО решать; здесь — КОГДА спрашивать и что
 * делать с ответом. Виртуальное время позволяет прожить полторы минуты
 * простоя мгновенно, тогда как раньше эти ветки достигались только вживую.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class WatchdogLoopTest {

    /** Записывает всё, что цикл спросил и попросил сделать. */
    private class FakeHost(
        var running: Boolean = true,
        val nowProvider: () -> Long,
        val snapshotProvider: (zeroWorkersSince: Long, now: Long) -> WatchdogSnapshot,
    ) : WatchdogHost {
        val askedAt = mutableListOf<Long>()
        val seenZeroWorkersSince = mutableListOf<Long>()
        val events = mutableListOf<String>()

        override fun isRunning(): Boolean = running
        override fun nowMs(): Long = nowProvider()

        override fun snapshot(zeroWorkersSince: Long): WatchdogSnapshot {
            askedAt += nowProvider()
            seenZeroWorkersSince += zeroWorkersSince
            return snapshotProvider(zeroWorkersSince, nowProvider())
        }

        override fun onWorkersRecovered() {
            events += "recovered"
        }

        override suspend fun onCrashed(backoffMs: Long) {
            events += "crashed:$backoffMs"
        }

        override suspend fun onFatal(message: String) {
            events += "fatal"
        }

        override suspend fun onReconnect(reason: WatchdogReconnectReason) {
            events += "reconnect:$reason"
        }
    }

    private fun healthy(
        processAlive: Boolean = true,
        activeWorkers: Int = 4,
        zeroWorkersSince: Long = 0L,
        restartAttempts: Int = 0,
        wrapAuthTimeoutCount: Int = 0,
        processStartedAtMs: Long = 0L,
        lastActiveAtMs: Long = 0L,
        lastStatsReceivedAtMs: Long = 0L,
    ) = WatchdogSnapshot(
        processAlive = processAlive,
        activeWorkers = activeWorkers,
        zeroWorkersSince = zeroWorkersSince,
        restartAttempts = restartAttempts,
        maxRestartBackoffSec = 30,
        wrapAuthTimeoutCount = wrapAuthTimeoutCount,
        processStartedAtMs = processStartedAtMs,
        lastActiveAtMs = lastActiveAtMs,
        lastStatsReceivedAtMs = lastStatsReceivedAtMs,
        captchaPending = false,
    )

    @Test
    fun `первая проверка не раньше стартовой паузы`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { _, _ -> healthy() }
        val job = launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS - 1)
        assertTrue("успел спросить до конца стартовой паузы", host.askedAt.isEmpty())

        advanceTimeBy(2)
        assertEquals(listOf(WATCHDOG_START_DELAY_MS), host.askedAt)
        job.cancel()
    }

    @Test
    fun `здоровое состояние опрашивается с постоянным периодом`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { _, _ -> healthy() }
        val job = launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + WATCHDOG_TICK_MS * 3 + 1)
        assertEquals(
            listOf(
                WATCHDOG_START_DELAY_MS,
                WATCHDOG_START_DELAY_MS + WATCHDOG_TICK_MS,
                WATCHDOG_START_DELAY_MS + WATCHDOG_TICK_MS * 2,
                WATCHDOG_START_DELAY_MS + WATCHDOG_TICK_MS * 3,
            ),
            host.askedAt,
        )
        job.cancel()
    }

    @Test
    fun `упавший процесс завершает цикл`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { _, _ ->
            healthy(processAlive = false, restartAttempts = 2)
        }
        runWatchdogLoop(host)

        assertEquals(listOf("crashed:4000"), host.events)
        assertEquals("цикл продолжился после решения", 1, host.askedAt.size)
    }

    @Test
    fun `остановка снаружи прекращает опрос`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { _, _ -> healthy() }
        val job = launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + 1)
        assertEquals(1, host.askedAt.size)
        host.running = false
        advanceTimeBy(WATCHDOG_TICK_MS * 5)
        assertEquals("опрос продолжился после остановки", 1, host.askedAt.size)
        job.cancel()
    }

    /**
     * Первый тик без воркеров только запоминает момент — и в следующий раз цикл
     * обязан предъявить именно его, иначе отсчёт девяноста секунд никогда не
     * начнётся и зомби не будет замечен.
     */
    @Test
    fun `момент пропажи воркеров запоминается и предъявляется дальше`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { zeroSince, _ ->
            healthy(activeWorkers = 0, zeroWorkersSince = zeroSince)
        }
        val job = launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + WATCHDOG_TICK_MS + 1)
        assertEquals(listOf(0L, WATCHDOG_START_DELAY_MS), host.seenZeroWorkersSince)
        assertTrue("решение принято на первом же тике", host.events.isEmpty())
        job.cancel()
    }

    @Test
    fun `через девяносто секунд без воркеров цикл объявляет зомби`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { zeroSince, _ ->
            healthy(activeWorkers = 0, zeroWorkersSince = zeroSince)
        }
        launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + 90_000 + WATCHDOG_TICK_MS * 2)
        assertEquals(listOf("reconnect:ZOMBIE_PROCESS"), host.events)
    }

    @Test
    fun `вернувшиеся воркеры сбрасывают счётчик попыток`() = runTest {
        var workers = 0
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { zeroSince, _ ->
            healthy(activeWorkers = workers, zeroWorkersSince = zeroSince)
        }
        val job = launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + 1)
        assertTrue("сброс при нуле воркеров", host.events.isEmpty())
        workers = 4
        advanceTimeBy(WATCHDOG_TICK_MS)
        assertEquals(listOf("recovered"), host.events)
        job.cancel()
    }

    /**
     * Упавший процесс не трогает счётчики: его ветка читает restartAttempts,
     * чтобы отсчитать бэкофф. Сброс здесь означал бы, что после падения
     * задержка всегда начинается с секунды, сколько бы раз ни падало.
     */
    @Test
    fun `упавший процесс не сбрасывает счётчик, даже если воркеры ещё числятся`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { _, _ ->
            healthy(processAlive = false, activeWorkers = 4, restartAttempts = 3)
        }
        runWatchdogLoop(host)

        assertEquals(listOf("crashed:8000"), host.events)
    }

    @Test
    fun `фатальная ошибка завершает цикл`() = runTest {
        val host = FakeHost(nowProvider = { testScheduler.currentTime }) { zeroSince, now ->
            healthy(
                activeWorkers = 0,
                zeroWorkersSince = if (zeroSince == 0L) now else zeroSince,
                wrapAuthTimeoutCount = 3,
                processStartedAtMs = 1L,
                lastActiveAtMs = 0L,
            )
        }
        launch { runWatchdogLoop(host) }

        advanceTimeBy(WATCHDOG_START_DELAY_MS + 30_001 + WATCHDOG_TICK_MS)
        assertEquals(listOf("fatal"), host.events)
    }
}
