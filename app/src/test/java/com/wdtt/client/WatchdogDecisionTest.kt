package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Watchdog — единственное, что замечает мёртвый или зависший туннель: сам
 * Go-процесс о своих бедах не сообщает. Ошибка здесь либо оставляет человека
 * без связи (решение не принято), либо рвёт рабочее соединение и крутит
 * бесконечные переподключения (решение принято зря). Проверяются пороги,
 * порядок веток и сквозное «идёт капча — не трогать», потому что все три
 * ошибки выглядят одинаково безобидно в коде.
 */
class WatchdogDecisionTest {

    private val now = 1_700_000_000_000L

    /**
     * Здоровое состояние: процесс жив, воркеры работают, статистика свежая.
     * Каждый тест портит ровно одно поле, чтобы было видно, что решение
     * приняла именно эта причина.
     */
    private fun healthy(
        processAlive: Boolean = true,
        activeWorkers: Int = 4,
        zeroWorkersSince: Long = 0L,
        restartAttempts: Int = 0,
        maxRestartBackoffSec: Int = 30,
        wrapAuthTimeoutCount: Int = 0,
        processStartedAtMs: Long = now - 300_000,
        lastActiveAtMs: Long = now - 5_000,
        lastStatsReceivedAtMs: Long = now - 3_000,
        captchaPending: Boolean = false,
    ) = WatchdogSnapshot(
        processAlive = processAlive,
        activeWorkers = activeWorkers,
        zeroWorkersSince = zeroWorkersSince,
        restartAttempts = restartAttempts,
        maxRestartBackoffSec = maxRestartBackoffSec,
        wrapAuthTimeoutCount = wrapAuthTimeoutCount,
        processStartedAtMs = processStartedAtMs,
        lastActiveAtMs = lastActiveAtMs,
        lastStatsReceivedAtMs = lastStatsReceivedAtMs,
        captchaPending = captchaPending,
    )

    private fun decide(snapshot: WatchdogSnapshot) = decideWatchdogAction(snapshot, now)

    // ──────── процесс жив и здоров ────────

    @Test
    fun `здоровое соединение не трогаем`() {
        assertEquals(WatchdogAction.Wait, decide(healthy()))
    }

    // ──────── процесс упал ────────

    @Test
    fun `упавший процесс перезапускается`() {
        assertEquals(
            WatchdogAction.RestartAfterBackoff(1_000L),
            decide(healthy(processAlive = false)),
        )
    }

    /**
     * Бэкофф удваивается: перезапускать упавший процесс раз в секунду до
     * бесконечности — значит держать телефон в цикле стартов, когда причина
     * падения никуда не делась (нет сети, сервер лежит).
     */
    @Test
    fun `задержка удваивается с каждой попыткой`() {
        val expected = mapOf(0 to 1_000L, 1 to 2_000L, 2 to 4_000L, 3 to 8_000L, 4 to 16_000L)
        for ((attempts, backoffMs) in expected) {
            assertEquals(
                "попытка $attempts",
                WatchdogAction.RestartAfterBackoff(backoffMs),
                decide(healthy(processAlive = false, restartAttempts = attempts)),
            )
        }
    }

    /**
     * Потолок обязателен с другой стороны: 2^n секунд через десяток попыток
     * означает, что вернувшуюся сеть приложение заметит через часы.
     */
    @Test
    fun `задержка упирается в потолок`() {
        for (attempts in listOf(5, 6, 20, 1_000)) {
            assertEquals(
                "попытка $attempts",
                WatchdogAction.RestartAfterBackoff(30_000L),
                decide(healthy(processAlive = false, restartAttempts = attempts)),
            )
        }
    }

    /** Потолок — именно maxRestartBackoffSec, а не зашитые 30 секунд. */
    @Test
    fun `потолок берётся из настройки`() {
        assertEquals(
            WatchdogAction.RestartAfterBackoff(5_000L),
            decide(healthy(processAlive = false, restartAttempts = 9, maxRestartBackoffSec = 5)),
        )
        assertEquals(
            WatchdogAction.RestartAfterBackoff(4_000L),
            decide(healthy(processAlive = false, restartAttempts = 2, maxRestartBackoffSec = 5)),
        )
    }

    /**
     * Мёртвый процесс проверяется первым: у него нет ни воркеров, ни
     * статистики, так что любая другая ветка тоже «сработала бы» — и человек
     * увидел бы в логе выдуманную причину вместо упавшего процесса.
     */
    @Test
    fun `падение процесса важнее остальных причин`() {
        val action = decide(
            healthy(
                processAlive = false,
                activeWorkers = 0,
                zeroWorkersSince = now - 500_000,
                wrapAuthTimeoutCount = 9,
                lastActiveAtMs = 0L,
                lastStatsReceivedAtMs = now - 500_000,
                captchaPending = true,
            )
        )
        assertEquals(WatchdogAction.RestartAfterBackoff(1_000L), action)
    }

    // ──────── ноль воркеров ────────

    /**
     * Первый тик без воркеров ничего не решает: момент только запоминается
     * вызывающим кодом. Иначе отсчёт всех «сколько уже нет воркеров» вёлся бы
     * от старта туннеля, и приговор выносился бы раньше срока.
     */
    @Test
    fun `первый тик без воркеров ничего не решает`() {
        val action = decide(
            healthy(
                activeWorkers = 0,
                zeroWorkersSince = 0L,
                wrapAuthTimeoutCount = 9,
                processStartedAtMs = now - 500_000,
                lastActiveAtMs = 0L,
            )
        )
        assertEquals(WatchdogAction.Wait, action)
    }

    @Test
    fun `отсутствие воркеров дольше 90 секунд — зомби`() {
        assertEquals(
            WatchdogAction.Reconnect(WatchdogReconnectReason.ZOMBIE_PROCESS),
            decide(healthy(activeWorkers = 0, zeroWorkersSince = now - 90_001)),
        )
    }

    /** Ровно 90 секунд — ещё не повод: порог строгий. */
    @Test
    fun `ровно 90 секунд без воркеров — ещё ждём`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(healthy(activeWorkers = 0, zeroWorkersSince = now - 90_000)),
        )
    }

    /** Отрицательное число воркеров — тот же «воркеров нет», а не «есть». */
    @Test
    fun `отрицательное число воркеров считается нулём`() {
        assertEquals(
            WatchdogAction.Reconnect(WatchdogReconnectReason.ZOMBIE_PROCESS),
            decide(healthy(activeWorkers = -1, zeroWorkersSince = now - 90_001)),
        )
    }

    /**
     * Пока человек разгадывает капчу, воркеров и не должно быть. Переподключение
     * в этот момент выбрасывает уже открытую капчу, и цикл повторяется.
     */
    @Test
    fun `капча отменяет вердикт про зомби`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 500_000,
                    captchaPending = true,
                )
            ),
        )
    }

    // ──────── неверный пароль / несовместимый WRAP ────────

    /**
     * Три таймаута WRAP подряд, процесс работает больше 30 секунд, активности
     * не было ни разу — переподключение не поможет, пароль не тот. Здесь
     * watchdog обязан остановиться, а не крутить перезапуски вечно.
     */
    @Test
    fun `три таймаута WRAP без единой активности — фатальная ошибка`() {
        val action = decide(
            healthy(
                activeWorkers = 0,
                zeroWorkersSince = now - 1_000,
                wrapAuthTimeoutCount = 3,
                processStartedAtMs = now - 30_001,
                lastActiveAtMs = 0L,
            )
        )
        assertTrue("ожидалась фатальная ошибка, получено $action", action is WatchdogAction.Fatal)
    }

    /** Сообщение показывают человеку — оно должно называть причину. */
    @Test
    fun `сообщение об ошибке называет пароль и WRAP`() {
        val action = decide(
            healthy(
                activeWorkers = 0,
                zeroWorkersSince = now - 1_000,
                wrapAuthTimeoutCount = 3,
                processStartedAtMs = now - 30_001,
                lastActiveAtMs = 0L,
            )
        ) as? WatchdogAction.Fatal
        val message = action?.message.orEmpty()
        assertTrue("нет упоминания пароля: $message", message.contains("пароль"))
        assertTrue("нет упоминания WRAP: $message", message.contains("WRAP"))
    }

    /** Два таймаута — ещё не приговор: WRAP иногда не отвечает с первого раза. */
    @Test
    fun `двух таймаутов WRAP мало для приговора`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 1_000,
                    wrapAuthTimeoutCount = 2,
                    processStartedAtMs = now - 30_001,
                    lastActiveAtMs = 0L,
                )
            ),
        )
    }

    /**
     * Первые 30 секунд после старта процесса — время на handshake. Приговор
     * раньше срока означает «неверный пароль» на медленной сети.
     */
    @Test
    fun `ровно 30 секунд после старта — ещё рано судить`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 1_000,
                    wrapAuthTimeoutCount = 5,
                    processStartedAtMs = now - 30_000,
                    lastActiveAtMs = 0L,
                )
            ),
        )
    }

    /** Без известного момента старта возраст процесса неизвестен — судить нечем. */
    @Test
    fun `без времени старта процесса приговор не выносится`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 1_000,
                    wrapAuthTimeoutCount = 5,
                    processStartedAtMs = 0L,
                    lastActiveAtMs = 0L,
                )
            ),
        )
    }

    /**
     * Если активность когда-то была, пароль заведомо верный, и обвинять его
     * нельзя: воркеры отвалились по другой причине, лечится переподключением.
     */
    @Test
    fun `бывшая активность снимает обвинение с пароля`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 1_000,
                    wrapAuthTimeoutCount = 5,
                    processStartedAtMs = now - 300_000,
                    lastActiveAtMs = now - 200_000,
                )
            ),
        )
    }

    /** Та же бывшая активность, но воркеров нет уже 90 секунд — это зомби. */
    @Test
    fun `бывшая активность оставляет туннель зомби, а не ошибкой пароля`() {
        assertEquals(
            WatchdogAction.Reconnect(WatchdogReconnectReason.ZOMBIE_PROCESS),
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 90_001,
                    wrapAuthTimeoutCount = 5,
                    processStartedAtMs = now - 300_000,
                    lastActiveAtMs = now - 200_000,
                )
            ),
        )
    }

    /** Пока висит капча, воркеров нет законно — пароль тут ни при чём. */
    @Test
    fun `капча отменяет вердикт про пароль`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 0,
                    zeroWorkersSince = now - 1_000,
                    wrapAuthTimeoutCount = 5,
                    processStartedAtMs = now - 30_001,
                    lastActiveAtMs = 0L,
                    captchaPending = true,
                )
            ),
        )
    }

    /**
     * Оба условия выполняются одновременно почти всегда: к 90 секундам без
     * воркеров процесс давно старше 30 секунд. Проверка пароля обязана идти
     * первой, иначе человек будет бесконечно переподключаться с неверным
     * паролем и никогда не увидит, что дело в нём.
     */
    @Test
    fun `неверный пароль важнее зомби`() {
        val action = decide(
            healthy(
                activeWorkers = 0,
                zeroWorkersSince = now - 200_000,
                wrapAuthTimeoutCount = 5,
                processStartedAtMs = now - 300_000,
                lastActiveAtMs = 0L,
            )
        )
        assertTrue("ожидалась фатальная ошибка, получено $action", action is WatchdogAction.Fatal)
    }

    // ──────── воркеры есть, но статистика встала ────────

    @Test
    fun `молчание воркеров дольше 90 секунд — переподключение`() {
        assertEquals(
            WatchdogAction.Reconnect(WatchdogReconnectReason.STALE_STATS),
            decide(
                healthy(
                    processStartedAtMs = now - 300_000,
                    lastStatsReceivedAtMs = now - 90_001,
                )
            ),
        )
    }

    /** Порог строгий: ровно 90 секунд молчания — ещё не повод рвать связь. */
    @Test
    fun `ровно 90 секунд молчания — ещё ждём`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = now - 300_000,
                    lastStatsReceivedAtMs = now - 90_000,
                )
            ),
        )
    }

    /**
     * Первые две минуты жизни процесса статистики может не быть просто потому,
     * что соединение ещё поднимается. Переподключение в этот момент не даёт
     * туннелю ни одного шанса встать.
     */
    @Test
    fun `в первые 120 секунд молчание не считается`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = now - 120_000,
                    lastStatsReceivedAtMs = now - 500_000,
                )
            ),
        )
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = now - 119_000,
                    lastStatsReceivedAtMs = now - 500_000,
                )
            ),
        )
    }

    /** Сразу после льготных двух минут молчание уже считается. */
    @Test
    fun `сразу после 120 секунд молчание уже считается`() {
        assertEquals(
            WatchdogAction.Reconnect(WatchdogReconnectReason.STALE_STATS),
            decide(
                healthy(
                    processStartedAtMs = now - 120_001,
                    lastStatsReceivedAtMs = now - 90_001,
                )
            ),
        )
    }

    /**
     * Нулевой lastStatsReceivedAtMs — это «статистики не было ни разу», а не
     * «молчит с 1970 года»: иначе любой туннель рвался бы через две минуты.
     */
    @Test
    fun `ни одной статистики — не повод рвать связь`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = now - 300_000,
                    lastStatsReceivedAtMs = 0L,
                )
            ),
        )
    }

    /** Без известного момента старта льготные две минуты отсчитать не от чего. */
    @Test
    fun `без времени старта процесса молчание не считается`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = 0L,
                    lastStatsReceivedAtMs = now - 500_000,
                )
            ),
        )
    }

    @Test
    fun `капча отменяет вердикт про зависшее соединение`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    processStartedAtMs = now - 300_000,
                    lastStatsReceivedAtMs = now - 500_000,
                    captchaPending = true,
                )
            ),
        )
    }

    /**
     * Пока воркеры живы, счётчики нулевого периода к делу не относятся:
     * zeroWorkersSince остаётся от прошлого простоя, и ветки про зомби и
     * пароль не должны срабатывать по нему задним числом.
     */
    @Test
    fun `при живых воркерах старый простой ничего не решает`() {
        assertEquals(
            WatchdogAction.Wait,
            decide(
                healthy(
                    activeWorkers = 1,
                    zeroWorkersSince = now - 500_000,
                    wrapAuthTimeoutCount = 9,
                    processStartedAtMs = now - 300_000,
                    lastActiveAtMs = 0L,
                    lastStatsReceivedAtMs = now - 3_000,
                )
            ),
        )
    }
}
