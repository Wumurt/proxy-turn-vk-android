package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Загрузка обновления обрывается на середине чаще, чем кажется: мобильная сеть,
 * заснувший экран, смена Wi-Fi на LTE. Оборванный APK доезжает до установщика
 * как готовый, и система отвечает невнятным «Приложение не установлено».
 */
class AppUpdateDownloadTest {

    @Test
    fun `размер совпал с объявленным`() {
        assertNull(incompleteDownloadMessage(expectedBytes = 19_000_000, receivedBytes = 19_000_000))
    }

    @Test
    fun `недокачанный файл описан с обоими размерами`() {
        val message = incompleteDownloadMessage(expectedBytes = 19_000_000, receivedBytes = 4_200_000)
        assertNotNull("оборванная загрузка выдана за успешную", message)
        val text = message.orEmpty()
        assertTrue("в сообщении нет фактического размера: $text", text.contains("4200000"))
        assertTrue("в сообщении нет ожидаемого размера: $text", text.contains("19000000"))
    }

    @Test
    fun `нехватка одного байта тоже считается обрывом`() {
        assertNotNull(incompleteDownloadMessage(expectedBytes = 19_000_000, receivedBytes = 18_999_999))
    }

    /**
     * Content-Length может отсутствовать (chunked) — тогда contentLength даёт -1,
     * и сверять нечего. Проверка без этой оговорки завалила бы вообще каждую
     * такую загрузку, то есть была бы хуже её отсутствия.
     */
    @Test
    fun `неизвестный размер не считается обрывом`() {
        assertNull(incompleteDownloadMessage(expectedBytes = -1, receivedBytes = 19_000_000))
        assertNull(incompleteDownloadMessage(expectedBytes = 0, receivedBytes = 19_000_000))
    }

    @Test
    fun `пустой ответ при неизвестном размере не проходит как файл`() {
        // Сверять нечего, но нулевой файл установщику отдавать бессмысленно.
        assertNotNull(incompleteDownloadMessage(expectedBytes = -1, receivedBytes = 0))
    }

    /**
     * Прислали больше, чем объявили: HttpURLConnection обычно обрезает поток по
     * Content-Length, так что расхождение означает, что происходит что-то не то.
     */
    @Test
    fun `лишние байты сверх объявленного тоже отвергаются`() {
        assertNotNull(incompleteDownloadMessage(expectedBytes = 19_000_000, receivedBytes = 19_000_001))
    }

    @Test
    fun `сообщение не тащит за собой перевод строки`() {
        val message = incompleteDownloadMessage(expectedBytes = 100, receivedBytes = 10).orEmpty()
        assertEquals(message.trim(), message)
        assertTrue(message.isNotBlank())
    }
}
