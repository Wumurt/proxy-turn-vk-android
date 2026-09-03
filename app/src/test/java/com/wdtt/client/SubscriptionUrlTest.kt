package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * По подписке приезжает список ConnectionProfile, а в нём peer и password —
 * то есть ответ на вопрос, через какой сервер и с каким паролем пойдёт весь
 * трафик. Открытый канал здесь означает, что подменивший ответ уводит туннель
 * через себя, поэтому https обязателен.
 */
class SubscriptionUrlTest {

    @Test
    fun `https принимается`() {
        assertNull(subscriptionUrlProblem("https://example.com/sub.json"))
    }

    @Test
    fun `регистр схемы не важен`() {
        assertNull(subscriptionUrlProblem("HTTPS://example.com/sub.json"))
        assertNull(subscriptionUrlProblem("HtTpS://example.com/sub.json"))
    }

    @Test
    fun `пробелы по краям обрезаются`() {
        assertNull(subscriptionUrlProblem("  https://example.com/sub.json\n"))
    }

    @Test
    fun `http отвергается с указанием на https`() {
        val message = subscriptionUrlProblem("http://example.com/sub.json").orEmpty()
        assertTrue("сообщение не называет https: $message", message.contains("https"))
    }

    @Test
    fun `http в верхнем регистре тоже отвергается`() {
        assertNotNull(subscriptionUrlProblem("HTTP://example.com/sub.json"))
    }

    /**
     * Ловушка: реализация через contains("https://") пропустила бы открытый
     * адрес, у которого https упомянут в параметре запроса. Схему определяет
     * только начало строки.
     */
    @Test
    fun `https внутри http-адреса не делает его безопасным`() {
        assertNotNull(subscriptionUrlProblem("http://evil.example/?u=https://ok.example"))
        assertNotNull(subscriptionUrlProblem("http://https.example/sub.json"))
    }

    @Test
    fun `адрес без схемы отвергается`() {
        assertNotNull(subscriptionUrlProblem("example.com/sub.json"))
    }

    @Test
    fun `чужие схемы отвергаются`() {
        assertNotNull(subscriptionUrlProblem("ftp://example.com/sub.json"))
        assertNotNull(subscriptionUrlProblem("file:///etc/passwd"))
        assertNotNull(subscriptionUrlProblem("qwdtt://example.com"))
    }

    /** Одна косая черта вместо двух — не https-адрес. */
    @Test
    fun `искажённая схема отвергается`() {
        assertNotNull(subscriptionUrlProblem("https:/example.com/sub.json"))
        assertNotNull(subscriptionUrlProblem("https:example.com/sub.json"))
    }

    /**
     * Пустой адрес отвергла бы и проверка схемы, но говорить человеку, который
     * оставил поле пустым, «адрес должен начинаться с https://» бессмысленно.
     * Поэтому проверяется не факт отказа, а причина.
     */
    @Test
    fun `пустой адрес отвергается как незаполненный, а не как небезопасный`() {
        for (blank in listOf("", "   ", "\n")) {
            val message = subscriptionUrlProblem(blank).orEmpty()
            assertTrue("пустой адрес принят", message.isNotBlank())
            assertTrue("сообщение про схему вместо незаполненного поля: $message",
                message.contains("не указан"))
        }
    }

    @Test
    fun `сообщение пригодно для показа`() {
        val message = subscriptionUrlProblem("http://example.com").orEmpty()
        assertTrue(message.isNotBlank())
        assertEquals(message.trim(), message)
    }
}
