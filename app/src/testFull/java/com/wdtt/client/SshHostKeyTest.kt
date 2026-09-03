package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Отпечаток ключа хоста и решение о доверии.
 *
 * Формат намеренно тот же, что показывает OpenSSH и консоль хостера:
 * SHA256 от blob'а ключа, base64 без паддинга. Пользователь должен иметь
 * возможность сверить строку глазами, не конвертируя ничего.
 */
class SshHostKeyTest {

    // Эталоны посчитаны независимо: sha256 + base64 без паддинга.
    @Test
    fun `отпечаток совпадает с форматом OpenSSH`() {
        assertEquals(
            "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0",
            sshKeyFingerprint("abc".toByteArray())
        )
    }

    @Test
    fun `пустой blob тоже даёт корректный отпечаток`() {
        assertEquals(
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            sshKeyFingerprint(ByteArray(0))
        )
    }

    @Test
    fun `отпечаток бинарного ключа считается по всем байтам`() {
        assertEquals(
            "SHA256:MwmEfO5FS0+Z3P6P3FURp7oWjOC25WhO9z+QMNAJuLU",
            sshKeyFingerprint(ByteArray(51) { it.toByte() })
        )
    }

    /** Паддинг '=' OpenSSH не печатает; лишний символ сломает сверку глазами. */
    @Test
    fun `в отпечатке нет паддинга`() {
        val fingerprint = sshKeyFingerprint("abc".toByteArray())
        assertTrue(fingerprint.startsWith("SHA256:"))
        assertFalse("паддинг остался: $fingerprint", fingerprint.contains("="))
    }

    @Test
    fun `разные ключи дают разные отпечатки`() {
        assertNotEquals(
            sshKeyFingerprint("key-one".toByteArray()),
            sshKeyFingerprint("key-two".toByteArray())
        )
    }

    @Test
    fun `неизвестный хост — первое знакомство`() {
        assertEquals(HostKeyVerdict.FirstContact, hostKeyVerdict(null, "SHA256:aaa"))
    }

    /** В DataStore отсутствующее значение читается как пустая строка, не как null. */
    @Test
    fun `пустая строка означает, что ключ не сохранён`() {
        assertEquals(HostKeyVerdict.FirstContact, hostKeyVerdict("", "SHA256:aaa"))
        assertEquals(HostKeyVerdict.FirstContact, hostKeyVerdict("   ", "SHA256:aaa"))
    }

    @Test
    fun `совпадение — доверяем`() {
        assertEquals(HostKeyVerdict.Trusted, hostKeyVerdict("SHA256:aaa", "SHA256:aaa"))
    }

    @Test
    fun `расхождение — отказ`() {
        assertEquals(HostKeyVerdict.Changed, hostKeyVerdict("SHA256:aaa", "SHA256:bbb"))
    }

    /**
     * base64 регистрозависим: «aaa» и «AAA» — разные ключи. Сравнение через
     * equalsIgnoreCase считало бы подменённый ключ своим.
     */
    @Test
    fun `сравнение регистрозависимо`() {
        assertEquals(HostKeyVerdict.Changed, hostKeyVerdict("SHA256:aaa", "SHA256:AAA"))
    }

    @Test
    fun `пробелы вокруг сохранённого значения не мешают`() {
        assertEquals(HostKeyVerdict.Trusted, hostKeyVerdict("  SHA256:aaa\n", "SHA256:aaa"))
    }

    @Test
    fun `пробелы вокруг наблюдённого значения не мешают`() {
        assertEquals(HostKeyVerdict.Trusted, hostKeyVerdict("SHA256:aaa", " SHA256:aaa\n"))
    }

    @Test
    fun `адрес нормализуется по хосту и порту`() {
        assertEquals("example.com:22", knownHostId("example.com", 22))
        assertEquals("example.com:2222", knownHostId("example.com", 2222))
        assertEquals("203.0.113.10:22", knownHostId("203.0.113.10", 22))
    }

    /** Регистр и пробелы приходят из формы ввода, ключ хранилища должен быть один. */
    @Test
    fun `регистр и пробелы адреса не создают второй записи`() {
        assertEquals(knownHostId("example.com", 22), knownHostId("  EXAMPLE.com  ", 22))
    }

    @Test
    fun `разные порты — разные записи`() {
        assertNotEquals(knownHostId("example.com", 22), knownHostId("example.com", 2222))
    }

    /** Пустой наблюдённый отпечаток доверием не считается ни при каком сохранённом. */
    @Test
    fun `пустой наблюдённый отпечаток не проходит`() {
        assertEquals(HostKeyVerdict.Changed, hostKeyVerdict("SHA256:aaa", ""))
    }
}
