package com.wdtt.client

import androidx.test.core.app.ApplicationProvider
import android.content.Context
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Хранилище отпечатков SSH-хостов на настоящем DataStore под Robolectric.
 * Чистые функции разбора уже покрыты в SshHostKeyTest — здесь проверяется то,
 * чего они не видят: что запись переживает чтение, что адреса не путаются
 * между собой и что «забыть» действительно забывает. Ошибка тут означает либо
 * потерю запомненного ключа (деплой начнёт ругаться на подмену на ровном
 * месте), либо чужой отпечаток на чужом адресе.
 */
@RunWith(RobolectricTestRunner::class)
class KnownHostsStoreTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val store = KnownHostsStore(context)

    @Test
    fun `неизвестный адрес отдаёт пустую строку`() = runBlocking {
        assertEquals("", store.fingerprint("198.51.100.1", 22))
    }

    @Test
    fun `запомненный отпечаток читается обратно`() = runBlocking {
        store.remember("198.51.100.2", 22, "SHA256:aaa")
        assertEquals("SHA256:aaa", store.fingerprint("198.51.100.2", 22))
    }

    @Test
    fun `повторная запись заменяет прежний отпечаток`() = runBlocking {
        store.remember("198.51.100.3", 22, "SHA256:before")
        store.remember("198.51.100.3", 22, "SHA256:after")
        assertEquals("SHA256:after", store.fingerprint("198.51.100.3", 22))
    }

    @Test
    fun `адреса не путаются между собой`() = runBlocking {
        store.remember("198.51.100.4", 22, "SHA256:first")
        store.remember("198.51.100.5", 22, "SHA256:second")
        assertEquals("SHA256:first", store.fingerprint("198.51.100.4", 22))
        assertEquals("SHA256:second", store.fingerprint("198.51.100.5", 22))
    }

    /** Порт входит в ключ: один хост на разных портах — разные записи. */
    @Test
    fun `один хост на разных портах хранится раздельно`() = runBlocking {
        store.remember("198.51.100.6", 22, "SHA256:twentytwo")
        store.remember("198.51.100.6", 2222, "SHA256:twentytwentytwo")
        assertEquals("SHA256:twentytwo", store.fingerprint("198.51.100.6", 22))
        assertEquals("SHA256:twentytwentytwo", store.fingerprint("198.51.100.6", 2222))
    }

    /** Регистр и пробелы из формы ввода не должны заводить вторую запись. */
    @Test
    fun `регистр адреса не создаёт второй записи`() = runBlocking {
        store.remember("EXAMPLE.test", 22, "SHA256:once")
        assertEquals("SHA256:once", store.fingerprint("  example.TEST  ", 22))
    }

    @Test
    fun `забытый отпечаток перестаёт возвращаться`() = runBlocking {
        store.remember("198.51.100.7", 22, "SHA256:temporary")
        store.forget("198.51.100.7", 22)
        assertEquals("", store.fingerprint("198.51.100.7", 22))
    }

    /** Забываем один адрес — соседний остаётся на месте. */
    @Test
    fun `забывание не задевает другие адреса`() = runBlocking {
        store.remember("198.51.100.8", 22, "SHA256:kept")
        store.remember("198.51.100.9", 22, "SHA256:dropped")
        store.forget("198.51.100.9", 22)
        assertEquals("SHA256:kept", store.fingerprint("198.51.100.8", 22))
        assertEquals("", store.fingerprint("198.51.100.9", 22))
    }

    @Test
    fun `забывание неизвестного адреса безвредно`() = runBlocking {
        store.forget("198.51.100.250", 22)
        assertEquals("", store.fingerprint("198.51.100.250", 22))
    }
}
