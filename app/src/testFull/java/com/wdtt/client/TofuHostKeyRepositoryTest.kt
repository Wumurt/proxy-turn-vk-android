package com.wdtt.client

import com.jcraft.jsch.HostKeyRepository
import com.wdtt.client.ui.TofuHostKeyRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Стык чистой логики с JSch. Ошибка здесь стоит дорого в обе стороны: вернуть
 * не-OK при первом знакомстве — сломать вообще все первые деплои (JSch со
 * StrictHostKeyChecking=yes отвечает «reject HostKey»), вернуть OK на
 * изменившийся ключ — пропустить подменённый хост.
 */
class TofuHostKeyRepositoryTest {

    private val keyBlob = "ssh-ed25519 host key blob".toByteArray()
    private val keyFingerprint = sshKeyFingerprint(keyBlob)

    @Test
    fun `неизвестный хост принимается и запоминается`() {
        val repo = TofuHostKeyRepository("")
        assertEquals(HostKeyRepository.OK, repo.check("203.0.113.10", keyBlob))
        assertEquals(keyFingerprint, repo.observed)
        assertFalse(repo.changed)
    }

    @Test
    fun `совпавший ключ принимается`() {
        val repo = TofuHostKeyRepository(keyFingerprint)
        assertEquals(HostKeyRepository.OK, repo.check("203.0.113.10", keyBlob))
        assertFalse(repo.changed)
    }

    @Test
    fun `изменившийся ключ отвергается`() {
        val repo = TofuHostKeyRepository(sshKeyFingerprint("другой ключ".toByteArray()))
        assertEquals(HostKeyRepository.CHANGED, repo.check("203.0.113.10", keyBlob))
        assertTrue(repo.changed)
        // Отпечаток предъявленного ключа нужен для сообщения «был / стал».
        assertEquals(keyFingerprint, repo.observed)
    }

    /** Репозиторий ничего не хранит сам: решение о сохранении принимает вызывающий. */
    @Test
    fun `репозиторий не выдаёт себя за known_hosts`() {
        val repo = TofuHostKeyRepository("")
        assertEquals(0, repo.getHostKey().size)
        assertEquals(0, repo.getHostKey("203.0.113.10", "ssh-ed25519").size)
    }
}
