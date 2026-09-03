package com.wdtt.client

import java.security.MessageDigest
import java.util.Base64

/**
 * Отпечаток ключа хоста в формате OpenSSH: SHA-256 от blob'а ключа, base64 без
 * паддинга. Ровно то, что печатает `ssh-keygen -lf` и показывает консоль
 * хостера, — строку должно быть можно сверить глазами, ничего не конвертируя.
 */
internal fun sshKeyFingerprint(keyBlob: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(keyBlob)
    return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest)
}

internal enum class HostKeyVerdict {
    /** Про этот адрес мы ещё ничего не знаем — предъявленный ключ запоминается. */
    FirstContact,

    /** Ключ тот же, что запомнили. */
    Trusted,

    /** Ключ другой: сервер переустановлен либо на том конце не он. */
    Changed,
}

/**
 * Решение о доверии. Пустое сохранённое значение означает «ничего не знаем»:
 * в DataStore отсутствующий ключ читается как пустая строка, а не как null.
 */
internal fun hostKeyVerdict(stored: String?, observed: String): HostKeyVerdict {
    val known = stored?.trim().orEmpty()
    if (known.isEmpty()) return HostKeyVerdict.FirstContact
    val seen = observed.trim()
    // base64 регистрозависим: сравнение только точное, никакого ignoreCase.
    return if (known == seen) HostKeyVerdict.Trusted else HostKeyVerdict.Changed
}

/**
 * Ключ записи в known_hosts. Личность SSH-хоста принадлежит адресу, а не
 * карточке сервера: деплой возможен и на адрес, набранный в форме и ещё не
 * сохранённый, а `performUninstall` вообще не знает про [ManagedServer].
 */
internal fun knownHostId(host: String, port: Int): String =
    "${host.trim().lowercase()}:$port"
