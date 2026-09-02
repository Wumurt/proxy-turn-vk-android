package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Разбор SHA256SUMS.txt из релиза. Файл делает CI командой
 * sha256sum по файлам каталога dist, поэтому имена в нём
 * идут с префиксом `./`, а разделитель — два пробела.
 */
class AppUpdateChecksumTest {

    private val fullApk = "qwdtt-1.4.4-arm64-v8a.apk"
    private val clientApk = "qwdtt-client-1.4.4-arm64-v8a.apk"
    private val fullHash = "a".repeat(64)
    private val clientHash = "b".repeat(64)
    private val serverHash = "c".repeat(64)

    /** Ровно то, что кладёт в релиз .github/workflows/android-release.yml. */
    private val realSums = """
        $fullHash  ./$fullApk
        $clientHash  ./$clientApk
        $serverHash  ./wdtt-server-1.4.4-linux-amd64
    """.trimIndent()

    @Test
    fun `сумма берётся из строки своего файла`() {
        assertEquals(fullHash, expectedSha256(realSums, fullApk))
    }

    /** Обе сборки лежат в одном релизе, и каждая должна получить свою сумму. */
    @Test
    fun `клиентская сборка не путается с полной`() {
        assertEquals(clientHash, expectedSha256(realSums, clientApk))
        assertEquals(fullHash, expectedSha256(realSums, fullApk))
    }

    /**
     * Имя обязано совпасть целиком. Сопоставление по вхождению подобрало бы
     * строку любого файла, чьё имя лишь оканчивается на искомое, и вернуло бы
     * чужую сумму — здесь такая строка стоит первой.
     */
    @Test
    fun `имя файла сравнивается целиком, а не по вхождению`() {
        val decoyFirst = """
            $clientHash  ./old-$fullApk
            $fullHash  ./$fullApk
        """.trimIndent()
        assertEquals(fullHash, expectedSha256(decoyFirst, fullApk))
    }

    @Test
    fun `имя без префикса точка-слеш тоже разбирается`() {
        assertEquals(fullHash, expectedSha256("$fullHash  $fullApk", fullApk))
    }

    @Test
    fun `бинарный маркер звёздочкой не мешает`() {
        // sha256sum --binary помечает файл звёздочкой перед именем.
        assertEquals(fullHash, expectedSha256("$fullHash *$fullApk", fullApk))
    }

    @Test
    fun `сумма приводится к нижнему регистру`() {
        assertEquals(fullHash, expectedSha256("${fullHash.uppercase()}  ./$fullApk", fullApk))
    }

    @Test
    fun `отсутствующий файл даёт null`() {
        assertNull(expectedSha256(realSums, "qwdtt-9.9.9-x86.apk"))
    }

    @Test
    fun `пустой и мусорный ввод дают null`() {
        assertNull(expectedSha256("", fullApk))
        assertNull(expectedSha256("<html>404</html>", fullApk))
    }

    @Test
    fun `строка с некорректной суммой игнорируется`() {
        assertNull(expectedSha256("нехеш  ./$fullApk", fullApk))
        assertNull(expectedSha256("${"a".repeat(63)}  ./$fullApk", fullApk))
        assertNull(expectedSha256("${"z".repeat(64)}  ./$fullApk", fullApk))
    }

    @Test
    fun `пустые строки и хвостовые пробелы не ломают разбор`() {
        val messy = "\n\n$fullHash  ./$fullApk   \n\n"
        assertEquals(fullHash, expectedSha256(messy, fullApk))
    }

    /**
     * Дословный кусок SHA256SUMS.txt из релиза v1.4.4 — разбор проверяется не
     * только на выдуманной фикстуре, но и на том, что CI действительно кладёт
     * в релиз. Если формат когда-нибудь поедет, ронять должно здесь.
     */
    @Test
    fun `настоящий файл релиза разбирается`() {
        val real = """
            495184d84118042ee394f8947997760c3d355bf329b0e257329fd75561189640  ./qwdtt-1.4.4-arm64-v8a.apk
            3ab7cd01a2d9257684d1f64ed60772fba604da078f380fa2f6af820a87cd905b  ./qwdtt-1.4.4-universal.apk
            6babcb85216dbfc8638a0a621e46998c645ac9f1a7d31445cb3fe0d9ce4d3d29  ./qwdtt-client-1.4.4-arm64-v8a.apk
        """.trimIndent()
        assertEquals(
            "3ab7cd01a2d9257684d1f64ed60772fba604da078f380fa2f6af820a87cd905b",
            expectedSha256(real, "qwdtt-1.4.4-universal.apk")
        )
        assertEquals(
            "6babcb85216dbfc8638a0a621e46998c645ac9f1a7d31445cb3fe0d9ce4d3d29",
            expectedSha256(real, "qwdtt-client-1.4.4-arm64-v8a.apk")
        )
        assertNull(expectedSha256(real, "qwdtt-1.4.4-x86_64.apk"))
    }

    @Test
    fun `совпадение сумм проблемой не считается`() {
        assertNull(checksumProblem(expected = fullHash, actual = fullHash))
    }

    @Test
    fun `регистр при сравнении не важен`() {
        assertNull(checksumProblem(expected = fullHash.uppercase(), actual = fullHash))
    }

    @Test
    fun `расхождение сумм названо обеими суммами`() {
        val message = checksumProblem(expected = fullHash, actual = clientHash).orEmpty()
        assertTrue("нет ожидаемой суммы: $message", message.contains(fullHash))
        assertTrue("нет фактической суммы: $message", message.contains(clientHash))
    }

    /**
     * Без суммы проверять нечем. Молча ставить непроверенный APK — значит
     * оставить проверку только на бумаге: тому, кто может подменить файл,
     * достаточно убрать SHA256SUMS.txt из ответа.
     */
    @Test
    fun `отсутствие суммы в релизе останавливает установку`() {
        assertNotNull(checksumProblem(expected = null, actual = fullHash))
    }

    @Test
    fun `сумма файла считается по SHA-256`() {
        val file = File.createTempFile("sha256", ".bin")
        try {
            file.writeBytes("abc".toByteArray())
            assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                sha256OfFile(file)
            )
        } finally {
            file.delete()
        }
    }

    @Test
    fun `сумма пустого файла — известная константа`() {
        val file = File.createTempFile("sha256empty", ".bin")
        try {
            assertEquals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                sha256OfFile(file)
            )
        } finally {
            file.delete()
        }
    }
}
