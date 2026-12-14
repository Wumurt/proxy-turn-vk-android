package com.wdtt.client

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.CancellationException
import java.io.BufferedReader
import java.io.InputStreamReader

object PingHelper {
    private val teamsPingLock = Mutex()
    val pingResults = androidx.compose.runtime.mutableStateMapOf<String, Long>()
    val pingingState = androidx.compose.runtime.mutableStateMapOf<String, Boolean>()

    /**
     * Executes a ping command via the proxy-turn-vk Go binary in -ping-only mode.
     * Returns the latency in milliseconds, or -1 if it fails or times out.
     */
    suspend fun measurePing(context: android.content.Context, profile: ConnectionProfile): Long = withContext(Dispatchers.IO) {
        android.util.Log.d("PingHelper", "=== Starting ping for profile: ${profile.id} peer=${profile.peer} ===")
        var process: Process? = null
        val store = SettingsStore(context)
        val teams = store.vkAuthMode.first() == SettingsStore.VK_TEAMS
        if (teams) teamsPingLock.lock()
        try {
            val binaryPath = context.applicationInfo.nativeLibraryDir + "/libclient.so"
            val binaryFile = java.io.File(binaryPath)
            if (!binaryFile.exists()) {
                android.util.Log.e("PingHelper", "Binary not found at $binaryPath")
                return@withContext -1L
            }
            android.util.Log.d("PingHelper", "Binary exists: ${binaryFile.canExecute()}")

            val firstHash = profile.vkHashes.split(Regex("[,\\s]+"))
                .firstOrNull { it.isNotBlank() }.orEmpty()
            if (!teams && firstHash.isBlank()) return@withContext -1L
            val manualPorts = store.manualPortsEnabled.first()
            val defaultPort = if (manualPorts) store.serverDtlsPort.first() else 56000
            val peerWithPort = PeerAddress.ensurePort(profile.peer, defaultPort)

            val goDnsArg = store.resolveGoDnsArg()
            val cmd = mutableListOf(
                binaryPath,
                "-ping-only",
                "-peer", peerWithPort,
                "-password", profile.password,
                "-go-dns", goDnsArg,
            )
            if (teams) {
                val pingCache = store.teamsCacheFile().resolveSibling("vk-teams-ping.json")
                cmd += listOf("-vk-auth", SettingsStore.VK_TEAMS, "-teams-cache", pingCache.absolutePath)
            } else {
                cmd += listOf("-vk", firstHash)
            }
            NetworkDns.current(context).takeIf { it.isNotEmpty() }?.let {
                cmd += listOf("-dns-fallback", it.joinToString(","))
            }
            android.util.Log.d("PingHelper", "Command: ${cmd.joinToString(" ") { if (it == profile.password) "***" else it }}")

            val processBuilder = ProcessBuilder(cmd)
            processBuilder.directory(context.filesDir)
            processBuilder.redirectErrorStream(true) // Merge stderr into stdout
            val env = processBuilder.environment()
            env["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir

            val pingProcess = processBuilder.start()
            process = pingProcess
            android.util.Log.d("PingHelper", "Process started, reading output...")

            var timeMs = -1L

            // Read merged stdout+stderr synchronously (since redirectErrorStream=true)
            val reader = BufferedReader(InputStreamReader(pingProcess.inputStream))
            launch(Dispatchers.IO) {
                try {
                    reader.forEachLine { line ->
                        android.util.Log.d("PingHelper", "OUTPUT: $line")
                        if (line.startsWith("PING_RESULT|")) {
                            val timeStr = line.substringAfter("PING_RESULT|").trim()
                            timeMs = timeStr.toLongOrNull() ?: -1L
                        } else if (line.startsWith("PING_ERROR|")) {
                            android.util.Log.e("PingHelper", "PING_ERROR: $line")
                        }
                    }
                } catch (e: Exception) {
                    android.util.Log.e("PingHelper", "Error reading output", e)
                }
            }

            // Wait for process with timeout
            var exitVal = -1
            try {
                withTimeout(20000L) { // 20 seconds - enough for VK cred fetch + DTLS handshake
                    while (pingProcess.isAlive) {
                        delay(100)
                    }
                }
                exitVal = pingProcess.exitValue()
                // Give output reader a moment to finish
                delay(200)
            } catch (e: TimeoutCancellationException) {
                pingProcess.destroyForcibly()
                android.util.Log.e("PingHelper", "Ping process timed out after 20s")
            }

            android.util.Log.d("PingHelper", "Process finished: exitVal=$exitVal timeMs=$timeMs")

            if (timeMs != -1L) {
                return@withContext timeMs
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            android.util.Log.e("PingHelper", "Exception during ping", e)
        } finally {
            process?.takeIf { it.isAlive }?.destroyForcibly()
            if (teams) teamsPingLock.unlock()
        }
        return@withContext -1L
    }
}
