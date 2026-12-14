package io.github.feg55.zarp.net

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

data class AppRelease(val version: String, val page: String)

internal object AppUpdates {
    private const val repository = "ZarpVPN/Zarp-Android"
    private const val responseLimit = 1024 * 1024
    private val stableTag = Regex("v?([0-9]+\\.[0-9]+\\.[0-9]+)")
    private val installedVersion = Regex("v?([0-9]+\\.[0-9]+\\.[0-9]+)(-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?")

    fun newerThan(installed: String, tag: String): AppRelease? {
        val current = installedVersion.matchEntire(installed) ?: return null
        val latest = stableTag.matchEntire(tag) ?: return null
        val currentParts = parts(current.groupValues[1]) ?: return null
        val latestParts = parts(latest.groupValues[1]) ?: return null
        val differing = currentParts.indices.firstOrNull { currentParts[it] != latestParts[it] }
        val newer = if (differing == null) current.groups[2] != null else latestParts[differing] > currentParts[differing]
        return if (newer) AppRelease(latest.groupValues[1], "https://github.com/$repository/releases/tag/$tag") else null
    }

    private fun parts(version: String): List<Int>? {
        val numbers = version.split('.').mapNotNull { it.toIntOrNull() }
        return numbers.takeIf { it.size == 3 }
    }

    suspend fun check(installed: String): AppRelease? = withContext(Dispatchers.IO) {
        if (!installedVersion.matches(installed)) return@withContext null
        try {
            val connection = URI("https://api.github.com/repos/$repository/releases/latest").toURL().openConnection() as HttpURLConnection
            try {
                connection.connectTimeout = 5_000
                connection.readTimeout = 5_000
                connection.instanceFollowRedirects = false
                connection.setRequestProperty("User-Agent", "Zarp-Android")
                connection.setRequestProperty("Accept", "application/vnd.github+json")
                if (connection.responseCode != HttpURLConnection.HTTP_OK) return@withContext null
                val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    val content = StringBuilder()
                    val buffer = CharArray(4096)
                    while (true) {
                        val read = reader.read(buffer)
                        if (read < 0) break
                        if (content.length + read > responseLimit) return@withContext null
                        content.append(buffer, 0, read)
                    }
                    content.toString()
                }
                val release = Json.parseToJsonElement(body).jsonObject
                if (release["draft"]?.jsonPrimitive?.booleanOrNull != false ||
                    release["prerelease"]?.jsonPrimitive?.booleanOrNull != false) return@withContext null
                release["tag_name"]?.jsonPrimitive?.contentOrNull?.let { newerThan(installed, it) }
            } finally {
                connection.disconnect()
            }
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
