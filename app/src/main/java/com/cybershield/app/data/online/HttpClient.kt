package com.cybershield.app.data.online

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import javax.inject.Inject
import javax.inject.Singleton
import com.cybershield.app.data.repository.IoDispatcher

data class HttpResponse(val code: Int, val body: String, val location: String?)

/**
 * Minimal HTTPS client on HttpURLConnection, so no extra networking library is bundled.
 * Cookies are never stored or sent, and plain HTTP is refused by the network security config.
 */
@Singleton
class HttpClient @Inject constructor(
    @IoDispatcher private val io: CoroutineDispatcher,
) {
    suspend fun request(
        url: String,
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        followRedirects: Boolean = true,
        readBody: Boolean = true,
        timeoutMillis: Int = 10_000,
        maxBodyChars: Int = 2_000_000,
    ): HttpResponse = withContext(io) {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = followRedirects
            connectTimeout = timeoutMillis
            readTimeout = timeoutMillis
            useCaches = false
            setRequestProperty("User-Agent", USER_AGENT)
            setRequestProperty("Accept", "application/json, */*;q=0.5")
            headers.forEach { (name, value) -> setRequestProperty(name, value) }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val text = if (readBody && method != "HEAD") {
                val stream = if (code >= 400) connection.errorStream else connection.inputStream
                stream?.bufferedReader()?.use { reader ->
                    val buffer = CharArray(8192)
                    val out = StringBuilder()
                    while (out.length < maxBodyChars) {
                        val n = reader.read(buffer)
                        if (n < 0) break
                        out.appendRange(buffer, 0, n)
                    }
                    out.toString()
                }.orEmpty()
            } else {
                ""
            }
            HttpResponse(code, text, connection.getHeaderField("Location"))
        } catch (error: IOException) {
            throw error
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        const val USER_AGENT = "CyberShield/1.0 (Android)"
    }
}
