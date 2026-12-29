package com.cybershield.app.data.online

import android.content.Context
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.model.NormalizedUrl
import com.cybershield.domain.online.DnsSecurityAnswer
import com.cybershield.domain.online.DohWire
import com.cybershield.domain.online.FreeThreatVerdict
import com.cybershield.domain.online.PhishingFeedIndex
import com.cybershield.domain.online.PhishingFeedSource
import com.cybershield.domain.online.SecurityDns
import com.cybershield.domain.online.SecurityResolver
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Free, key-less checks the phone makes by itself. Phishing lists are downloaded whole and matched on
 * the phone, so the link being checked never leaves it. Security DNS lookups send only the domain name.
 */
@Singleton
class FreeThreatLookups @Inject constructor(
    @ApplicationContext private val context: Context,
    private val http: HttpClient,
    private val clock: Clock,
    @IoDispatcher private val io: CoroutineDispatcher,
) {
    private val mutex = Mutex()
    private var index: PhishingFeedIndex? = null
    private var indexBuiltAt = 0L

    suspend fun check(url: NormalizedUrl): FreeThreatVerdict = coroutineScope {
        val domain = DomainUtils.registrableDomain(url.host)
        val dns = if (DomainUtils.isIpAddress(url.host)) {
            null
        } else {
            async { SecurityResolver.entries.associateWith { securityDns(it, url.host) } }
        }
        val lists = async { phishingIndex() }
        FreeThreatVerdict(
            domain = url.unicodeHost.ifEmpty { domain },
            feedMatches = lists.await()?.match(url),
            dns = dns?.await().orEmpty(),
        )
    }

    // ---- Phishing lists --------------------------------------------------------------------------

    /** The lists, refreshed every few hours. Falls back to a recent copy when offline; null if none. */
    private suspend fun phishingIndex(): PhishingFeedIndex? = mutex.withLock {
        val now = clock.now()
        index?.takeIf { now - indexBuiltAt < REFRESH_MILLIS }?.let { return it }

        val texts = coroutineScope {
            PhishingFeedSource.entries.map { source -> async { source to feedText(source, now) } }.awaitAll()
        }.mapNotNull { (source, text) -> text?.let { source to it } }.toMap()
        if (texts.isEmpty()) return index

        val built = withContext(io) { PhishingFeedIndex.build(texts) }
        index = built
        indexBuiltAt = now
        built
    }

    private suspend fun feedText(source: PhishingFeedSource, now: Long): String? {
        val file = File(feedDir(), "${source.name.lowercase()}.txt")
        val age = if (file.isFile) now - file.lastModified() else Long.MAX_VALUE
        if (age < REFRESH_MILLIS) return withContext(io) { file.readText() }

        val downloaded = try {
            val response = http.request(source.url, headers = mapOf("Accept" to "text/plain"), timeoutMillis = 10_000, maxBodyChars = MAX_FEED_CHARS)
            response.body.takeIf { response.code == 200 && it.isNotBlank() }
        } catch (error: IOException) {
            null
        }
        if (downloaded != null) {
            withContext(io) {
                val tmp = File(file.parentFile, file.name + ".tmp")
                tmp.writeText(downloaded)
                tmp.renameTo(file)
            }
            return downloaded
        }
        // A list a few days old still catches most active phishing sites.
        return if (age < STALE_LIMIT_MILLIS) withContext(io) { file.readText() } else null
    }

    private fun feedDir(): File = File(context.filesDir, "threat-feeds").apply { mkdirs() }

    // ---- Security DNS ----------------------------------------------------------------------------

    private suspend fun securityDns(resolver: SecurityResolver, host: String): DnsSecurityAnswer = coroutineScope {
        val parameter = runCatching { DohWire.queryParameter(host) }.getOrNull() ?: return@coroutineScope DnsSecurityAnswer.UNAVAILABLE
        val filtered = async { doh(resolver.filteredUrl, parameter) }
        val unfiltered = async { doh(resolver.unfilteredUrl, parameter) }
        SecurityDns.interpret(filtered.await(), unfiltered.await())
    }

    private suspend fun doh(endpoint: String, parameter: String) = try {
        http.getBytes("$endpoint?dns=$parameter", accept = "application/dns-message")?.let(DohWire::parse)
    } catch (error: IOException) {
        null
    }

    companion object {
        private const val REFRESH_MILLIS = 6 * 60 * 60 * 1000L
        private const val STALE_LIMIT_MILLIS = 3 * 24 * 60 * 60 * 1000L
        private const val MAX_FEED_CHARS = 8_000_000
    }
}
