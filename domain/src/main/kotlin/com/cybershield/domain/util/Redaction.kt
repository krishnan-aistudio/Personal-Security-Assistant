package com.cybershield.domain.util

import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.model.NormalizedUrl

/** Helpers that keep sensitive content out of storage and logs. */
object Redaction {

    const val MASK = "•••"

    /**
     * Returns a display-safe version of a URL: scheme, host and path only.
     * Query values are masked and the fragment is removed, so tokens or personal data in links are never stored.
     */
    fun redactUrl(url: NormalizedUrl): String = buildString {
        append(url.scheme ?: "https").append("://").append(url.unicodeHost)
        url.port?.let { append(':').append(it) }
        append(redactPath(url.path))
        val params = UrlParser.queryParameters(url.query)
        if (params.isNotEmpty()) {
            append('?')
            append(params.joinToString("&") { (key, _) -> "${key.take(32)}=$MASK" })
        }
    }

    /** Masks path segments that look like identifiers, tokens or numbers (e.g. /reset/8f3a9c...). */
    private fun redactPath(path: String): String {
        if (path.isEmpty()) return ""
        return path.split('/').joinToString("/") { segment ->
            when {
                segment.length >= 16 && segment.count(Char::isLetterOrDigit) >= 12 && segment.any(Char::isDigit) -> MASK
                segment.length >= 6 && segment.all(Char::isDigit) -> MASK
                EMAIL.containsMatchIn(UrlParser.percentDecode(segment)) -> MASK
                else -> segment
            }
        }.take(120)
    }

    /** Masks digits that could be OTPs, account or phone numbers in a short preview. */
    fun maskNumbers(text: String): String = text.replace(Regex("\\d{4,}")) { MASK }

    private val EMAIL = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
}
