package com.cybershield.domain.engine.url

import com.cybershield.domain.model.NormalizedUrl
import java.net.IDN
import java.util.Locale

/**
 * Defensive URL parser.
 *
 * It never resolves DNS, never opens a connection and never executes anything.
 * Parsing is done by hand (rather than with java.net.URL) so that malformed or
 * deliberately tricky inputs are reported instead of silently "fixed".
 */
object UrlParser {

    const val MAX_LENGTH = 4096

    private val SCHEME_WITH_AUTHORITY = Regex("^([a-zA-Z][a-zA-Z0-9+.-]{0,30})://")
    private val OPAQUE_SCHEME = Regex("^([a-zA-Z][a-zA-Z0-9+.-]{0,30}):(?!\\d{1,5}(?:[/?#]|$))")
    private val HOST_CHARS = Regex("^[a-z0-9.\\-_]+$")

    sealed interface ParseResult {
        data class Success(val url: NormalizedUrl) : ParseResult
        /** A link with a non-web scheme such as javascript: or intent:. */
        data class NonWebScheme(val scheme: String) : ParseResult
        data class Invalid(val reason: String) : ParseResult
    }

    /** Removes wrapping characters users often copy along with a link. */
    fun clean(input: String): String =
        input.trim()
            .removeSurrounding("<", ">")
            .removeSurrounding("\"")
            .removeSurrounding("'")
            .trim()
            .filterNot { it == '\u200B' || it == '\u200C' || it == '\u200D' || it == '\uFEFF' }

    fun parse(rawInput: String): ParseResult {
        val input = clean(rawInput)
        if (input.isEmpty()) return ParseResult.Invalid("The link is empty.")
        if (input.length > MAX_LENGTH) return ParseResult.Invalid("The link is too long to analyse safely.")
        if (input.any { it.isWhitespace() || it.isISOControl() }) {
            return ParseResult.Invalid("The text contains spaces or hidden characters, so it is not a single link.")
        }

        val schemeMatch = SCHEME_WITH_AUTHORITY.find(input)
        val scheme: String?
        val rest: String
        if (schemeMatch != null) {
            scheme = schemeMatch.groupValues[1].lowercase(Locale.ROOT)
            rest = input.substring(schemeMatch.value.length)
        } else {
            val opaque = OPAQUE_SCHEME.find(input)
            if (opaque != null && !input.startsWith("www.", ignoreCase = true)) {
                return ParseResult.NonWebScheme(opaque.groupValues[1].lowercase(Locale.ROOT))
            }
            scheme = null
            rest = input.removePrefix("//")
        }
        if (scheme != null && scheme != "http" && scheme != "https") {
            return ParseResult.NonWebScheme(scheme)
        }

        val authorityEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' || it == '\\' }
            .let { if (it == -1) rest.length else it }
        val authority = rest.substring(0, authorityEnd)
        val afterAuthority = rest.substring(authorityEnd).replace('\\', '/')

        val atIndex = authority.lastIndexOf('@')
        val hasUserInfo = atIndex >= 0
        val hostPort = if (hasUserInfo) authority.substring(atIndex + 1) else authority

        val (rawHost, port) = splitHostPort(hostPort) ?: return ParseResult.Invalid("The port number is not valid.")
        val decodedHost = percentDecode(rawHost).lowercase(Locale.ROOT).trimEnd('.')
        if (decodedHost.isEmpty()) return ParseResult.Invalid("The link has no website address.")

        val asciiHost: String
        val unicodeHost: String
        if (decodedHost.startsWith("[")) {
            asciiHost = decodedHost
            unicodeHost = decodedHost
        } else {
            asciiHost = try {
                IDN.toASCII(decodedHost, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT)
            } catch (e: IllegalArgumentException) {
                return ParseResult.Invalid("The website address contains invalid characters.")
            }
            if (!HOST_CHARS.matches(asciiHost) || asciiHost.startsWith(".") || asciiHost.contains("..")) {
                return ParseResult.Invalid("The website address contains invalid characters.")
            }
            unicodeHost = try {
                IDN.toUnicode(asciiHost, IDN.ALLOW_UNASSIGNED)
            } catch (e: IllegalArgumentException) {
                asciiHost
            }
        }
        if (scheme == null && !asciiHost.contains('.') && !asciiHost.startsWith("[")) {
            return ParseResult.Invalid("That does not look like a web address.")
        }

        val fragmentIndex = afterAuthority.indexOf('#')
        val beforeFragment = if (fragmentIndex >= 0) afterAuthority.substring(0, fragmentIndex) else afterAuthority
        val fragment = if (fragmentIndex >= 0) afterAuthority.substring(fragmentIndex + 1) else null
        val queryIndex = beforeFragment.indexOf('?')
        val path = if (queryIndex >= 0) beforeFragment.substring(0, queryIndex) else beforeFragment
        val query = if (queryIndex >= 0) beforeFragment.substring(queryIndex + 1) else null

        val defaultPort = when (scheme) {
            "https" -> 443
            "http" -> 80
            else -> null
        }
        return ParseResult.Success(
            NormalizedUrl(
                original = input,
                scheme = scheme,
                host = asciiHost,
                unicodeHost = unicodeHost,
                port = port?.takeIf { it != defaultPort },
                path = path,
                query = query,
                fragment = fragment,
                hasUserInfo = hasUserInfo,
                schemeWasMissing = scheme == null,
            ),
        )
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int?>? {
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            val host = hostPort.substring(0, close + 1)
            val portPart = hostPort.substring(close + 1).removePrefix(":")
            return host to (if (portPart.isEmpty()) null else portPart.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null)
        }
        val colon = hostPort.lastIndexOf(':')
        if (colon < 0) return hostPort to null
        val portPart = hostPort.substring(colon + 1)
        if (portPart.isEmpty()) return hostPort.substring(0, colon) to null
        val port = portPart.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        return hostPort.substring(0, colon) to port
    }

    /** Decodes %XX sequences; invalid sequences are left untouched. */
    fun percentDecode(value: String): String {
        if (!value.contains('%')) return value
        val bytes = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < value.length) {
            val c = value[i]
            if (c == '%' && i + 2 < value.length) {
                val hex = value.substring(i + 1, i + 3).toIntOrNull(16)
                if (hex != null) {
                    bytes.write(hex)
                    i += 3
                    continue
                }
            }
            bytes.write(c.toString().toByteArray(Charsets.UTF_8))
            i++
        }
        return bytes.toString(Charsets.UTF_8.name())
    }

    /** Splits a query string into decoded key/value pairs. */
    fun queryParameters(query: String?): List<Pair<String, String>> {
        if (query.isNullOrEmpty()) return emptyList()
        return query.split('&', ';')
            .filter { it.isNotEmpty() }
            .map { part ->
                val eq = part.indexOf('=')
                if (eq < 0) percentDecode(part) to ""
                else percentDecode(part.substring(0, eq)) to percentDecode(part.substring(eq + 1).replace('+', ' '))
            }
    }
}
