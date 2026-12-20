package com.cybershield.domain.online

import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.model.NormalizedUrl
import java.security.MessageDigest
import java.util.Base64

/**
 * Builds the host-suffix / path-prefix expressions of a URL as described by the Safe Browsing
 * "URLs and hashing" specification, and their SHA-256 hashes. Only 4-byte prefixes are sent to the
 * server; full hashes returned by the server are compared here on the phone, so the URL never leaves it.
 */
object SafeBrowsingHashes {

    private const val PREFIX_BYTES = 4
    private const val MAX_HOST_COMPONENTS = 5
    private const val MAX_PATH_PREFIXES = 4

    fun expressions(url: NormalizedUrl): List<String> {
        val host = canonicalHost(url.host)
        if (host.isEmpty()) return emptyList()
        val path = canonicalPath(url.path)
        val query = url.query?.takeIf { it.isNotEmpty() }?.let(::escape)

        val hosts = buildList {
            add(host)
            if (!DomainUtils.isIpAddress(host)) {
                val labels = host.split('.')
                val start = (labels.size - MAX_HOST_COMPONENTS).coerceAtLeast(1)
                for (i in start..labels.size - 2) add(labels.drop(i).joinToString("."))
            }
        }.distinct()

        val paths = buildList {
            if (query != null) add("$path?$query")
            add(path)
            add("/")
            val segments = path.trim('/').split('/').filter { it.isNotEmpty() }
            var prefix = "/"
            for (segment in segments.dropLast(if (path.endsWith("/")) 0 else 1).take(MAX_PATH_PREFIXES - 1)) {
                prefix += "$segment/"
                add(prefix)
            }
        }.distinct()

        return hosts.flatMap { h -> paths.map { p -> h + p } }.distinct().take(30)
    }

    fun fullHash(expression: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(expression.toByteArray(Charsets.UTF_8))

    data class Hashed(val expression: String, val fullHashBase64: String, val prefixBase64: String)

    fun hashes(url: NormalizedUrl): List<Hashed> = expressions(url).map { expression ->
        val full = fullHash(expression)
        Hashed(
            expression = expression,
            fullHashBase64 = Base64.getEncoder().encodeToString(full),
            prefixBase64 = Base64.getEncoder().encodeToString(full.copyOf(PREFIX_BYTES)),
        )
    }

    /** Returns the threat types of every server-provided full hash that matches one of ours. */
    fun matchingThreats(ours: List<Hashed>, serverMatches: Map<String, List<String>>): List<String> {
        val ourFull = ours.map { it.fullHashBase64 }.toSet()
        return serverMatches.filterKeys { it in ourFull }.values.flatten().distinct()
    }

    private fun canonicalHost(host: String): String =
        UrlParser.percentDecode(host).lowercase().trim('.').replace(Regex("\\.{2,}"), ".")

    private fun canonicalPath(rawPath: String): String {
        var path = rawPath.ifEmpty { "/" }
        repeat(3) { path = UrlParser.percentDecode(path) }
        val output = ArrayList<String>()
        val endsWithSlash = path.endsWith("/")
        for (segment in path.split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> if (output.isNotEmpty()) output.removeAt(output.lastIndex)
                else -> output += segment
            }
        }
        val joined = "/" + output.joinToString("/")
        return escape(if (endsWithSlash && joined != "/") "$joined/" else joined)
    }

    /** Percent-escapes characters <= 32, >= 127, '#' and '%', as the specification requires. */
    private fun escape(value: String): String = buildString {
        for (byte in value.toByteArray(Charsets.UTF_8)) {
            val b = byte.toInt() and 0xff
            if (b <= 32 || b >= 127 || b == '#'.code || b == '%'.code) append('%').append("%02X".format(b)) else append(b.toChar())
        }
    }
}
