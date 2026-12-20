package com.cybershield.domain.engine.dns

import com.cybershield.domain.engine.url.DomainBlocklist
import com.cybershield.domain.engine.url.InMemoryDomainBlocklist

/** Why a domain was blocked. */
enum class BlockCategory(val label: String) {
    SCAM("Scam or phishing"),
    TRACKER("Tracker or ad"),
    CUSTOM("Blocked by you"),
}

sealed interface DnsVerdict {
    data object Allow : DnsVerdict
    data class Block(val category: BlockCategory, val matchedRule: String) : DnsVerdict
}

/** What the user switched on. Allowed domains always win. */
data class DnsFilterSettings(
    val blockScams: Boolean = true,
    val blockTrackers: Boolean = true,
    val allowedDomains: Set<String> = emptySet(),
    val blockedDomains: Set<String> = emptySet(),
)

/**
 * Decides whether a DNS name should resolve. Pure and offline: it only consults lists bundled with
 * the app and the user's own allow and block lists. Subdomains of a listed domain match too.
 */
class DnsFilter(
    private val scamList: DomainBlocklist,
    private val trackerList: DomainBlocklist,
) {
    @Volatile private var settings = DnsFilterSettings()
    @Volatile private var allowed: DomainBlocklist = InMemoryDomainBlocklist(emptySet())
    @Volatile private var custom: DomainBlocklist = InMemoryDomainBlocklist(emptySet())

    fun update(newSettings: DnsFilterSettings) {
        allowed = InMemoryDomainBlocklist(newSettings.allowedDomains)
        custom = InMemoryDomainBlocklist(newSettings.blockedDomains)
        settings = newSettings
    }

    fun check(name: String): DnsVerdict {
        val host = name.trim().trimEnd('.').lowercase()
        if (host.isEmpty() || host in ALWAYS_ALLOWED) return DnsVerdict.Allow
        if (allowed.match(host) != null) return DnsVerdict.Allow
        val s = settings
        custom.match(host)?.let { return DnsVerdict.Block(BlockCategory.CUSTOM, it) }
        if (s.blockScams) scamList.match(host)?.let { return DnsVerdict.Block(BlockCategory.SCAM, it) }
        if (s.blockTrackers) trackerList.match(host)?.let { return DnsVerdict.Block(BlockCategory.TRACKER, it) }
        return DnsVerdict.Allow
    }

    companion object {
        /** Names Android needs for connectivity checks and time sync; never blocked. */
        val ALWAYS_ALLOWED = setOf(
            "connectivitycheck.gstatic.com", "www.google.com", "clients3.google.com", "time.android.com",
            "connectivitycheck.android.com", "localhost",
        )

        /** Normalises what a user types ("https://Ads.Example.com/x") into a domain, or null if invalid. */
        fun normalizeUserDomain(input: String): String? {
            val host = input.trim().lowercase()
                .substringAfter("://")
                .substringBefore('/')
                .substringBefore('?')
                .substringBefore(':')
                .removePrefix("*.")
                .trimEnd('.')
            val valid = host.length in 3..253 && '.' in host &&
                host.split('.').all { it.isNotEmpty() && it.length <= 63 && it.all { c -> c.isLetterOrDigit() || c == '-' } }
            return host.takeIf { valid }
        }
    }
}
