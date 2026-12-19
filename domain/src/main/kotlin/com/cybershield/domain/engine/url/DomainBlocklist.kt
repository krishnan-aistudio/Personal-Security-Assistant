package com.cybershield.domain.engine.url

/**
 * Source of locally bundled, known-malicious domains.
 * Implementations must be fully offline.
 */
interface DomainBlocklist {
    /** Returns the matching blocklisted domain for [host] or any of its parent domains. */
    fun match(host: String): String?

    val size: Int

    companion object {
        val EMPTY: DomainBlocklist = InMemoryDomainBlocklist(emptySet())
    }
}

class InMemoryDomainBlocklist(domains: Collection<String>) : DomainBlocklist {
    private val entries: Set<String> = domains
        .map { it.trim().lowercase().trimEnd('.') }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .toHashSet()

    override val size: Int get() = entries.size

    override fun match(host: String): String? =
        DomainUtils.hostHierarchy(host.lowercase()).firstOrNull { it in entries }

    companion object {
        /** Parses a plain text list: one domain per line, `#` starts a comment. */
        fun parse(lines: Sequence<String>): InMemoryDomainBlocklist =
            InMemoryDomainBlocklist(lines.map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.toList())
    }
}
