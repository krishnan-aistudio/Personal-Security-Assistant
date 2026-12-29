package com.cybershield.domain.online

import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.engine.url.UrlRuleData
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.NormalizedUrl
import com.cybershield.domain.model.Severity
import java.util.Base64
import java.util.Locale

/**
 * Free, key-less threat checks that the phone runs by itself, with no CyberShield server:
 *  - public phishing lists (OpenPhish community feed, Phishunt), downloaded and matched on the phone;
 *  - security DNS resolvers (Quad9, Cloudflare 1.1.1.2), which refuse to resolve known malicious domains.
 */

/** One downloaded phishing list. */
enum class PhishingFeedSource(val label: String, val url: String) {
    OPENPHISH("OpenPhish", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"),
    PHISHUNT("Phishunt", "https://phishunt.io/feed.txt"),
}

/** How a link matched a phishing list. */
data class PhishingFeedMatch(val source: PhishingFeedSource, val exactLink: Boolean)

/**
 * The phishing lists, indexed for lookups. A whole website is treated as listed only when it is not a
 * shared platform (link shorteners, Google Docs, OneDrive, ...), where one bad page says nothing about
 * the rest of the site.
 */
class PhishingFeedIndex private constructor(
    private val links: Map<String, Set<PhishingFeedSource>>,
    private val hosts: Map<String, Set<PhishingFeedSource>>,
) {
    val size: Int get() = links.size
    val isEmpty: Boolean get() = links.isEmpty()

    fun match(url: NormalizedUrl): List<PhishingFeedMatch> {
        val host = canonicalHost(url.host)
        val key = host + canonicalPath(url.path, url.query)
        links[key]?.let { sources -> return sources.map { PhishingFeedMatch(it, exactLink = true) } }
        if (isSharedPlatform(host)) return emptyList()
        return hosts[host].orEmpty().map { PhishingFeedMatch(it, exactLink = false) }
    }

    companion object {
        val EMPTY = PhishingFeedIndex(emptyMap(), emptyMap())

        /** Builds the index from each list's text (one link per line; blank lines and # comments are skipped). */
        fun build(feeds: Map<PhishingFeedSource, String>): PhishingFeedIndex {
            val links = HashMap<String, MutableSet<PhishingFeedSource>>()
            val hosts = HashMap<String, MutableSet<PhishingFeedSource>>()
            for ((source, text) in feeds) {
                text.lineSequence().forEach { line ->
                    val key = linkKey(line) ?: return@forEach
                    links.getOrPut(key.first + key.second) { mutableSetOf() } += source
                    hosts.getOrPut(key.first) { mutableSetOf() } += source
                }
            }
            return PhishingFeedIndex(links, hosts)
        }

        /** (host, path+query) for one list line, or null if the line is not a web link. */
        internal fun linkKey(line: String): Pair<String, String>? {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.length > 2048) return null
            val afterScheme = when {
                trimmed.startsWith("https://", ignoreCase = true) -> trimmed.substring(8)
                trimmed.startsWith("http://", ignoreCase = true) -> trimmed.substring(7)
                trimmed.contains("://") -> return null
                else -> trimmed
            }
            val withoutFragment = afterScheme.substringBefore('#')
            val authorityEnd = withoutFragment.indexOfFirst { it == '/' || it == '?' }.let { if (it < 0) withoutFragment.length else it }
            val authority = withoutFragment.substring(0, authorityEnd).substringAfterLast('@')
            val host = canonicalHost(authority.substringBefore(':'))
            if (host.isEmpty() || !host.contains('.')) return null
            val rest = withoutFragment.substring(authorityEnd)
            val path = rest.substringBefore('?')
            val query = rest.substringAfter('?', "").ifEmpty { null }
            return host to canonicalPath(path, query)
        }

        internal fun canonicalHost(host: String): String =
            host.trim().trimEnd('.').lowercase(Locale.ROOT).removePrefix("www.")

        internal fun canonicalPath(path: String, query: String?): String {
            val p = path.trimEnd('/')
            return if (query.isNullOrEmpty()) p else "$p?$query"
        }

        fun isSharedPlatform(host: String): Boolean {
            val registrable = DomainUtils.registrableDomain(host)
            return registrable in SHARED_PLATFORMS || host in SHARED_PLATFORMS ||
                registrable in UrlRuleData.URL_SHORTENERS || host in UrlRuleData.URL_SHORTENERS
        }

        /** Sites where anyone can publish a page under the same host name. */
        private val SHARED_PLATFORMS = setOf(
            "google.com", "googleusercontent.com", "goo.gl", "forms.gle", "g.page",
            "microsoft.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms",
            "dropbox.com", "box.com", "wetransfer.com", "mediafire.com",
            "amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net",
            "github.com", "gitlab.com", "bitbucket.org", "githubusercontent.com",
            "facebook.com", "fb.me", "instagram.com", "linkedin.com", "twitter.com", "x.com",
            "t.me", "telegram.me", "telegra.ph", "wa.me", "whatsapp.com",
            "canva.com", "notion.so", "jotform.com", "typeform.com", "ipfs.io", "dweb.link",
            "linktr.ee", "about.me", "discord.com", "discord.gg", "youtube.com", "youtu.be",
        )
    }
}

/** What one security DNS service said about a domain. */
enum class DnsSecurityAnswer { BLOCKED, ALLOWED, UNAVAILABLE }

/** A security DNS service and its unfiltered twin, used to tell "blocked" from "does not exist". */
enum class SecurityResolver(val label: String, val filteredUrl: String, val unfilteredUrl: String) {
    QUAD9("Quad9", "https://dns.quad9.net/dns-query", "https://dns10.quad9.net/dns-query"),
    CLOUDFLARE("Cloudflare", "https://security.cloudflare-dns.com/dns-query", "https://cloudflare-dns.com/dns-query"),
}

/** A parsed DNS response: its result code and IPv4 addresses. */
data class DnsReply(val rcode: Int, val ipv4: List<String>) {
    val isNxDomain: Boolean get() = rcode == 3
    val hasAddress: Boolean get() = ipv4.isNotEmpty()
}

/** RFC 8484 DNS-over-HTTPS messages (wire format), built and read without any network code. */
object DohWire {
    private const val HEADER = 12

    /** An A query for [name] with ID 0, as RFC 8484 recommends for HTTP caching. */
    fun query(name: String, type: Int = 1): ByteArray {
        val labels = name.trimEnd('.').split('.')
        require(labels.all { it.isNotEmpty() && it.length <= 63 }) { "Invalid domain name" }
        val out = ArrayList<Byte>(HEADER + name.length + 6)
        listOf(0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0).forEach { out += it.toByte() } // RD=1, QDCOUNT=1
        for (label in labels) {
            out += label.length.toByte()
            label.lowercase(Locale.ROOT).forEach { out += it.code.toByte() }
        }
        out += 0
        out += (type ushr 8).toByte(); out += type.toByte()
        out += 0; out += 1 // class IN
        return out.toByteArray()
    }

    /** The query as the base64url `dns` parameter of a GET request. */
    fun queryParameter(name: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(query(name))

    /** Reads the result code and A records of a response. Returns null for malformed data. */
    fun parse(message: ByteArray): DnsReply? {
        if (message.size < HEADER) return null
        val flags = u16(message, 2)
        if (flags and 0x8000 == 0) return null
        val questions = u16(message, 4)
        val answers = u16(message, 6)
        var pos = HEADER
        repeat(questions) {
            pos = skipName(message, pos) ?: return null
            pos += 4
        }
        val ipv4 = mutableListOf<String>()
        repeat(answers) {
            pos = skipName(message, pos) ?: return null
            if (pos + 10 > message.size) return null
            val type = u16(message, pos)
            val length = u16(message, pos + 8)
            pos += 10
            if (pos + length > message.size) return null
            if (type == 1 && length == 4) {
                ipv4 += (0 until 4).joinToString(".") { (message[pos + it].toInt() and 0xFF).toString() }
            }
            pos += length
        }
        return DnsReply(flags and 0xF, ipv4)
    }

    private fun skipName(message: ByteArray, start: Int): Int? {
        var pos = start
        while (true) {
            if (pos >= message.size) return null
            val len = message[pos].toInt() and 0xFF
            when {
                len == 0 -> return pos + 1
                len and 0xC0 == 0xC0 -> return if (pos + 2 <= message.size) pos + 2 else null
                len and 0xC0 != 0 -> return null
                else -> pos += 1 + len
            }
        }
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
}

object SecurityDns {
    /** "Sinkhole" answers that filtering resolvers give for blocked names. */
    private val SINKHOLES = setOf("0.0.0.0")

    /**
     * Blocked means the filtering resolver refused the name (no such domain, or a 0.0.0.0 answer)
     * while the unfiltered twin resolved it normally. Anything else is not a block.
     */
    fun interpret(filtered: DnsReply?, unfiltered: DnsReply?): DnsSecurityAnswer {
        if (filtered == null) return DnsSecurityAnswer.UNAVAILABLE
        val sinkholed = filtered.ipv4.isNotEmpty() && filtered.ipv4.all { it in SINKHOLES }
        if (sinkholed) return DnsSecurityAnswer.BLOCKED
        if (filtered.isNxDomain || (filtered.rcode == 0 && !filtered.hasAddress)) {
            if (unfiltered == null) return DnsSecurityAnswer.UNAVAILABLE
            val realAnswer = unfiltered.rcode == 0 && unfiltered.ipv4.any { it !in SINKHOLES }
            return if (realAnswer) DnsSecurityAnswer.BLOCKED else DnsSecurityAnswer.ALLOWED
        }
        return if (filtered.rcode == 0) DnsSecurityAnswer.ALLOWED else DnsSecurityAnswer.UNAVAILABLE
    }
}

/** Everything the free checks found for one link. */
data class FreeThreatVerdict(
    val domain: String,
    /** Null when the lists could not be downloaded. */
    val feedMatches: List<PhishingFeedMatch>?,
    val dns: Map<SecurityResolver, DnsSecurityAnswer>,
)

object FreeThreatRuleCodes {
    const val PHISHING_LIST_LINK = "ONLINE_PHISHING_LIST_LINK"
    const val PHISHING_LIST_SITE = "ONLINE_PHISHING_LIST_SITE"
    const val SECURITY_DNS = "ONLINE_SECURITY_DNS"
}

object FreeThreatEvaluator {
    fun evaluate(verdict: FreeThreatVerdict): OnlineCheckOutcome {
        val findings = mutableListOf<Finding>()
        val matches = verdict.feedMatches.orEmpty()
        val exact = matches.filter { it.exactLink }.map { it.source.label }.distinct()
        val site = matches.filterNot { it.exactLink }.map { it.source.label }.distinct()
        if (exact.isNotEmpty()) {
            findings += Finding(
                FreeThreatRuleCodes.PHISHING_LIST_LINK,
                "Known phishing link",
                "This exact link is on the ${exact.joinToString(" and ")} phishing list${if (exact.size > 1) "s" else ""}.",
                Severity.CRITICAL,
                pointsOverride = 80,
            )
        } else if (site.isNotEmpty()) {
            findings += Finding(
                FreeThreatRuleCodes.PHISHING_LIST_SITE,
                "Website hosts phishing pages",
                "Other links on ${verdict.domain} are on the ${site.joinToString(" and ")} phishing list${if (site.size > 1) "s" else ""}.",
                Severity.HIGH,
                pointsOverride = 50,
            )
        }
        val blockedBy = verdict.dns.filterValues { it == DnsSecurityAnswer.BLOCKED }.keys.map { it.label }
        if (blockedBy.isNotEmpty()) {
            findings += Finding(
                FreeThreatRuleCodes.SECURITY_DNS,
                "Blocked by security DNS",
                "${blockedBy.joinToString(" and ")} ${if (blockedBy.size > 1) "block" else "blocks"} ${verdict.domain} " +
                    "as malicious, based on their threat intelligence.",
                if (blockedBy.size > 1) Severity.CRITICAL else Severity.HIGH,
                pointsOverride = if (blockedBy.size > 1) 70 else 45,
            )
        }

        val listsChecked = verdict.feedMatches != null
        val dnsChecked = verdict.dns.values.any { it != DnsSecurityAnswer.UNAVAILABLE }
        return when {
            findings.any { it.severity == Severity.CRITICAL } ->
                OnlineCheckOutcome(OnlineFeature.FREE_THREAT_LISTS, CheckStatus.DANGER, "Flagged by public phishing and malware lists.", findings)
            findings.isNotEmpty() ->
                OnlineCheckOutcome(OnlineFeature.FREE_THREAT_LISTS, CheckStatus.DANGER, "Flagged by a public phishing or malware list.", findings)
            !listsChecked && !dnsChecked ->
                OnlineCheckOutcome(OnlineFeature.FREE_THREAT_LISTS, CheckStatus.UNAVAILABLE, "The public lists could not be reached right now.")
            else -> {
                val checked = buildList {
                    if (listsChecked) add("phishing lists")
                    if (dnsChecked) add("security DNS")
                }.joinToString(" and ")
                OnlineCheckOutcome(OnlineFeature.FREE_THREAT_LISTS, CheckStatus.CLEAN, "Not flagged by the public $checked.")
            }
        }
    }
}
