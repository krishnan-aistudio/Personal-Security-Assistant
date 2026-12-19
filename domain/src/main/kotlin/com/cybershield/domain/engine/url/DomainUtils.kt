package com.cybershield.domain.engine.url

/**
 * Small, offline approximation of the Public Suffix List.
 * It covers the multi-label suffixes most relevant to CyberShield users.
 */
object DomainUtils {

    private val MULTI_LABEL_SUFFIXES = setOf(
        "co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in", "firm.in", "gen.in", "ind.in",
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
        "com.au", "net.au", "org.au", "gov.au",
        "co.jp", "co.nz", "co.za", "com.br", "com.cn", "com.sg", "com.my", "com.pk", "com.bd", "com.np", "com.lk",
        "co.id", "com.mx", "com.tr", "com.sa", "com.ae", "co.ke",
    )

    /** Free hosting platforms behave like public suffixes: anyone can create a subdomain. */
    private val FREE_HOSTING_SUFFIXES = setOf(
        "github.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
        "herokuapp.com", "blogspot.com", "wixsite.com", "weebly.com", "000webhostapp.com", "glitch.me",
        "ngrok.io", "ngrok-free.app", "repl.co", "onrender.com",
    )

    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val NUMERIC_HOST = Regex("^(0x[0-9a-f]+|\\d+)(\\.(0x[0-9a-f]+|\\d+)){0,3}$")

    /** Returns the free hosting platform (e.g. "netlify.app") that serves [host], if any. */
    fun freeHostingPlatform(host: String): String? =
        FREE_HOSTING_SUFFIXES.firstOrNull { host.endsWith(".$it") }

    /** Returns the registrable domain ("eTLD+1"), e.g. login.example.co.in -> example.co.in. */
    fun registrableDomain(host: String): String {
        val labels = host.trimEnd('.').split('.')
        if (labels.size <= 2) return host
        val lastTwo = labels.takeLast(2).joinToString(".")
        return if (lastTwo in MULTI_LABEL_SUFFIXES || lastTwo in FREE_HOSTING_SUFFIXES) labels.takeLast(3).joinToString(".") else lastTwo
    }

    fun publicSuffix(host: String): String {
        val registrable = registrableDomain(host)
        return registrable.substringAfter('.', registrable)
    }

    /** Number of labels before the registrable domain. */
    fun subdomainCount(host: String): Int {
        val total = host.split('.').size
        val registrable = registrableDomain(host).split('.').size
        return (total - registrable).coerceAtLeast(0)
    }

    fun isIpAddress(host: String): Boolean =
        host.startsWith("[") || IPV4.matches(host) || NUMERIC_HOST.matches(host)

    /** host itself followed by each parent domain, e.g. a.b.c.com, b.c.com, c.com. */
    fun hostHierarchy(host: String): List<String> {
        val labels = host.split('.')
        return (0 until (labels.size - 1).coerceAtLeast(1)).map { labels.drop(it).joinToString(".") }
    }
}
