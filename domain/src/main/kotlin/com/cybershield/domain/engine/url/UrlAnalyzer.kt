package com.cybershield.domain.engine.url

import com.cybershield.domain.engine.scoring.RiskScoringEngine
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.NormalizedUrl
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import com.cybershield.domain.model.UrlScanResult

/** Offline, deterministic link analysis. */
interface UrlAnalyzer {
    fun analyze(input: String): UrlScanResult
}

class DefaultUrlAnalyzer(
    private val scoringEngine: RiskScoringEngine,
    private val blocklist: DomainBlocklist = DomainBlocklist.EMPTY,
) : UrlAnalyzer {

    override fun analyze(input: String): UrlScanResult {
        val findings = mutableListOf<Finding>()
        val url = when (val parsed = UrlParser.parse(input)) {
            is UrlParser.ParseResult.Invalid -> {
                findings += Finding(
                    ruleCode = RuleCodes.INVALID,
                    title = "Not a valid web link",
                    description = parsed.reason,
                    severity = Severity.INFO,
                )
                null
            }
            is UrlParser.ParseResult.NonWebScheme -> {
                val explanation = UrlRuleData.DANGEROUS_SCHEMES[parsed.scheme]
                findings += if (explanation != null) {
                    Finding(
                        ruleCode = RuleCodes.DANGEROUS_SCHEME,
                        title = "Dangerous link type (${parsed.scheme}:)",
                        description = explanation,
                        severity = if (parsed.scheme in setOf("javascript", "vbscript", "data")) Severity.CRITICAL else Severity.HIGH,
                        evidence = "${parsed.scheme}:",
                    )
                } else {
                    Finding(
                        ruleCode = RuleCodes.NON_WEB_SCHEME,
                        title = "Not a website link (${parsed.scheme}:)",
                        description = "This opens another app instead of a website. Check what it does before you continue.",
                        severity = Severity.LOW,
                        evidence = "${parsed.scheme}:",
                    )
                }
                null
            }
            is UrlParser.ParseResult.Success -> parsed.url.also { findings += inspect(it) }
        }
        return UrlScanResult(
            input = UrlParser.clean(input),
            url = url,
            assessment = scoringEngine.assess(ScanType.URL, findings),
        )
    }

    private fun inspect(url: NormalizedUrl): List<Finding> = buildList {
        val host = url.host
        val registrable = DomainUtils.registrableDomain(host)
        val isIp = DomainUtils.isIpAddress(host)
        val officialBrandDomain = UrlRuleData.BRANDS.values.any { domains -> registrable in domains || host in domains }

        blocklist.match(host)?.let { match ->
            add(
                Finding(
                    RuleCodes.KNOWN_MALICIOUS,
                    "Listed as a known dangerous website",
                    "This domain is on CyberShield's offline list of reported phishing or malware sites.",
                    Severity.CRITICAL,
                    evidence = match,
                    pointsOverride = 80,
                ),
            )
        }

        when {
            url.schemeWasMissing -> add(
                Finding(
                    RuleCodes.NO_SCHEME,
                    "Secure connection not confirmed",
                    "The link does not say whether it uses HTTPS. Your browser may still open it without encryption.",
                    Severity.LOW,
                ),
            )
            url.scheme == "http" -> add(
                Finding(
                    RuleCodes.NO_HTTPS,
                    "Not using HTTPS",
                    "Information you send to this page is not encrypted. Never enter passwords or payment details on HTTP pages.",
                    Severity.MEDIUM,
                    evidence = "http://",
                ),
            )
        }

        if (isIp) {
            add(
                Finding(
                    RuleCodes.IP_HOST,
                    "Uses a raw IP address",
                    "Genuine banks and shops use a domain name. Links that use numbers instead often hide the real owner.",
                    Severity.HIGH,
                    evidence = host,
                ),
            )
        }

        if (url.hasUserInfo) {
            add(
                Finding(
                    RuleCodes.USER_INFO,
                    "Hidden real destination (@ trick)",
                    "Everything before the @ symbol is ignored. The link actually goes to $host.",
                    Severity.HIGH,
                    evidence = "@$host",
                ),
            )
        }

        if (!isIp) {
            val subdomains = DomainUtils.subdomainCount(host)
            if (subdomains >= 3) {
                add(
                    Finding(
                        RuleCodes.EXCESSIVE_SUBDOMAINS,
                        "Unusually many subdomains",
                        "Long chains of subdomains are used to make a fake site look like a real brand. The real site here is $registrable.",
                        if (subdomains >= 5) Severity.HIGH else Severity.MEDIUM,
                        evidence = host,
                    ),
                )
            }
            addAll(unicodeFindings(url))
            if (!officialBrandDomain) brandImpersonation(url, registrable)?.let(::add)

            if (registrable in UrlRuleData.URL_SHORTENERS || host in UrlRuleData.URL_SHORTENERS) {
                add(
                    Finding(
                        RuleCodes.SHORTENER,
                        "Shortened link hides the destination",
                        "Link shorteners are often used in scams to hide where a link really goes.",
                        Severity.MEDIUM,
                        evidence = registrable,
                        // A hidden destination alone is enough to warrant caution (medium band).
                        pointsOverride = 25,
                    ),
                )
            }

            val tld = host.substringAfterLast('.')
            if (tld in UrlRuleData.SUSPICIOUS_TLDS) {
                add(
                    Finding(
                        RuleCodes.SUSPICIOUS_TLD,
                        "Frequently abused domain ending (.$tld)",
                        "Domains ending in .$tld are cheap and often used for short-lived scam sites. Many are still legitimate.",
                        Severity.LOW,
                        evidence = ".$tld",
                    ),
                )
            }

            DomainUtils.freeHostingPlatform(host)?.let { platform ->
                add(
                    Finding(
                        RuleCodes.FREE_HOSTING,
                        "Hosted on a free website platform",
                        "Anyone can create a site on $platform in minutes. Banks and large companies do not use these for login pages.",
                        Severity.LOW,
                        evidence = platform,
                    ),
                )
            }

            val label = registrable.substringBefore('.')
            if (label.count { it == '-' } >= 3) {
                add(
                    Finding(
                        RuleCodes.MANY_HYPHENS,
                        "Domain name has many hyphens",
                        "Names like secure-login-bank-update are typical of throwaway phishing domains.",
                        Severity.LOW,
                        evidence = registrable,
                    ),
                )
            }
        }

        url.port?.let { port ->
            add(
                Finding(
                    RuleCodes.NONSTANDARD_PORT,
                    "Unusual port number",
                    "Normal websites do not need a port number. Port $port may point to a test or hijacked server.",
                    Severity.LOW,
                    evidence = ":$port",
                ),
            )
        }

        addAll(parameterFindings(url))

        val fileName = url.path.substringAfterLast('/').lowercase()
        val extension = fileName.substringAfterLast('.', "")
        if (extension in UrlRuleData.RISKY_FILE_EXTENSIONS) {
            add(
                Finding(
                    RuleCodes.RISKY_DOWNLOAD,
                    "Downloads an app or program file (.$extension)",
                    "Scammers send app files to take control of phones or read OTPs. Only install apps from the Play Store.",
                    if (extension.startsWith("apk") || extension == "xapk") Severity.HIGH else Severity.MEDIUM,
                    evidence = fileName,
                ),
            )
        }

        if (!officialBrandDomain) {
            val haystack = (host + url.path).lowercase()
            val keywords = UrlRuleData.PHISHING_KEYWORDS.filter { haystack.contains(it) }.distinct()
            if (keywords.isNotEmpty()) {
                add(
                    Finding(
                        RuleCodes.PHISHING_KEYWORDS,
                        "Words often used in phishing links",
                        "The link contains words such as \"${keywords.take(3).joinToString("\", \"")}\" that scam sites use to look urgent or official.",
                        if (keywords.size >= 3) Severity.MEDIUM else Severity.LOW,
                        evidence = keywords.joinToString(", "),
                    ),
                )
            }
        }

        if (url.original.length > 200) {
            add(
                Finding(
                    RuleCodes.VERY_LONG,
                    "Very long link",
                    "Extremely long links can hide the real destination or carry tracking data.",
                    Severity.LOW,
                ),
            )
        }
    }

    private fun unicodeFindings(url: NormalizedUrl): List<Finding> {
        val unicodeHost = url.unicodeHost
        val hasPunycode = url.host.split('.').any { it.startsWith("xn--") }
        if (!hasPunycode && unicodeHost.all { it.code < 128 }) return emptyList()

        val findings = mutableListOf<Finding>()
        // Mixing alphabets inside one label (e.g. Latin + Cyrillic in "pаypal") is the classic homograph trick.
        val mixedLabel = unicodeHost.split('.').any { label ->
            label.filter { it.isLetter() }
                .map { Character.UnicodeScript.of(it.code) }
                .filter { it != Character.UnicodeScript.COMMON && it != Character.UnicodeScript.INHERITED }
                .toSet().size > 1
        }
        val confusables = unicodeHost.filter { it in UrlRuleData.CONFUSABLES }
        if (mixedLabel || confusables.isNotEmpty()) {
            findings += Finding(
                RuleCodes.LOOKALIKE_CHARACTERS,
                "Look-alike characters in the address",
                "The address mixes letters from different alphabets (for example Cyrillic \"а\" instead of Latin \"a\") so it looks like a familiar site.",
                Severity.HIGH,
                evidence = unicodeHost,
            )
        } else {
            findings += Finding(
                RuleCodes.INTERNATIONAL_DOMAIN,
                "International characters in the address",
                "The address uses non-English characters (shown to browsers as ${url.host}). That is normal for some local sites, but check it carefully.",
                Severity.LOW,
                evidence = unicodeHost,
            )
        }
        return findings
    }

    private fun brandImpersonation(url: NormalizedUrl, registrable: String): Finding? {
        val skeleton = skeletonOf(url.unicodeHost)
        val deLeeted = skeleton.map { UrlRuleData.LEET[it] ?: it }.joinToString("")
            .replace("rn", "m").replace("vv", "w")
        val tokens = Regex("[.\\-_]").split(skeleton).toSet() + Regex("[.\\-_]").split(deLeeted).toSet()

        for ((brand, officialDomains) in UrlRuleData.BRANDS) {
            if (officialDomains.any { registrable == it || url.host.endsWith(".$it") }) continue
            val matchesBrand = if (brand.length <= UrlRuleData.SHORT_BRAND_MAX_LENGTH) {
                brand in tokens || tokens.any { token -> isShortBrandToken(token, brand) }
            } else {
                skeleton.contains(brand) || deLeeted.contains(brand)
            }
            if (!matchesBrand) continue
            val usedTricks = !skeleton.contains(brand) || skeleton != url.host
            return Finding(
                RuleCodes.BRAND_IMPERSONATION,
                "Pretends to be ${brand.replaceFirstChar { it.uppercase() }}",
                buildString {
                    append("The address mentions \"$brand\" but the website actually belongs to $registrable, ")
                    append("which is not an official ${brand.replaceFirstChar { it.uppercase() }} domain.")
                    if (usedTricks) append(" It uses swapped letters or numbers to look genuine.")
                },
                if (usedTricks) Severity.CRITICAL else Severity.HIGH,
                evidence = url.unicodeHost,
                pointsOverride = if (usedTricks) 55 else 40,
            )
        }
        return null
    }

    private fun parameterFindings(url: NormalizedUrl): List<Finding> {
        val params = UrlParser.queryParameters(url.query)
        if (params.isEmpty()) return emptyList()
        val findings = mutableListOf<Finding>()
        val redirectKeys = params.filter { (key, value) ->
            key.lowercase() in UrlRuleData.REDIRECT_PARAMETER_KEYS &&
                (value.startsWith("http", ignoreCase = true) || value.startsWith("//") || value.startsWith("www.", ignoreCase = true))
        }.map { it.first }
        if (redirectKeys.isNotEmpty()) {
            findings += Finding(
                RuleCodes.REDIRECT_PARAMETER,
                "Forwards you to another website",
                "The link contains another web address in \"${redirectKeys.first()}\". Scammers use trusted sites to bounce you to a fake one.",
                Severity.MEDIUM,
                evidence = redirectKeys.joinToString(", "),
            )
        }
        val sensitiveKeys = params.map { it.first }.filter { it.lowercase() in UrlRuleData.SENSITIVE_PARAMETER_KEYS }.distinct()
        if (sensitiveKeys.isNotEmpty()) {
            findings += Finding(
                RuleCodes.SENSITIVE_PARAMETER,
                "Link carries sensitive data",
                "The link includes fields such as \"${sensitiveKeys.take(3).joinToString("\", \"")}\". Passwords, PINs, OTPs and tokens should never be inside a link.",
                Severity.MEDIUM,
                evidence = sensitiveKeys.joinToString(", "),
            )
        }
        val hasEmail = params.any { (_, value) -> EMAIL.containsMatchIn(value) }
        if (hasEmail) {
            findings += Finding(
                RuleCodes.PERSONAL_DATA_PARAMETER,
                "Contains an email address",
                "Links that already contain your email address are often used to pre-fill fake login pages.",
                Severity.LOW,
            )
        }
        return findings
    }

    private fun isShortBrandToken(token: String, brand: String): Boolean {
        val rest = when {
            token.startsWith(brand) -> token.removePrefix(brand)
            token.endsWith(brand) -> token.removeSuffix(brand)
            else -> return false
        }
        return rest.isNotEmpty() && (rest.all(Char::isDigit) || rest in BRAND_AFFIXES)
    }

    companion object {
        private val BRAND_AFFIXES = setOf(
            "bank", "banking", "netbanking", "online", "card", "cards", "kyc", "care", "support", "help", "secure",
            "login", "pay", "upi", "rewards", "reward", "customer", "service", "update", "verify", "india", "in", "my",
        )
        private val EMAIL = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")

        fun skeletonOf(host: String): String =
            host.lowercase().map { UrlRuleData.CONFUSABLES[it] ?: it }.joinToString("")
    }
}

object RuleCodes {
    const val INVALID = "URL_INVALID"
    const val DANGEROUS_SCHEME = "URL_DANGEROUS_SCHEME"
    const val NON_WEB_SCHEME = "URL_NON_WEB_SCHEME"
    const val KNOWN_MALICIOUS = "URL_KNOWN_MALICIOUS"
    const val NO_SCHEME = "URL_NO_SCHEME"
    const val NO_HTTPS = "URL_NO_HTTPS"
    const val IP_HOST = "URL_IP_HOST"
    const val USER_INFO = "URL_USER_INFO"
    const val EXCESSIVE_SUBDOMAINS = "URL_EXCESSIVE_SUBDOMAINS"
    const val LOOKALIKE_CHARACTERS = "URL_LOOKALIKE_CHARACTERS"
    const val INTERNATIONAL_DOMAIN = "URL_INTERNATIONAL_DOMAIN"
    const val BRAND_IMPERSONATION = "URL_BRAND_IMPERSONATION"
    const val SHORTENER = "URL_SHORTENER"
    const val SUSPICIOUS_TLD = "URL_SUSPICIOUS_TLD"
    const val FREE_HOSTING = "URL_FREE_HOSTING"
    const val MANY_HYPHENS = "URL_MANY_HYPHENS"
    const val NONSTANDARD_PORT = "URL_NONSTANDARD_PORT"
    const val REDIRECT_PARAMETER = "URL_REDIRECT_PARAMETER"
    const val SENSITIVE_PARAMETER = "URL_SENSITIVE_PARAMETER"
    const val PERSONAL_DATA_PARAMETER = "URL_PERSONAL_DATA_PARAMETER"
    const val RISKY_DOWNLOAD = "URL_RISKY_DOWNLOAD"
    const val PHISHING_KEYWORDS = "URL_PHISHING_KEYWORDS"
    const val VERY_LONG = "URL_VERY_LONG"
}
