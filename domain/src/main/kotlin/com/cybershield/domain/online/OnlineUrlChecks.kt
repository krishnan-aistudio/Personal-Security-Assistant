package com.cybershield.domain.online

import com.cybershield.domain.engine.scoring.RiskScoringEngine
import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import com.cybershield.domain.model.UrlScanResult

/** Where a link really goes, found by following redirects without loading the page. */
data class RedirectChain(
    /** Every URL visited, starting with the original. */
    val hops: List<String>,
    /** Why following stopped early, e.g. an insecure http:// hop or too many redirects. */
    val stoppedReason: String? = null,
) {
    val finalUrl: String get() = hops.last()
    val redirectCount: Int get() = hops.size - 1
}

/** Threat-feed verdicts for one URL. */
data class ThreatFeedVerdict(
    /** Google Safe Browsing threat types that matched, e.g. SOCIAL_ENGINEERING. Empty when clean. */
    val safeBrowsingThreats: List<String>,
    val safeBrowsingChecked: Boolean,
    val urlhausListed: Boolean,
    val urlhausChecked: Boolean,
    val urlhausTags: List<String> = emptyList(),
)

enum class CheckStatus { CLEAN, WARNING, DANGER, UNAVAILABLE }

/** One online check, as shown on the result screen. */
data class OnlineCheckOutcome(
    val feature: OnlineFeature,
    val status: CheckStatus,
    val summary: String,
    val findings: List<Finding> = emptyList(),
)

object OnlineRuleCodes {
    const val SAFE_BROWSING = "ONLINE_SAFE_BROWSING"
    const val URLHAUS = "ONLINE_URLHAUS"
    const val NEW_DOMAIN = "ONLINE_NEW_DOMAIN"
    const val YOUNG_DOMAIN = "ONLINE_YOUNG_DOMAIN"
    const val MANY_REDIRECTS = "ONLINE_MANY_REDIRECTS"
    const val CROSS_DOMAIN_REDIRECT = "ONLINE_CROSS_DOMAIN_REDIRECT"
    const val INSECURE_REDIRECT = "ONLINE_INSECURE_REDIRECT"
    const val DESTINATION_PREFIX = "DEST_"
}

/** Turns online signals into explainable findings and merges them with the offline assessment. */
class OnlineUrlEvaluator(
    private val urlAnalyzer: UrlAnalyzer,
    private val scoring: RiskScoringEngine,
) {

    fun threatFeeds(verdict: ThreatFeedVerdict): OnlineCheckOutcome {
        if (!verdict.safeBrowsingChecked && !verdict.urlhausChecked) {
            return OnlineCheckOutcome(OnlineFeature.THREAT_FEEDS, CheckStatus.UNAVAILABLE, "Threat feeds are not available right now.")
        }
        val findings = buildList {
            if (verdict.safeBrowsingThreats.isNotEmpty()) {
                add(
                    Finding(
                        OnlineRuleCodes.SAFE_BROWSING,
                        "Reported as dangerous by Google Safe Browsing",
                        "Google lists this site for: ${verdict.safeBrowsingThreats.joinToString { threatLabel(it) }}.",
                        Severity.CRITICAL,
                        pointsOverride = 80,
                    ),
                )
            }
            if (verdict.urlhausListed) {
                add(
                    Finding(
                        OnlineRuleCodes.URLHAUS,
                        "Domain is spreading malware",
                        "abuse.ch URLhaus currently lists active malware links on this domain" +
                            (verdict.urlhausTags.takeIf { it.isNotEmpty() }?.let { " (${it.take(4).joinToString()})" } ?: "") + ".",
                        Severity.CRITICAL,
                        pointsOverride = 80,
                    ),
                )
            }
        }
        return if (findings.isEmpty()) {
            OnlineCheckOutcome(OnlineFeature.THREAT_FEEDS, CheckStatus.CLEAN, "Not on any threat list we checked.")
        } else {
            OnlineCheckOutcome(OnlineFeature.THREAT_FEEDS, CheckStatus.DANGER, "Listed as dangerous by a live threat feed.", findings)
        }
    }

    fun domainAge(domain: String, registeredAtMillis: Long?, nowMillis: Long): OnlineCheckOutcome {
        if (registeredAtMillis == null) {
            return OnlineCheckOutcome(OnlineFeature.DOMAIN_AGE, CheckStatus.UNAVAILABLE, "The registration date of $domain is not published.")
        }
        val days = ((nowMillis - registeredAtMillis) / DAY_MILLIS).coerceAtLeast(0)
        val age = describeAge(days)
        return when {
            days < NEW_DOMAIN_DAYS -> OnlineCheckOutcome(
                OnlineFeature.DOMAIN_AGE, CheckStatus.DANGER, "$domain was registered only $age ago.",
                listOf(Finding(OnlineRuleCodes.NEW_DOMAIN, "Brand-new website", "$domain was registered $age ago. Most scam sites are only days or weeks old.", Severity.HIGH, pointsOverride = 40)),
            )
            days < YOUNG_DOMAIN_DAYS -> OnlineCheckOutcome(
                OnlineFeature.DOMAIN_AGE, CheckStatus.WARNING, "$domain was registered $age ago.",
                listOf(Finding(OnlineRuleCodes.YOUNG_DOMAIN, "Recently registered website", "$domain is less than six months old. Be careful if it claims to be a long-established company.", Severity.MEDIUM)),
            )
            else -> OnlineCheckOutcome(OnlineFeature.DOMAIN_AGE, CheckStatus.CLEAN, "$domain has been registered for $age.")
        }
    }

    fun redirects(original: UrlScanResult, chain: RedirectChain): OnlineCheckOutcome {
        val findings = mutableListOf<Finding>()
        val originalHost = original.url?.host
        val final = urlAnalyzer.analyze(chain.finalUrl)
        val finalHost = final.url?.host
        val finalDisplay = final.url?.unicodeHost ?: finalHost

        if (chain.redirectCount >= MANY_REDIRECTS) {
            findings += Finding(OnlineRuleCodes.MANY_REDIRECTS, "Long chain of redirects", "The link bounces through ${chain.redirectCount} redirects, a trick used to hide the real destination.", Severity.MEDIUM)
        }
        if (originalHost != null && finalHost != null && DomainUtils.registrableDomain(originalHost) != DomainUtils.registrableDomain(finalHost)) {
            findings += Finding(OnlineRuleCodes.CROSS_DOMAIN_REDIRECT, "Leads to a different website", "The link actually opens $finalDisplay.", Severity.INFO, evidence = finalDisplay)
        }
        if (chain.stoppedReason != null) {
            findings += Finding(OnlineRuleCodes.INSECURE_REDIRECT, "Redirect could not be followed safely", chain.stoppedReason, Severity.LOW)
        }
        val known = original.assessment.findings.map { it.ruleCode }.toSet()
        if (chain.redirectCount > 0) {
            final.assessment.findings.filter { it.ruleCode !in known && it.severity != Severity.INFO }.forEach {
                findings += it.copy(ruleCode = OnlineRuleCodes.DESTINATION_PREFIX + it.ruleCode, title = "Destination: ${it.title}")
            }
        }

        val summary = when {
            chain.redirectCount == 0 -> "This link does not redirect anywhere else."
            finalHost != null -> "Really goes to $finalDisplay after ${chain.redirectCount} redirect${if (chain.redirectCount == 1) "" else "s"}."
            else -> "Redirects to a non-web destination."
        }
        val status = when {
            findings.any { it.severity >= Severity.HIGH } -> CheckStatus.DANGER
            findings.any { it.severity >= Severity.LOW } -> CheckStatus.WARNING
            else -> CheckStatus.CLEAN
        }
        return OnlineCheckOutcome(OnlineFeature.LINK_EXPANSION, status, summary, findings)
    }

    /** The offline assessment plus every online finding, re-scored with the same transparent rules. */
    fun combine(type: ScanType, offline: RiskAssessment, outcomes: List<OnlineCheckOutcome>): RiskAssessment =
        scoring.assess(type, offline.findings + outcomes.flatMap { it.findings })

    companion object {
        const val DAY_MILLIS = 86_400_000L
        const val NEW_DOMAIN_DAYS = 30L
        const val YOUNG_DOMAIN_DAYS = 180L
        const val MANY_REDIRECTS = 3

        fun describeAge(days: Long): String = when {
            days < 1 -> "less than a day"
            days < 60 -> "$days day${if (days == 1L) "" else "s"}"
            days < 730 -> "${days / 30} months"
            else -> "${days / 365} years"
        }

        fun threatLabel(type: String): String = when (type.uppercase()) {
            "SOCIAL_ENGINEERING" -> "phishing or deceptive content"
            "MALWARE" -> "malware"
            "UNWANTED_SOFTWARE" -> "unwanted software"
            "POTENTIALLY_HARMFUL_APPLICATION" -> "harmful apps"
            else -> "a security threat"
        }
    }
}
