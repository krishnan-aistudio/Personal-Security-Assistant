package com.cybershield.domain.engine.sms

import com.cybershield.domain.engine.scoring.RiskScoringEngine
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import com.cybershield.domain.model.SmsScanResult
import com.cybershield.domain.util.extractUrls
import java.util.concurrent.ConcurrentHashMap

/** Offline, rule-based SMS scam detection. Message text never leaves this function. */
interface SmsAnalyzer {
    fun analyze(message: String, rules: List<SmsDetectionRule> = DefaultSmsRules.rules): SmsScanResult
}

class RuleBasedSmsAnalyzer(
    private val urlAnalyzer: UrlAnalyzer,
    private val scoringEngine: RiskScoringEngine,
) : SmsAnalyzer {

    private val regexCache = ConcurrentHashMap<String, Result<Regex>>()

    override fun analyze(message: String, rules: List<SmsDetectionRule>): SmsScanResult {
        val text = message.take(MAX_LENGTH)
        val prepared = neutraliseSafetyAdvice(text.lowercase())

        val matchesByCategory = linkedMapOf<SmsRuleCategory, MutableList<Pair<SmsDetectionRule, String>>>()
        for (rule in rules) {
            if (!rule.enabled) continue
            val regex = compile(rule.pattern) ?: continue
            val match = regex.find(prepared) ?: continue
            matchesByCategory.getOrPut(rule.category) { mutableListOf() } += rule to match.value.trim()
        }

        val findings = mutableListOf<Finding>()
        // Each scam family is counted once, using its strongest matching rule, to keep scores explainable.
        for ((category, matches) in matchesByCategory) {
            val strongest = matches.maxBy { it.first.severity.points }
            findings += Finding(
                ruleCode = strongest.first.ruleCode,
                title = category.title,
                description = category.explanation,
                severity = strongest.first.severity,
                evidence = matches.joinToString(" • ") { "\"${it.second}\"" },
            )
        }

        val urls = extractUrls(text).take(MAX_URLS).map(urlAnalyzer::analyze)
        if (urls.isNotEmpty()) {
            findings += Finding(
                ruleCode = CODE_CONTAINS_LINK,
                title = "Contains ${if (urls.size == 1) "a link" else "${urls.size} links"}",
                description = "Most SMS scams try to get you to open a link. Genuine alerts rarely need you to tap one.",
                severity = Severity.LOW,
            )
            val worst = urls.maxBy { it.assessment.score }
            if (worst.assessment.level >= RiskLevel.MEDIUM) {
                findings += Finding(
                    ruleCode = CODE_RISKY_LINK,
                    title = "The link itself looks suspicious",
                    description = worst.assessment.findings.take(2).joinToString(" ") { it.title + "." },
                    severity = if (worst.assessment.level >= RiskLevel.HIGH) Severity.HIGH else Severity.MEDIUM,
                    evidence = worst.url?.unicodeHost ?: worst.input,
                    pointsOverride = (worst.assessment.score / 2).coerceAtLeast(Severity.LOW.points),
                )
            }
        }

        val categories = matchesByCategory.keys
        val pressure = categories.any { it in ACCOUNT_LURES } && SmsRuleCategory.URGENT_THREAT in categories
        if (pressure) {
            findings += Finding(
                ruleCode = CODE_COMBO_PRESSURE,
                title = "Combines a request with a threat",
                description = "Asking for account action while threatening a deadline is a typical scam pattern.",
                severity = Severity.MEDIUM,
                pointsOverride = 15,
            )
        }
        if (urls.isNotEmpty() && categories.any { it in LINK_LURES }) {
            findings += Finding(
                ruleCode = CODE_COMBO_LINK_LURE,
                title = "Link paired with a money or account lure",
                description = "A link sent together with a prize, refund, payment or account problem is how most phishing SMS work.",
                severity = Severity.MEDIUM,
                pointsOverride = 15,
            )
        }

        return SmsScanResult(
            assessment = scoringEngine.assess(ScanType.SMS, findings),
            suspiciousPhrases = matchesByCategory.values.flatten().map { it.second }.distinct(),
            detectedUrls = urls,
        )
    }

    /** Compiles and caches a rule pattern. Invalid patterns are skipped instead of crashing the scan. */
    private fun compile(pattern: String): Regex? = regexCache.getOrPut(pattern) {
        runCatching { Regex(pattern, setOf(RegexOption.IGNORE_CASE)) }
    }.getOrNull()

    companion object {
        const val MAX_LENGTH = 5_000
        const val MAX_URLS = 10
        const val CODE_CONTAINS_LINK = "SMS_CONTAINS_LINK"
        const val CODE_RISKY_LINK = "SMS_RISKY_LINK"
        const val CODE_COMBO_PRESSURE = "SMS_COMBO_PRESSURE"
        const val CODE_COMBO_LINK_LURE = "SMS_COMBO_LINK_LURE"

        private val ACCOUNT_LURES = setOf(
            SmsRuleCategory.BANK_IMPERSONATION, SmsRuleCategory.KYC_UPDATE, SmsRuleCategory.OTP_REQUEST,
            SmsRuleCategory.FAKE_PAYMENT, SmsRuleCategory.IMPERSONATION, SmsRuleCategory.PERSONAL_DATA,
        )
        private val LINK_LURES = ACCOUNT_LURES + setOf(SmsRuleCategory.LOTTERY_PRIZE, SmsRuleCategory.JOB_OFFER)

        /**
         * Genuine bank alerts say "do not share your OTP". Those phrases are replaced before matching so that
         * safety advice is not mistaken for a request to share.
         */
        private val SAFETY_ADVICE = Regex(
            """\b(do\s+not|don'?t|dont|never|pls\s+do\s+not|please\s+do\s+not|will\s+never|never\s+ever)\s+(share|disclose|tell|give|send|provide|ask(\s+you)?(\s+for|\s+to\s+share)?)\b""",
        )

        fun neutraliseSafetyAdvice(text: String): String = SAFETY_ADVICE.replace(text, " safety-advice ")
    }
}
