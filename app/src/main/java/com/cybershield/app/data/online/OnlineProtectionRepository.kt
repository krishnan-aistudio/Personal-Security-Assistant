package com.cybershield.app.data.online

import android.content.Context
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.UrlScanResult
import com.cybershield.domain.online.AiVerdict
import com.cybershield.domain.online.AppReputation
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.DnsSecurityAnswer
import com.cybershield.domain.online.FreeThreatEvaluator
import com.cybershield.domain.online.FreeThreatVerdict
import com.cybershield.domain.online.MessageRedactor
import com.cybershield.domain.online.NumberReportCategory
import com.cybershield.domain.online.NumberReputation
import com.cybershield.domain.online.OnlineCheckOutcome
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import com.cybershield.domain.online.OnlineUrlEvaluator
import com.cybershield.domain.online.PhoneNumbers
import com.cybershield.domain.online.SafeBrowsingHashes
import com.cybershield.domain.online.SecurityResolver
import com.cybershield.domain.online.ThreatFeedVerdict
import com.cybershield.domain.online.WifiSafetyEvaluator
import com.cybershield.domain.online.WifiSafetyReport
import com.cybershield.domain.online.map
import com.cybershield.domain.model.RiskAssessment
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

/** A scam number lookup result, with the identifier masked for display. */
data class NumberLookup(val display: String, val reputation: NumberReputation)

/** The single entry point screens use for every online feature. Each call checks the user's opt-in first. */
@Singleton
class OnlineProtectionRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val settings: OnlineSettingsRepository,
    private val backend: BackendClient,
    private val direct: DirectLookups,
    private val freeLookups: FreeThreatLookups,
    private val wifiProbe: WifiProbe,
    private val urlAnalyzer: UrlAnalyzer,
    private val evaluator: OnlineUrlEvaluator,
    private val clock: Clock,
    @IoDispatcher private val io: CoroutineDispatcher,
) {
    val isServerConfigured: Boolean get() = backend.isConfigured

    suspend fun anyUrlCheckActive(): Boolean {
        val s = settings.current().settings
        return listOf(OnlineFeature.THREAT_FEEDS, OnlineFeature.FREE_THREAT_LISTS, OnlineFeature.LINK_EXPANSION, OnlineFeature.DOMAIN_AGE).any(s::isActive)
    }

    /** Runs every enabled online link check for one scanned link. */
    suspend fun checkUrl(result: UrlScanResult, expand: Boolean = true): List<OnlineCheckOutcome> = coroutineScope {
        val s = settings.current().settings
        val url = result.url ?: return@coroutineScope emptyList()
        val outcomes = mutableListOf<OnlineCheckOutcome>()

        var final = result
        if (expand && s.isActive(OnlineFeature.LINK_EXPANSION)) {
            when (val chain = direct.expandLink(url.normalized)) {
                is OnlineResult.Success -> {
                    outcomes += evaluator.redirects(result, chain.value)
                    if (chain.value.redirectCount > 0) final = urlAnalyzer.analyze(chain.value.finalUrl)
                }
                is OnlineResult.Failure -> outcomes += unavailable(OnlineFeature.LINK_EXPANSION, chain.message)
                else -> Unit
            }
        }
        val finalDiffers = final.url != null && final.url?.normalized != url.normalized
        val targets = if (finalDiffers) listOf(result, final) else listOf(result)

        val feeds = if (s.isActive(OnlineFeature.THREAT_FEEDS)) async { threatFeeds(targets) } else null
        val freeLists = if (s.isActive(OnlineFeature.FREE_THREAT_LISTS)) async { freeThreatLists(targets) } else null
        val age = if (s.isActive(OnlineFeature.DOMAIN_AGE)) {
            async {
                val host = final.url?.host ?: url.host
                val domain = DirectLookups.registrableForRdap(host)
                when (val registered = direct.domainRegistration(host)) {
                    is OnlineResult.Success -> evaluator.domainAge(domain, registered.value, clock.now())
                    is OnlineResult.Failure -> unavailable(OnlineFeature.DOMAIN_AGE, registered.message)
                    else -> unavailable(OnlineFeature.DOMAIN_AGE, "The domain registry is busy. Try again later.")
                }
            }
        } else {
            null
        }
        feeds?.await()?.let { outcomes += it }
        freeLists?.await()?.let { outcomes += it }
        age?.await()?.let { outcomes += it }
        outcomes
    }

    fun combine(type: ScanType, offline: RiskAssessment, outcomes: List<OnlineCheckOutcome>): RiskAssessment =
        evaluator.combine(type, offline, outcomes)

    private suspend fun threatFeeds(targets: List<UrlScanResult>): OnlineCheckOutcome {
        if (!backend.isConfigured) return unavailable(OnlineFeature.THREAT_FEEDS, "No CyberShield server is set up in this version of the app.")
        val threats = mutableListOf<String>()
        val tags = mutableListOf<String>()
        var sbChecked = false
        var uhChecked = false
        var uhListed = false
        var failure: String? = null
        for (target in targets) {
            val url = target.url ?: continue
            val hashes = SafeBrowsingHashes.hashes(url)
            val request = UrlReputationRequest(hashes.map { it.prefixBase64 }.distinct().take(30), url.host.takeIf { it.contains('.') })
            when (val response = backend.post<UrlReputationRequest, UrlReputationResponse>("/v1/url/reputation", request)) {
                is OnlineResult.Success -> {
                    val body = response.value
                    sbChecked = sbChecked || body.safeBrowsing.available
                    uhChecked = uhChecked || body.urlhaus.available
                    threats += SafeBrowsingHashes.matchingThreats(hashes, body.safeBrowsing.matches.associate { it.fullHash to it.threatTypes })
                    if (body.urlhaus.listed) {
                        uhListed = true
                        tags += body.urlhaus.tags
                    }
                }
                OnlineResult.RateLimited -> failure = "Daily limit reached. Try again tomorrow."
                is OnlineResult.Failure -> failure = response.message
                else -> failure = "Threat feeds are not set up on the server."
            }
        }
        if (!sbChecked && !uhChecked && failure != null) return unavailable(OnlineFeature.THREAT_FEEDS, failure)
        return evaluator.threatFeeds(ThreatFeedVerdict(threats.distinct(), sbChecked, uhListed, uhChecked, tags.distinct()))
    }

    /** Public phishing lists and security DNS, for the link and (if different) where it really goes. */
    private suspend fun freeThreatLists(targets: List<UrlScanResult>): OnlineCheckOutcome = coroutineScope {
        val verdicts = targets.mapNotNull { it.url }.map { url -> async { freeLookups.check(url) } }.map { it.await() }
        if (verdicts.isEmpty()) return@coroutineScope unavailable(OnlineFeature.FREE_THREAT_LISTS, "There is no website to check.")
        val merged = FreeThreatVerdict(
            domain = verdicts.last().domain,
            feedMatches = if (verdicts.all { it.feedMatches == null }) null else verdicts.flatMap { it.feedMatches.orEmpty() },
            dns = SecurityResolver.entries.associateWith { resolver ->
                val answers = verdicts.mapNotNull { it.dns[resolver] }
                when {
                    DnsSecurityAnswer.BLOCKED in answers -> DnsSecurityAnswer.BLOCKED
                    DnsSecurityAnswer.ALLOWED in answers -> DnsSecurityAnswer.ALLOWED
                    else -> DnsSecurityAnswer.UNAVAILABLE
                }
            },
        )
        FreeThreatEvaluator.evaluate(merged)
    }

    private fun unavailable(feature: OnlineFeature, message: String) =
        OnlineCheckOutcome(feature, CheckStatus.UNAVAILABLE, message)

    private suspend inline fun <T> gated(feature: OnlineFeature, block: () -> OnlineResult<T>): OnlineResult<T> {
        if (!settings.isActive(feature)) return OnlineResult.Disabled
        if (feature.needsServer && !backend.isConfigured) return OnlineResult.NotConfigured
        return block()
    }

    // ---- Breach checks ---------------------------------------------------------------------------

    suspend fun passwordTimesSeen(password: String): OnlineResult<Int> =
        gated(OnlineFeature.PASSWORD_BREACH) { direct.passwordTimesSeen(password) }

    suspend fun emailBreaches(email: String): OnlineResult<List<BreachDto>> = gated(OnlineFeature.EMAIL_BREACH) {
        backend.post<EmailBreachRequest, EmailBreachResponse>("/v1/breach/email", EmailBreachRequest(email.trim())).map { it.breaches }
    }

    // ---- App reputation --------------------------------------------------------------------------

    suspend fun appReputation(packageName: String): OnlineResult<AppReputation> = gated(OnlineFeature.APP_REPUTATION) {
        val sha256 = withContext(io) { apkSha256(packageName) } ?: return OnlineResult.Failure("This app's installation file could not be read.")
        backend.post<AppReputationRequest, AppReputationResponse>("/v1/apps/reputation", AppReputationRequest(sha256)).map {
            AppReputation(it.found, it.malicious, it.suspicious, it.harmless, it.undetected, it.threatLabel, it.lastAnalysisDate?.times(1000))
        }
    }

    private fun apkSha256(packageName: String): String? = runCatching {
        val file = File(context.packageManager.getApplicationInfo(packageName, 0).sourceDir)
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    // ---- Scam numbers ----------------------------------------------------------------------------

    suspend fun lookupNumber(input: String): OnlineResult<NumberLookup> = gated(OnlineFeature.SCAM_NUMBERS) {
        val normalized = PhoneNumbers.normalize(input) ?: return OnlineResult.Failure("Enter a phone number or SMS sender ID, e.g. 98765 43210 or VM-HDFCBK.")
        backend.get<NumberLookupResponse>("/v1/numbers/${PhoneNumbers.hash(normalized)}").map { body ->
            NumberLookup(
                display = PhoneNumbers.mask(normalized),
                reputation = NumberReputation(
                    reports = body.reports,
                    categories = body.categories.mapNotNull { (key, count) -> NumberReportCategory.fromApi(key)?.let { it to count } }.toMap(),
                    lastReportedAtMillis = body.lastReportedAt?.times(1000),
                ),
            )
        }
    }

    suspend fun reportNumber(input: String, category: NumberReportCategory): OnlineResult<Unit> = gated(OnlineFeature.SCAM_NUMBERS) {
        val normalized = PhoneNumbers.normalize(input) ?: return OnlineResult.Failure("That does not look like a phone number or sender ID.")
        backend.post<NumberReportRequest, OkResponse>("/v1/numbers/report", NumberReportRequest(PhoneNumbers.hash(normalized), category.apiValue)).map { }
    }

    // ---- Scam alerts -----------------------------------------------------------------------------

    suspend fun alerts(since: Long = 0): OnlineResult<List<AlertDto>> = gated(OnlineFeature.SCAM_ALERTS) {
        val region = settings.current().alertRegion
        backend.get<AlertsResponse>("/v1/alerts?region=$region&since=$since").map { it.alerts }
    }

    // ---- AI analysis -----------------------------------------------------------------------------

    /** Removes personal details on the phone first; only the redacted text is sent. */
    suspend fun analyzeWithAi(message: String): OnlineResult<AiVerdict> = gated(OnlineFeature.AI_ANALYSIS) {
        val redacted = MessageRedactor.redact(message).take(2000)
        if (redacted.length < 5) return OnlineResult.Failure("The message is too short to analyse.")
        backend.post<AiRequest, AiResponse>("/v1/ai/analyze", AiRequest(redacted)).map {
            AiVerdict(
                verdict = when (it.verdict) {
                    "scam" -> AiVerdict.Verdict.SCAM
                    "likely_safe" -> AiVerdict.Verdict.LIKELY_SAFE
                    else -> AiVerdict.Verdict.SUSPICIOUS
                },
                confidence = it.confidence,
                tactics = it.tactics,
                explanation = it.explanation,
                advice = it.advice,
            )
        }
    }

    // ---- Wi-Fi -----------------------------------------------------------------------------------

    suspend fun wifiCheck(): OnlineResult<WifiSafetyReport> = gated(OnlineFeature.WIFI_CHECK) {
        OnlineResult.Success(WifiSafetyEvaluator.evaluate(wifiProbe.snapshot()))
    }
}
