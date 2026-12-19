package com.cybershield.domain.usecase

import com.cybershield.domain.engine.qr.QrAnalyzer
import com.cybershield.domain.engine.sms.SmsAnalyzer
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.model.QrContent
import com.cybershield.domain.model.QrScanResult
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.SmsScanResult
import com.cybershield.domain.model.UrlScanResult
import com.cybershield.domain.repository.ScanHistoryRepository
import com.cybershield.domain.repository.SecurityRuleRepository
import com.cybershield.domain.util.Redaction

/** The outcome of any scan, held in memory for the result screen. */
sealed interface ScanOutcome {
    val historyId: Long?

    data class Url(val result: UrlScanResult, override val historyId: Long?) : ScanOutcome
    data class Sms(val result: SmsScanResult, override val historyId: Long?) : ScanOutcome
    data class Qr(val result: QrScanResult, override val historyId: Long?) : ScanOutcome
}

class ScanUrlUseCase(
    private val analyzer: UrlAnalyzer,
    private val history: ScanHistoryRepository,
) {
    suspend operator fun invoke(input: String): ScanOutcome.Url {
        val result = analyzer.analyze(input)
        val url = result.url
        val id = when {
            url != null -> history.save(ScanType.URL, result.input, Redaction.redactUrl(url), result.assessment)
            // Non-web links (javascript:, intent:, ...) are recorded by type only, never by content.
            result.assessment.score > 0 -> history.save(
                ScanType.URL,
                result.input,
                "Non-web link (${result.input.substringBefore(':').take(20).lowercase()}:)",
                result.assessment,
            )
            else -> null
        }
        return ScanOutcome.Url(result, id)
    }
}

class ScanSmsUseCase(
    private val analyzer: SmsAnalyzer,
    private val rules: SecurityRuleRepository,
    private val history: ScanHistoryRepository,
) {
    suspend operator fun invoke(message: String): ScanOutcome.Sms {
        val result = analyzer.analyze(message, rules.enabledSmsRules())
        // The SMS text itself is never stored, only a description of what was found.
        val hosts = result.detectedUrls.mapNotNull { it.url?.unicodeHost }.distinct()
        val summary = buildString {
            append("Message check: ")
            val signs = result.assessment.findings.size
            append(if (signs == 0) "no warning signs" else "$signs warning sign${if (signs == 1) "" else "s"}")
            if (hosts.isNotEmpty()) append(" • links to ").append(hosts.take(3).joinToString(", "))
        }
        val id = history.save(ScanType.SMS, message, summary, result.assessment)
        return ScanOutcome.Sms(result, id)
    }
}

class ScanQrUseCase(
    private val analyzer: QrAnalyzer,
    private val history: ScanHistoryRepository,
) {
    suspend operator fun invoke(rawValue: String): ScanOutcome.Qr {
        val result = analyzer.analyze(rawValue)
        val id = history.save(ScanType.QR, rawValue, summaryFor(result), result.assessment)
        return ScanOutcome.Qr(result, id)
    }

    private fun summaryFor(result: QrScanResult): String {
        val url = result.urlResult?.url
        return when (val content = result.content) {
            is QrContent.Web -> url?.let(Redaction::redactUrl) ?: "Web link"
            is QrContent.UpiPayment -> "UPI payment request" + (content.payeeName?.let { " to $it" } ?: "")
            is QrContent.Wifi -> "Wi-Fi network" + (content.ssid?.let { " \"$it\"" } ?: "")
            is QrContent.Phone -> "Phone number"
            is QrContent.Sms -> "Text message to a number"
            is QrContent.Email -> "Email address"
            is QrContent.AppLink -> "App link (${content.scheme}:)"
            is QrContent.Text -> if (url != null) "Text with link to ${url.unicodeHost}" else "Plain text"
        }
    }
}
