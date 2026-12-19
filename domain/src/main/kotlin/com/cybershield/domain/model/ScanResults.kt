package com.cybershield.domain.model

/** Safe, normalised view of a URL. Never contains the raw user input. */
data class NormalizedUrl(
    val original: String,
    val scheme: String?,
    val host: String,
    /** Host converted to Unicode for display (may differ from [host] for punycode). */
    val unicodeHost: String,
    val port: Int?,
    val path: String,
    val query: String?,
    val fragment: String?,
    val hasUserInfo: Boolean,
    val schemeWasMissing: Boolean,
) {
    /** URL rebuilt from parts, using the ASCII host. */
    val normalized: String
        get() = buildString {
            append(scheme ?: "https").append("://").append(host)
            if (port != null) append(':').append(port)
            append(path.ifEmpty { "/" })
            if (!query.isNullOrEmpty()) append('?').append(query)
        }
}

data class UrlScanResult(
    val input: String,
    val url: NormalizedUrl?,
    val assessment: RiskAssessment,
)

data class SmsScanResult(
    val assessment: RiskAssessment,
    val suspiciousPhrases: List<String>,
    val detectedUrls: List<UrlScanResult>,
)

sealed interface QrContent {
    val raw: String

    data class Web(override val raw: String) : QrContent
    data class UpiPayment(
        override val raw: String,
        val payeeAddress: String?,
        val payeeName: String?,
        val amount: String?,
        val note: String?,
    ) : QrContent
    data class Wifi(
        override val raw: String,
        val ssid: String?,
        val security: String?,
        val hidden: Boolean,
    ) : QrContent
    data class Phone(override val raw: String, val number: String) : QrContent
    data class Sms(override val raw: String, val number: String, val body: String?) : QrContent
    data class Email(override val raw: String, val address: String) : QrContent
    data class AppLink(override val raw: String, val scheme: String) : QrContent
    data class Text(override val raw: String) : QrContent
}

data class QrScanResult(
    val content: QrContent,
    val assessment: RiskAssessment,
    /** Result of URL analysis when the QR code contains (or is) a link. */
    val urlResult: UrlScanResult?,
)
