package com.cybershield.domain.engine.qr

import com.cybershield.domain.engine.scoring.RiskScoringEngine
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.QrContent
import com.cybershield.domain.model.QrScanResult
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import com.cybershield.domain.model.UrlScanResult
import com.cybershield.domain.util.extractUrls

/** Classifies a decoded QR payload and analyses any destination it contains. */
interface QrAnalyzer {
    fun analyze(rawValue: String): QrScanResult
    fun classify(rawValue: String): QrContent
}

class DefaultQrAnalyzer(
    private val urlAnalyzer: UrlAnalyzer,
    private val scoringEngine: RiskScoringEngine,
) : QrAnalyzer {

    override fun classify(rawValue: String): QrContent {
        val raw = rawValue.trim()
        val lower = raw.lowercase()
        return when {
            lower.startsWith("http://") || lower.startsWith("https://") || lower.startsWith("www.") -> QrContent.Web(raw)
            lower.startsWith("upi://") -> parseUpi(raw)
            lower.startsWith("wifi:") -> parseWifi(raw)
            lower.startsWith("tel:") -> QrContent.Phone(raw, raw.substringAfter(':'))
            lower.startsWith("smsto:") || lower.startsWith("sms:") -> {
                val parts = raw.substringAfter(':').split(':', limit = 2)
                QrContent.Sms(raw, parts[0].substringBefore('?'), parts.getOrNull(1) ?: raw.substringAfter("body=", "").ifEmpty { null })
            }
            lower.startsWith("mailto:") -> QrContent.Email(raw, raw.substringAfter(':').substringBefore('?'))
            Regex("^[a-z][a-z0-9+.-]{1,30}:").containsMatchIn(lower) && !lower.startsWith("begin:") &&
                !lower.startsWith("mecard:") && !lower.startsWith("geo:") ->
                QrContent.AppLink(raw, lower.substringBefore(':'))
            else -> QrContent.Text(raw)
        }
    }

    override fun analyze(rawValue: String): QrScanResult {
        val content = classify(rawValue.take(MAX_LENGTH))
        val findings = mutableListOf<Finding>()
        var urlResult: UrlScanResult? = null

        when (content) {
            is QrContent.Web -> {
                urlResult = urlAnalyzer.analyze(content.raw)
                findings += urlResult.assessment.findings
            }
            is QrContent.UpiPayment -> {
                findings += Finding(
                    "QR_UPI_PAYMENT",
                    "This QR code sends money from your account",
                    "Scanning a UPI QR code and entering your PIN always pays someone. You never need to scan a QR code or enter your PIN to receive money.",
                    Severity.MEDIUM,
                    evidence = listOfNotNull(content.payeeName, content.payeeAddress).joinToString(" • ").ifEmpty { null },
                )
                if (!content.amount.isNullOrBlank()) {
                    findings += Finding(
                        "QR_UPI_PRESET_AMOUNT",
                        "Amount is already filled in (₹${content.amount})",
                        "Check the amount and the payee name carefully before you approve the payment.",
                        Severity.LOW,
                        evidence = "₹${content.amount}",
                    )
                }
                val note = content.note?.lowercase().orEmpty()
                if (RECEIVE_WORDS.any { note.contains(it) }) {
                    findings += Finding(
                        "QR_UPI_RECEIVE_LURE",
                        "Claims you will receive money",
                        "The payment note mentions a refund, prize or cashback, but this QR code takes money from you.",
                        Severity.HIGH,
                        evidence = content.note,
                    )
                }
                if (content.payeeAddress.isNullOrBlank()) {
                    findings += Finding(
                        "QR_UPI_MISSING_PAYEE",
                        "Payee address is missing",
                        "A valid UPI QR code always includes the payee's UPI ID.",
                        Severity.MEDIUM,
                    )
                }
            }
            is QrContent.Wifi -> {
                if (content.security.isNullOrBlank() || content.security.equals("nopass", true)) {
                    findings += Finding(
                        "QR_WIFI_OPEN",
                        "Open Wi-Fi network",
                        "This network has no password, so others nearby may see your traffic. Avoid banking on it.",
                        Severity.LOW,
                        evidence = content.ssid,
                    )
                } else if (content.security.equals("WEP", true)) {
                    findings += Finding(
                        "QR_WIFI_WEP",
                        "Outdated Wi-Fi security (WEP)",
                        "WEP can be cracked in minutes. Treat this network like an open one.",
                        Severity.LOW,
                        evidence = content.ssid,
                    )
                }
            }
            is QrContent.Phone -> findings += Finding(
                "QR_PHONE",
                "Starts a phone call",
                "Check the number before calling. Scam QR codes may connect you to fake helplines or premium-rate numbers.",
                Severity.LOW,
                evidence = content.number,
            )
            is QrContent.Sms -> findings += Finding(
                "QR_SMS",
                "Prepares a text message",
                "Sending SMS to unknown numbers can subscribe you to paid services or confirm your number to scammers.",
                Severity.LOW,
                evidence = content.number,
            )
            is QrContent.Email -> Unit
            is QrContent.AppLink -> {
                urlResult = urlAnalyzer.analyze(content.raw)
                findings += urlResult.assessment.findings.ifEmpty {
                    listOf(
                        Finding(
                            "QR_APP_LINK",
                            "Opens another app (${content.scheme}:)",
                            "This QR code launches an app instead of a web page. Only continue if you know what it does.",
                            Severity.LOW,
                            evidence = "${content.scheme}:",
                        ),
                    )
                }
            }
            is QrContent.Text -> {
                val embedded = extractUrls(content.raw).firstOrNull()
                if (embedded != null) {
                    urlResult = urlAnalyzer.analyze(embedded)
                    findings += urlResult.assessment.findings
                }
            }
        }
        return QrScanResult(content, scoringEngine.assess(ScanType.QR, findings), urlResult)
    }

    private fun parseUpi(raw: String): QrContent.UpiPayment {
        val params = UrlParser.queryParameters(raw.substringAfter('?', ""))
            .associate { it.first.lowercase() to it.second }
        return QrContent.UpiPayment(
            raw = raw,
            payeeAddress = params["pa"],
            payeeName = params["pn"],
            amount = params["am"]?.takeIf { it.isNotBlank() },
            note = params["tn"],
        )
    }

    private fun parseWifi(raw: String): QrContent.Wifi {
        val fields = mutableMapOf<String, String>()
        WIFI_FIELD.findAll(raw.substringAfter(':')).forEach { m ->
            fields[m.groupValues[1].uppercase()] = m.groupValues[2].replace(Regex("""\\(.)"""), "$1")
        }
        return QrContent.Wifi(raw, fields["S"], fields["T"], fields["H"].equals("true", true))
    }

    companion object {
        const val MAX_LENGTH = 4_096
        private val WIFI_FIELD = Regex("""([A-Za-z]):((?:\\.|[^;])*);""")
        private val RECEIVE_WORDS = listOf("refund", "cashback", "prize", "reward", "receive", "lottery", "won", "credit")
    }
}
