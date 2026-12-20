package com.cybershield.domain.engine.sms

import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.SmsScanResult

/** Inbox categories, in the order they are shown. Labels and descriptions are shown to users. */
enum class SmsCategory(val label: String, val description: String) {
    SCAM("Scam", "Strong signs of fraud or phishing. Don't open links, call back or reply."),
    SUSPICIOUS("Suspicious", "Some warning signs. Check the sender through an official app or number first."),
    OTP("OTP & codes", "One-time passwords and verification codes. Never share them with anyone."),
    TRANSACTION("Bank & payments", "Debits, credits, UPI payments, balances and card alerts."),
    UPDATES("Updates", "Orders, deliveries, bills, bookings and other service messages."),
    PROMOTION("Promotions", "Offers, sales and marketing messages."),
    PERSONAL("Personal", "Messages from people, sent from a phone number."),
}

/** One SMS read from the phone. The body stays in memory and is never stored by CyberShield. */
data class SmsMessage(
    val id: Long,
    val sender: String,
    val body: String,
    val timestampMillis: Long,
)

data class CategorizedSms(
    val message: SmsMessage,
    val category: SmsCategory,
    val scan: SmsScanResult,
)

/**
 * Sorts SMS into [SmsCategory] buckets, fully offline.
 *
 * Every message first goes through the scam engine ([SmsAnalyzer]); risky messages are filed as
 * [SmsCategory.SCAM] or [SmsCategory.SUSPICIOUS] whatever else they look like, so a fake "bank alert"
 * never hides among real ones. Everything else is sorted by simple, explainable keyword rules and the
 * shape of the sender ID.
 */
class SmsCategorizer(private val analyzer: SmsAnalyzer) {

    fun categorize(message: SmsMessage, rules: List<SmsDetectionRule> = DefaultSmsRules.rules): CategorizedSms {
        val scan = analyzer.analyze(message.body, rules)
        return CategorizedSms(message, categoryFor(message, scan), scan)
    }

    fun categorizeAll(messages: List<SmsMessage>, rules: List<SmsDetectionRule> = DefaultSmsRules.rules): List<CategorizedSms> =
        messages.map { categorize(it, rules) }

    internal fun categoryFor(message: SmsMessage, scan: SmsScanResult): SmsCategory {
        val text = message.body.take(RuleBasedSmsAnalyzer.MAX_LENGTH).lowercase()
        val sender = SenderKind.of(message.sender)
        val level = scan.assessment.level

        if (level >= RiskLevel.HIGH) return SmsCategory.SCAM
        if (level == RiskLevel.MEDIUM) {
            // Marketing texts often carry a link and "click here" or "today only". Those alone are not a scam
            // sign when a registered business sender is clearly advertising.
            val onlySoftSigns = scan.assessment.findings.all { it.ruleCode in SOFT_SIGNS }
            val advertising = sender == SenderKind.BUSINESS && (PROMO_HEADER.matches(message.sender) || PROMOTION.containsMatchIn(text))
            if (!(onlySoftSigns && advertising)) return SmsCategory.SUSPICIOUS
        }

        return when {
            OTP.containsMatchIn(text) -> SmsCategory.OTP
            PROMO_HEADER.matches(message.sender) -> SmsCategory.PROMOTION
            TRANSACTION.containsMatchIn(text) || (AMOUNT.containsMatchIn(text) && MONEY_WORDS.containsMatchIn(text)) -> SmsCategory.TRANSACTION
            PROMOTION.containsMatchIn(text) && sender != SenderKind.PERSON -> SmsCategory.PROMOTION
            sender == SenderKind.PERSON -> SmsCategory.PERSONAL
            else -> SmsCategory.UPDATES
        }
    }

    internal enum class SenderKind {
        /** A normal phone number, such as +91 98765 43210. */
        PERSON,
        /** An alphanumeric sender ID (VM-HDFCBK) or a short code (56767). */
        BUSINESS;

        companion object {
            fun of(sender: String): SenderKind {
                val digits = sender.filter(Char::isDigit)
                val isNumber = sender.all { it.isDigit() || it in "+-() " }
                return if (isNumber && digits.length >= 8) PERSON else BUSINESS
            }
        }
    }

    companion object {
        private val SOFT_SIGNS = setOf(
            RuleBasedSmsAnalyzer.CODE_CONTAINS_LINK, "SMS_CTA_001", "SMS_URG_001", "SMS_LOT_003",
        )

        /** Indian DLT headers end in -P for promotional traffic (for example AX-FLPKRT-P). */
        private val PROMO_HEADER = Regex("""(?i)^[a-z]{2}-[a-z0-9]{3,9}-p$""")

        private val OTP = Regex(
            """\b(otp|one[\s-]time\s+(password|pin|code)|verification\s+code|security\s+code|login\s+code|auth(entication)?\s+code|passcode|2fa)\b""" +
                """|\b\d{4,8}\b\s+is\s+(your|the)\b.{0,40}\bcode\b|\bcode\b.{0,15}\b(\d{4,8}|\d{3}[\s-]\d{3})\b""",
        )

        private val TRANSACTION = Regex(
            """\b(debited|credited|withdrawn|withdrawal|spent|txn|transaction|transferred|upi|neft|imps|rtgs|avl\.?\s*bal|available\s+bal(ance)?|a/c\s*(no\.?)?\s*[x*]+\d+|card\s+(ending|no\.?)\s*[x*]*\d{3,4}|emi|mini\s+statement)\b""",
        )
        private val AMOUNT = Regex("""(rs\.?|inr|₹|\$|usd|eur|£|aed)\s?\d[\d,]*(\.\d+)?""")
        private val MONEY_WORDS = Regex("""\b(paid|payment|received|sent|refund|balance|bill\s+of|amount)\b""")

        private val PROMOTION = Regex(
            """\b(offer|sale|discount|cashback|coupon|voucher|deal|deals|shop\s+now|buy\s+now|order\s+now|book\s+now|""" +
                """flat\s+\d+|\d+\s?%\s?off|upto|up\s+to\s+\d+|free\s+(delivery|gift|trial)|limited\s+(time|period)|exclusive|""" +
                """subscribe|unsubscribe|opt[\s-]?out|t&c|tnc|sms\s+stop|stop\s+to)\b""",
        )
    }
}
