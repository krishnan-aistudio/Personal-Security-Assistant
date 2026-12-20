package com.cybershield.domain.online

import java.security.MessageDigest

/**
 * Normalises phone numbers and SMS sender IDs so every user's report of the same scammer matches,
 * then hashes them. Only the hash is sent to the server.
 */
object PhoneNumbers {

    private const val HASH_NAMESPACE = "cybershield-number-v1:"
    /** Indian DLT headers: an optional 2-letter operator/circle prefix, a 6-letter ID and an optional -S/-T/-P/-G suffix. */
    private val SENDER_ID = Regex("^(?:[A-Z]{2}-)?([A-Z0-9]{3,11})(?:-[STPG])?$")

    /** Returns a canonical identifier such as "+919876543210" or "sender:HDFCBK", or null if invalid. */
    fun normalize(input: String, defaultCountryCode: String = "91"): String? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null
        val digits = trimmed.filter { it.isDigit() }
        val hasLetters = trimmed.any { it.isLetter() }
        if (hasLetters) {
            val match = SENDER_ID.matchEntire(trimmed.uppercase().replace(" ", "")) ?: return null
            return "sender:${match.groupValues[1]}"
        }
        if (digits.length < 5) return null
        return when {
            trimmed.startsWith("+") -> "+$digits"
            trimmed.startsWith("00") -> "+${digits.drop(2)}"
            digits.length == 10 && !digits.startsWith("0") -> "+$defaultCountryCode$digits"
            digits.length == 11 && digits.startsWith("0") -> "+$defaultCountryCode${digits.drop(1)}"
            digits.length == 12 && digits.startsWith(defaultCountryCode) -> "+$digits"
            digits.length <= 6 -> "short:$digits" // short codes
            else -> "+$digits"
        }.takeIf { it.length <= 20 }
    }

    fun hash(normalized: String): String =
        MessageDigest.getInstance("SHA-256").digest((HASH_NAMESPACE + normalized).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    /** Masks all but the last few characters for display, e.g. "+91••••••3210". */
    fun mask(normalized: String): String = when {
        normalized.startsWith("sender:") -> normalized.removePrefix("sender:")
        normalized.length <= 6 -> normalized
        else -> normalized.take(3) + "•".repeat(normalized.length - 7) + normalized.takeLast(4)
    }
}

enum class NumberReportCategory(val apiValue: String, val label: String) {
    BANK_FRAUD("bank_fraud", "Fake bank or card call"),
    KYC("kyc", "KYC / account blocking scam"),
    UPI_PAYMENT("upi_payment", "UPI or payment request scam"),
    LOTTERY_PRIZE("lottery_prize", "Lottery or prize scam"),
    JOB_OFFER("job_offer", "Fake job or task scam"),
    LOAN("loan", "Loan app or loan offer scam"),
    IMPERSONATION("impersonation", "Pretends to be police, courier or family"),
    SPAM("spam", "Spam or telemarketing"),
    OTHER("other", "Other scam");

    companion object {
        fun fromApi(value: String): NumberReportCategory? = entries.firstOrNull { it.apiValue == value }
    }
}

data class NumberReputation(
    val reports: Int,
    val categories: Map<NumberReportCategory, Int>,
    val lastReportedAtMillis: Long?,
) {
    val level: CheckStatus
        get() = when {
            reports >= 5 -> CheckStatus.DANGER
            reports >= 1 -> CheckStatus.WARNING
            else -> CheckStatus.CLEAN
        }
}
