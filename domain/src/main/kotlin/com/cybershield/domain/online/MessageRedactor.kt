package com.cybershield.domain.online

/**
 * Removes personal details from a message before an optional AI check, on the phone.
 * Links keep only their domain, because the domain is useful evidence and not personal.
 */
object MessageRedactor {

    private val URL = Regex("""(?i)\b((?:https?://|www\.)[^\s<>"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|info|xyz|top|ly|io|co|me|app|link|site|online|club|live|shop|gl|to)(?:/[^\s<>"']*)?)""")
    private val EMAIL = Regex("""(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b""")
    private val UPI = Regex("""(?i)\b[a-z0-9._-]{2,}@[a-z]{2,}\b""")
    private val AMOUNT = Regex("""(?i)(?:rs\.?|inr|₹)\s?\d[\d,]*(?:\.\d{1,2})?""")
    private val LONG_NUMBER = Regex("""(?<![A-Za-z])\+?\d[\d\s-]{2,}\d(?![A-Za-z])""")

    fun redact(text: String): String {
        val amounts = mutableListOf<String>()
        var result = AMOUNT.replace(text) { match ->
            amounts += match.value
            "\u0000AMOUNT${amounts.lastIndex}\u0000"
        }
        result = EMAIL.replace(result, "[EMAIL]")
        result = URL.replace(result) { match -> "[LINK:${hostOf(match.value)}]" }
        result = UPI.replace(result, "[UPI_ID]")
        result = LONG_NUMBER.replace(result) { match ->
            if (match.value.count { it.isDigit() } >= 4) "[NUMBER]" else match.value
        }
        amounts.forEachIndexed { index, value -> result = result.replace("\u0000AMOUNT$index\u0000", value) }
        return result.trim()
    }

    private fun hostOf(link: String): String =
        link.replace(Regex("(?i)^https?://"), "").substringBefore('/').substringBefore('?').substringBefore('#')
            .substringAfter('@').substringBefore(':').lowercase().removePrefix("www.")
}

/** The AI's view of a message, returned by the server. */
data class AiVerdict(
    val verdict: Verdict,
    val confidence: String,
    val tactics: List<String>,
    val explanation: String,
    val advice: List<String>,
) {
    enum class Verdict(val label: String) { SCAM("Likely a scam"), SUSPICIOUS("Suspicious"), LIKELY_SAFE("Probably safe") }
}
