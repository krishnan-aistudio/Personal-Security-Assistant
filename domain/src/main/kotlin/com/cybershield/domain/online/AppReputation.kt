package com.cybershield.domain.online

/** VirusTotal results for an app's installation file, looked up by SHA-256. */
data class AppReputation(
    val found: Boolean,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val threatLabel: String?,
    val lastAnalysisMillis: Long?,
) {
    enum class Verdict(val label: String) {
        DANGEROUS("Flagged as malware by several engines"),
        SUSPICIOUS("Flagged by a few engines"),
        NO_DETECTIONS("No antivirus engine flagged this app"),
        UNKNOWN("Not in the VirusTotal database"),
    }

    val engines: Int get() = malicious + suspicious + harmless + undetected

    val verdict: Verdict
        get() = when {
            !found -> Verdict.UNKNOWN
            malicious >= 3 -> Verdict.DANGEROUS
            malicious >= 1 || suspicious >= 2 -> Verdict.SUSPICIOUS
            else -> Verdict.NO_DETECTIONS
        }

    val explanation: String
        get() = when (verdict) {
            Verdict.DANGEROUS -> "$malicious of $engines antivirus engines detect this app as harmful" +
                (threatLabel?.let { " ($it)" } ?: "") + ". Consider uninstalling it."
            Verdict.SUSPICIOUS -> "$malicious malicious and $suspicious suspicious detections out of $engines engines. " +
                "A few detections can be false alarms, so check where you installed it from."
            Verdict.NO_DETECTIONS -> "None of the $engines engines flagged this exact version. This lowers the risk but is not a guarantee."
            Verdict.UNKNOWN -> "No one has submitted this exact version yet. Apps from Google Play are often missing; sideloaded apps deserve extra care."
        }
}
