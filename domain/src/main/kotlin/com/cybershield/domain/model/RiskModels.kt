package com.cybershield.domain.model

/**
 * Risk categories produced by the [com.cybershield.domain.engine.scoring.RiskScoringEngine].
 *
 * The bands follow the documented, transparent classification:
 *  0–24 low, 25–49 medium, 50–74 high, 75–100 very high.
 *
 * Note that [LOW] never means "safe": it only means no warning sign matched an offline rule.
 */
enum class RiskLevel(val minScore: Int, val maxScore: Int) {
    LOW(0, 24),
    MEDIUM(25, 49),
    HIGH(50, 74),
    VERY_HIGH(75, 100);

    companion object {
        fun fromScore(score: Int): RiskLevel {
            val clamped = score.coerceIn(0, 100)
            return entries.first { clamped in it.minScore..it.maxScore }
        }
    }
}

/** How strongly a single finding contributes to a risk score. */
enum class Severity(val points: Int) {
    INFO(0),
    LOW(10),
    MEDIUM(20),
    HIGH(35),
    CRITICAL(60);

    companion object {
        fun fromName(name: String): Severity =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: MEDIUM
    }
}

enum class ScanType { URL, SMS, QR }

/** A single explainable reason that contributed to a score. */
data class Finding(
    val ruleCode: String,
    val title: String,
    val description: String,
    val severity: Severity,
    /** Optional piece of evidence shown to the user, e.g. the matched phrase. */
    val evidence: String? = null,
    /** Optional override of the default points of [severity]. */
    val pointsOverride: Int? = null,
) {
    val points: Int get() = pointsOverride ?: severity.points
}

/** Plain-language guidance shown with every result. */
data class Recommendation(
    val headline: String,
    val steps: List<String>,
)

data class RiskAssessment(
    val score: Int,
    val level: RiskLevel,
    val findings: List<Finding>,
    val recommendation: Recommendation,
)
