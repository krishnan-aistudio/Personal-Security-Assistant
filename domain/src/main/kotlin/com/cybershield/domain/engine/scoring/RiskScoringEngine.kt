package com.cybershield.domain.engine.scoring

import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.Recommendation
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanType

/**
 * Turns a list of explainable findings into a score, a level and a recommendation.
 *
 * The algorithm is intentionally simple so users can understand it:
 * every finding adds the points of its severity, and the total is capped at 100.
 * Duplicate rule codes are only counted once.
 */
interface RiskScoringEngine {
    fun assess(type: ScanType, findings: List<Finding>): RiskAssessment
    fun classify(score: Int): RiskLevel = RiskLevel.fromScore(score)
    /** Plain-language advice for a scan type and risk level. */
    fun recommendationFor(type: ScanType, level: RiskLevel): Recommendation
}

class DefaultRiskScoringEngine : RiskScoringEngine {

    override fun assess(type: ScanType, findings: List<Finding>): RiskAssessment {
        val unique = findings.distinctBy { it.ruleCode }
            .sortedByDescending { it.points }
        val score = unique.sumOf { it.points }.coerceIn(0, MAX_SCORE)
        val level = classify(score)
        return RiskAssessment(
            score = score,
            level = level,
            findings = unique,
            recommendation = recommendationFor(type, level),
        )
    }

    override fun recommendationFor(type: ScanType, level: RiskLevel): Recommendation {
        val subject = when (type) {
            ScanType.URL -> "link"
            ScanType.SMS -> "message"
            ScanType.QR -> "QR code"
        }
        return when (level) {
            RiskLevel.LOW -> Recommendation(
                headline = "No warning signs found, but stay careful",
                steps = listOf(
                    "Offline checks cannot detect newly reported threats, so this $subject is not guaranteed to be safe.",
                    "Only continue if you expected this $subject and trust the sender.",
                    "Never share OTPs, PINs or passwords, even on sites that look genuine.",
                ),
            )
            RiskLevel.MEDIUM -> Recommendation(
                headline = "Be cautious with this $subject",
                steps = listOf(
                    "Check the sender or website through an official app or number you already know.",
                    "Do not enter passwords, card details or OTPs.",
                    "If in doubt, ignore it. Genuine organisations will reach you another way.",
                ),
            )
            RiskLevel.HIGH -> Recommendation(
                headline = "This $subject shows strong signs of a scam",
                steps = listOf(
                    "Do not open links, call numbers or reply.",
                    "Do not share personal, banking or OTP details.",
                    "Contact the organisation using its official website or the number on your card.",
                    "Delete it, and report it if your carrier or bank offers a reporting channel.",
                ),
            )
            RiskLevel.VERY_HIGH -> Recommendation(
                headline = "Very likely dangerous. Do not interact",
                steps = listOf(
                    "Do not open, pay, reply or call.",
                    "If you already shared details or paid, contact your bank immediately and change your passwords.",
                    "In India you can report cyber fraud at cybercrime.gov.in or by calling 1930.",
                    "Block the sender and delete the $subject.",
                ),
            )
        }
    }

    companion object {
        const val MAX_SCORE = 100
    }
}
