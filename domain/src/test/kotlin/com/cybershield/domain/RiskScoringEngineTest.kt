package com.cybershield.domain

import com.cybershield.domain.engine.scoring.DefaultRiskScoringEngine
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Test

class RiskScoringEngineTest {

    private val engine = DefaultRiskScoringEngine()

    @Test fun `classification boundaries follow the documented bands`() {
        assertEquals(RiskLevel.LOW, RiskLevel.fromScore(0))
        assertEquals(RiskLevel.LOW, RiskLevel.fromScore(24))
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(25))
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(49))
        assertEquals(RiskLevel.HIGH, RiskLevel.fromScore(50))
        assertEquals(RiskLevel.HIGH, RiskLevel.fromScore(74))
        assertEquals(RiskLevel.VERY_HIGH, RiskLevel.fromScore(75))
        assertEquals(RiskLevel.VERY_HIGH, RiskLevel.fromScore(100))
        assertEquals(RiskLevel.LOW, RiskLevel.fromScore(-5))
        assertEquals(RiskLevel.VERY_HIGH, RiskLevel.fromScore(500))
    }

    @Test fun `score is the capped sum of finding points`() {
        val findings = listOf(
            Finding("A", "a", "", Severity.MEDIUM),
            Finding("B", "b", "", Severity.HIGH),
        )
        assertEquals(55, engine.assess(ScanType.URL, findings).score)
        val many = (1..10).map { Finding("C$it", "c", "", Severity.CRITICAL) }
        assertEquals(100, engine.assess(ScanType.URL, many).score)
    }

    @Test fun `duplicate rule codes are counted once`() {
        val findings = listOf(Finding("A", "a", "", Severity.HIGH), Finding("A", "a", "", Severity.HIGH))
        assertEquals(35, engine.assess(ScanType.SMS, findings).score)
    }

    @Test fun `no findings means low risk with caution`() {
        val assessment = engine.assess(ScanType.QR, emptyList())
        assertEquals(0, assessment.score)
        assertEquals(RiskLevel.LOW, assessment.level)
        assertEquals("No warning signs found, but stay careful", assessment.recommendation.headline)
    }

    @Test fun `findings are ordered by impact`() {
        val findings = listOf(Finding("L", "l", "", Severity.LOW), Finding("H", "h", "", Severity.HIGH))
        assertEquals(listOf("H", "L"), engine.assess(ScanType.URL, findings).findings.map { it.ruleCode })
    }
}
