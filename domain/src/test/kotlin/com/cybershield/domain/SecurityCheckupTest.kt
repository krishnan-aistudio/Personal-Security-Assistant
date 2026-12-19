package com.cybershield.domain

import com.cybershield.domain.engine.checkup.CheckStatus
import com.cybershield.domain.engine.checkup.DeviceSecuritySignals
import com.cybershield.domain.engine.checkup.HabitSignals
import com.cybershield.domain.engine.checkup.SecurityCheckup
import com.cybershield.domain.engine.checkup.SecurityCheckupCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class SecurityCheckupTest {

    private val calculator = SecurityCheckupCalculator { LocalDate.of(2026, 12, 1) }

    @Test fun `all checks passed gives 100`() {
        val result = calculator.calculate(
            DeviceSecuritySignals(true, false, 35, "2026-11-05"),
            HabitSignals(scansLast30Days = 3, permissionsReviewedLast30Days = true, articlesRead = 5),
        )
        assertEquals(100, result.score)
    }

    @Test fun `unknown checks are excluded instead of counted as passed`() {
        val result = calculator.calculate(
            DeviceSecuritySignals(false, true, 26, null),
            HabitSignals(0, false, 0),
        )
        assertEquals(0, result.score)
        assertEquals(CheckStatus.UNKNOWN, result.items.first { it.id == "security_patch" }.status)
    }

    @Test fun `old security patch needs attention`() {
        val result = calculator.calculate(DeviceSecuritySignals(true, false, 35, "2025-01-01"), HabitSignals(0, true, 3))
        assertEquals(CheckStatus.ATTENTION, result.items.first { it.id == "security_patch" }.status)
    }

    @Test fun `disclaimer never claims the device is malware free`() {
        assertTrue(SecurityCheckup.DISCLAIMER.contains("does not mean your device is free of malware"))
    }
}
