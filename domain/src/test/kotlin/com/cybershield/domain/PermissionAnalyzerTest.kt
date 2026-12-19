package com.cybershield.domain

import com.cybershield.domain.engine.permission.DefaultPermissionAnalyzer
import com.cybershield.domain.engine.permission.InstalledAppInfo
import com.cybershield.domain.engine.permission.PermissionGroup
import com.cybershield.domain.engine.permission.ReviewPriority
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionAnalyzerTest {

    private val analyzer = DefaultPermissionAnalyzer()

    private fun app(requested: Set<String>, granted: Set<String> = requested, targetSdk: Int = 35) = InstalledAppInfo(
        packageName = "com.example.app",
        appName = "Example",
        isSystemApp = false,
        requestedPermissions = requested.map { "android.permission.$it" }.toSet(),
        grantedPermissions = granted.map { "android.permission.$it" }.toSet(),
        targetSdk = targetSdk,
    )

    @Test fun `app without sensitive permissions needs no review`() {
        val report = analyzer.analyze(app(setOf("INTERNET", "VIBRATE")))
        assertEquals(ReviewPriority.NONE, report.priority)
        assertTrue(report.grants.isEmpty())
    }

    @Test fun `requested but denied permissions are not counted as granted`() {
        val report = analyzer.analyze(app(setOf("CAMERA", "RECORD_AUDIO"), granted = emptySet()))
        assertFalse(report.has(PermissionGroup.CAMERA))
        assertEquals(ReviewPriority.NONE, report.priority)
        assertEquals(2, report.grants.size)
    }

    @Test fun `maps permissions to groups`() {
        val report = analyzer.analyze(app(setOf("CAMERA", "ACCESS_COARSE_LOCATION", "READ_CONTACTS")))
        assertTrue(report.has(PermissionGroup.CAMERA))
        assertTrue(report.has(PermissionGroup.LOCATION))
        assertTrue(report.has(PermissionGroup.CONTACTS))
        assertEquals("Approximate location only.", report.grants.first { it.group == PermissionGroup.LOCATION }.note)
    }

    @Test fun `sms access asks for a review but never claims malware`() {
        val report = analyzer.analyze(app(setOf("READ_SMS", "READ_CONTACTS")))
        assertEquals(ReviewPriority.HIGH, report.priority)
        val text = (report.observations + report.priority.label).joinToString(" ").lowercase()
        assertFalse(text.contains("malware"))
        assertFalse(text.contains("malicious"))
    }

    @Test fun `background location is called out`() {
        val report = analyzer.analyze(app(setOf("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION")))
        assertTrue(report.observations.any { it.contains("background") })
    }

    @Test fun `old target sdk is noted`() {
        val report = analyzer.analyze(app(setOf("CAMERA"), targetSdk = 26))
        assertTrue(report.observations.any { it.contains("older Android version") })
    }

    @Test fun `camera and microphone together is a review`() {
        val report = analyzer.analyze(app(setOf("CAMERA", "RECORD_AUDIO")))
        assertEquals(ReviewPriority.REVIEW, report.priority)
    }
}
