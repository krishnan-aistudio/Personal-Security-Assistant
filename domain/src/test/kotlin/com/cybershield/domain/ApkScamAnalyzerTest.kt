package com.cybershield.domain

import com.cybershield.domain.engine.apk.ApkFacts
import com.cybershield.domain.engine.apk.ApkSource
import com.cybershield.domain.engine.apk.RuleBasedApkScamAnalyzer
import com.cybershield.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkScamAnalyzerTest {

    private val analyzer = RuleBasedApkScamAnalyzer()
    private fun codes(facts: ApkFacts) = analyzer.analyze(facts).assessment.findings.map { it.ruleCode }

    @Test fun `fake wedding invitation apk is quarantined`() {
        val result = analyzer.analyze(
            ApkFacts(
                source = ApkSource.FILE,
                fileName = "Wedding_Invitation_Card.apk",
                appLabel = "Wedding Card",
                requestedPermissions = setOf("android.permission.RECEIVE_SMS", "android.permission.READ_SMS", "android.permission.SEND_SMS"),
            ),
        )
        assertTrue(result.shouldQuarantine)
        assertEquals(RiskLevel.VERY_HIGH, result.assessment.level)
        assertTrue("APK_LURE_WEDDING" in result.assessment.findings.map { it.ruleCode })
        assertEquals("Don't install this app", result.assessment.recommendation.headline)
    }

    @Test fun `e-challan, court summons and power cut lures are recognised`() {
        assertTrue("APK_LURE_CHALLAN" in codes(ApkFacts(ApkSource.FILE, fileName = "e-Challan_RTO.apk")))
        assertTrue("APK_LURE_COURT" in codes(ApkFacts(ApkSource.FILE, fileName = "court_summons_2026.apk")))
        assertTrue("APK_LURE_POWER" in codes(ApkFacts(ApkSource.FILE, fileName = "KSEB Bill Disconnection.apk")))
    }

    @Test fun `double extension is critical`() {
        val result = analyzer.analyze(ApkFacts(ApkSource.FILE, fileName = "invoice.pdf.apk"))
        assertTrue("APK_DOUBLE_EXTENSION" in result.assessment.findings.map { it.ruleCode })
        assertTrue(result.shouldQuarantine)
    }

    @Test fun `sideloaded bank lookalike is flagged as impersonation`() {
        assertTrue("APK_IMPERSONATION" in codes(ApkFacts(ApkSource.FILE, fileName = "app.apk", appLabel = "SBI Rewards")))
    }

    @Test fun `predatory loan app reading contacts is critical when sideloaded`() {
        val result = analyzer.analyze(
            ApkFacts(
                source = ApkSource.INSTALLED,
                appLabel = "Instant Rupee Loan",
                packageName = "com.fastcash.kreditloan",
                requestedPermissions = setOf("android.permission.READ_CONTACTS", "android.permission.READ_MEDIA_IMAGES"),
                installerPackage = null,
                hasLauncherIcon = true,
            ),
        )
        assertTrue(result.shouldQuarantine)
        assertTrue("APK_PREDATORY_LOAN" in result.assessment.findings.map { it.ruleCode })
    }

    @Test fun `loan rule ignores words that merely contain the term`() {
        val facts = ApkFacts(
            ApkSource.INSTALLED, appLabel = "Family Calendar", packageName = "com.example.calendar",
            requestedPermissions = setOf("android.permission.READ_CONTACTS"), installerPackage = "com.android.vending",
        )
        assertFalse("APK_PREDATORY_LOAN" in codes(facts))
    }

    @Test fun `hidden sideloaded app with accessibility is flagged`() {
        val result = analyzer.analyze(
            ApkFacts(
                ApkSource.INSTALLED, appLabel = "System Update", packageName = "com.sys.update",
                hasAccessibilityService = true, hasLauncherIcon = false, installerPackage = null,
            ),
        )
        val codes = result.assessment.findings.map { it.ruleCode }
        assertTrue("APK_HIDDEN_ICON" in codes)
        assertTrue("APK_ACCESSIBILITY" in codes)
        assertTrue(result.shouldQuarantine)
        assertEquals("Remove this app", result.assessment.recommendation.headline)
    }

    @Test fun `play store app with ordinary name is low risk`() {
        val result = analyzer.analyze(
            ApkFacts(
                ApkSource.INSTALLED, appLabel = "Google Photos", packageName = "com.google.android.apps.photos",
                requestedPermissions = setOf("android.permission.READ_MEDIA_IMAGES", "android.permission.CAMERA"),
                installerPackage = "com.android.vending", hasLauncherIcon = true, targetSdk = 36,
            ),
        )
        assertEquals(RiskLevel.LOW, result.assessment.level)
        assertTrue(result.assessment.findings.isEmpty())
    }

    @Test fun `plain apk file is only medium risk`() {
        val result = analyzer.analyze(ApkFacts(ApkSource.FILE, fileName = "notes-app-1.2.apk", appLabel = "Notes", targetSdk = 35))
        assertEquals(RiskLevel.MEDIUM, result.assessment.level)
        assertFalse(result.shouldQuarantine)
    }

    @Test fun `unreadable file is flagged`() {
        assertTrue("APK_UNREADABLE" in codes(ApkFacts(ApkSource.FILE, fileName = "x.apk", unreadable = true)))
    }
}
