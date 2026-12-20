package com.cybershield.domain

import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.online.AppReputation
import com.cybershield.domain.online.BackupCrypto
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.MessageRedactor
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineRuleCodes
import com.cybershield.domain.online.OnlineSettings
import com.cybershield.domain.online.OnlineUrlEvaluator
import com.cybershield.domain.online.PasswordBreach
import com.cybershield.domain.online.PhoneNumbers
import com.cybershield.domain.online.RedirectChain
import com.cybershield.domain.online.SafeBrowsingHashes
import com.cybershield.domain.online.ThreatFeedVerdict
import com.cybershield.domain.online.WifiSafetyEvaluator
import com.cybershield.domain.online.WifiSecurity
import com.cybershield.domain.online.WifiSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test

class OnlineChecksTest {

    private val evaluator = OnlineUrlEvaluator(TestEngines.url, TestEngines.scoring)

    // ---- Settings ----------------------------------------------------------------------------

    @Test fun `online features are off by default and need the master switch`() {
        assertFalse(OnlineSettings().isActive(OnlineFeature.THREAT_FEEDS))
        assertFalse(OnlineSettings(masterEnabled = false, enabledFeatures = setOf(OnlineFeature.THREAT_FEEDS)).isActive(OnlineFeature.THREAT_FEEDS))
        assertTrue(OnlineSettings(masterEnabled = true, enabledFeatures = setOf(OnlineFeature.THREAT_FEEDS)).isActive(OnlineFeature.THREAT_FEEDS))
    }

    // ---- Safe Browsing hashing ---------------------------------------------------------------

    @Test fun `url expressions follow the Safe Browsing specification example`() {
        val url = TestEngines.url.analyze("http://a.b.c/1/2.html?param=1").url!!
        assertEquals(
            setOf("a.b.c/1/2.html?param=1", "a.b.c/1/2.html", "a.b.c/", "a.b.c/1/", "b.c/1/2.html?param=1", "b.c/1/2.html", "b.c/", "b.c/1/"),
            SafeBrowsingHashes.expressions(url).toSet(),
        )
    }

    @Test fun `only 4-byte prefixes are produced for the server and matching happens locally`() {
        val url = TestEngines.url.analyze("https://login.example.com/account").url!!
        val hashes = SafeBrowsingHashes.hashes(url)
        assertTrue(hashes.all { java.util.Base64.getDecoder().decode(it.prefixBase64).size == 4 })
        val matching = mapOf(hashes.first().fullHashBase64 to listOf("SOCIAL_ENGINEERING"), "other" to listOf("MALWARE"))
        assertEquals(listOf("SOCIAL_ENGINEERING"), SafeBrowsingHashes.matchingThreats(hashes, matching))
        assertEquals(emptyList<String>(), SafeBrowsingHashes.matchingThreats(hashes, mapOf("other" to listOf("MALWARE"))))
    }

    // ---- URL evaluation ----------------------------------------------------------------------

    @Test fun `a threat feed hit makes a clean-looking link very high risk`() {
        val base = TestEngines.url.analyze("https://example.com/")
        val outcome = evaluator.threatFeeds(ThreatFeedVerdict(listOf("SOCIAL_ENGINEERING"), true, false, true))
        assertEquals(CheckStatus.DANGER, outcome.status)
        val combined = evaluator.combine(ScanType.URL, base.assessment, listOf(outcome))
        assertEquals(RiskLevel.VERY_HIGH, combined.level)
    }

    @Test fun `clean threat feeds add nothing`() {
        val outcome = evaluator.threatFeeds(ThreatFeedVerdict(emptyList(), true, false, true))
        assertEquals(CheckStatus.CLEAN, outcome.status)
        assertTrue(outcome.findings.isEmpty())
    }

    @Test fun `domain age bands`() {
        val now = 1_800_000_000_000L
        val day = OnlineUrlEvaluator.DAY_MILLIS
        assertEquals(OnlineRuleCodes.NEW_DOMAIN, evaluator.domainAge("x.com", now - 5 * day, now).findings.single().ruleCode)
        assertEquals(OnlineRuleCodes.YOUNG_DOMAIN, evaluator.domainAge("x.com", now - 100 * day, now).findings.single().ruleCode)
        assertEquals(CheckStatus.CLEAN, evaluator.domainAge("x.com", now - 4000 * day, now).status)
        assertEquals(CheckStatus.UNAVAILABLE, evaluator.domainAge("x.com", null, now).status)
    }

    @Test fun `redirect to a phishing destination brings its findings along`() {
        val base = TestEngines.url.analyze("https://bit.ly/abc")
        val chain = RedirectChain(listOf("https://bit.ly/abc", "https://evil-phish.example/login"))
        val outcome = evaluator.redirects(base, chain)
        val codes = outcome.findings.map { it.ruleCode }
        assertTrue(OnlineRuleCodes.CROSS_DOMAIN_REDIRECT in codes)
        assertTrue(codes.any { it.startsWith(OnlineRuleCodes.DESTINATION_PREFIX) })
        assertTrue(outcome.summary.contains("evil-phish.example"))
        val combined = evaluator.combine(ScanType.URL, base.assessment, listOf(outcome))
        assertTrue(combined.score > base.assessment.score)
    }

    @Test fun `a link that does not redirect is clean`() {
        val base = TestEngines.url.analyze("https://example.com/")
        val outcome = evaluator.redirects(base, RedirectChain(listOf("https://example.com/")))
        assertEquals(CheckStatus.CLEAN, outcome.status)
    }

    // ---- Password breach ---------------------------------------------------------------------

    @Test fun `password check sends only a 5 character prefix`() {
        val query = PasswordBreach.query("password")
        assertEquals("5BAA6", query.prefix)
        assertEquals("1E4C9B93F3F0682250B6CF8331B7EE68FD8", query.suffix)
        val response = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nAAAA:0"
        assertEquals(9545824, PasswordBreach.timesSeen(response, query.suffix))
        assertEquals(0, PasswordBreach.timesSeen(response, "FFFF"))
    }

    // ---- Phone numbers -----------------------------------------------------------------------

    @Test fun `numbers normalise to one identifier`() {
        val forms = listOf("98765 43210", "+91 98765-43210", "09876543210", "919876543210", "0091 9876543210")
        assertEquals(setOf("+919876543210"), forms.map { PhoneNumbers.normalize(it) }.toSet())
        assertEquals("sender:HDFCBK", PhoneNumbers.normalize("VM-HDFCBK"))
        assertEquals("sender:HDFCBK", PhoneNumbers.normalize("AD-HDFCBK-S"))
        assertNull(PhoneNumbers.normalize("12"))
        assertNull(PhoneNumbers.normalize("not a number!"))
    }

    @Test fun `number hashes are stable and do not contain the number`() {
        val hash = PhoneNumbers.hash("+919876543210")
        assertEquals(64, hash.length)
        assertEquals(hash, PhoneNumbers.hash("+919876543210"))
        assertFalse(hash.contains("9876543210"))
        assertEquals("+91••••••3210", PhoneNumbers.mask("+919876543210"))
    }

    // ---- Message redaction -------------------------------------------------------------------

    @Test fun `redaction removes personal details but keeps scam evidence`() {
        val text = "Dear customer, your SBI KYC expires today. Update at https://sbi-kyc.top/verify?id=8812 or call 9876543210. " +
            "OTP 482913. Pay Rs. 10 to refund@okaxis or mail help@sbi-support.com"
        val redacted = MessageRedactor.redact(text)
        listOf("9876543210", "482913", "refund@okaxis", "help@sbi-support.com", "id=8812").forEach {
            assertFalse("$it should be removed: $redacted", redacted.contains(it))
        }
        assertTrue(redacted.contains("[LINK:sbi-kyc.top]"))
        assertTrue(redacted.contains("KYC expires today"))
        assertTrue(redacted.contains("Rs. 10"))
        assertTrue(redacted.contains("[UPI_ID]"))
        assertTrue(redacted.contains("[EMAIL]"))
    }

    // ---- Wi-Fi -------------------------------------------------------------------------------

    private val secureWifi = WifiSnapshot(true, WifiSecurity.WPA3, captivePortal = false, validated = true, privateDnsActive = true, vpnActive = false, dnsAnswerMismatch = false, nxDomainRewritten = false)

    @Test fun `secure home wifi is low risk`() {
        assertEquals(RiskLevel.LOW, WifiSafetyEvaluator.evaluate(secureWifi).level)
    }

    @Test fun `open wifi with dns hijacking is very high risk`() {
        val report = WifiSafetyEvaluator.evaluate(secureWifi.copy(security = WifiSecurity.OPEN, dnsAnswerMismatch = true))
        assertEquals(RiskLevel.VERY_HIGH, report.level)
        assertTrue(report.advice.any { it.contains("Disconnect") })
    }

    @Test fun `a vpn halves the risk of an open network`() {
        val open = WifiSafetyEvaluator.evaluate(secureWifi.copy(security = WifiSecurity.OPEN))
        val withVpn = WifiSafetyEvaluator.evaluate(secureWifi.copy(security = WifiSecurity.OPEN, vpnActive = true))
        assertTrue(withVpn.score < open.score)
    }

    // ---- App reputation ----------------------------------------------------------------------

    @Test fun `app reputation verdicts`() {
        fun rep(m: Int, s: Int, found: Boolean = true) = AppReputation(found, m, s, 60, 10, null, null)
        assertEquals(AppReputation.Verdict.DANGEROUS, rep(5, 0).verdict)
        assertEquals(AppReputation.Verdict.SUSPICIOUS, rep(1, 0).verdict)
        assertEquals(AppReputation.Verdict.NO_DETECTIONS, rep(0, 1).verdict)
        assertEquals(AppReputation.Verdict.UNKNOWN, rep(0, 0, found = false).verdict)
    }

    // ---- Encrypted backup --------------------------------------------------------------------

    @Test fun `backup round-trips and the same code derives the same keys`() {
        val code = BackupCrypto.newRecoveryCode()
        assertEquals(39, code.length) // 32 characters in 8 groups of 4
        val keys = BackupCrypto.deriveKeys(code)
        val again = BackupCrypto.deriveKeys(code.lowercase().replace("-", " "))
        assertEquals(keys.backupId, again.backupId)
        assertEquals(keys.accessToken, again.accessToken)
        assertNotEquals(keys.backupId, keys.accessToken)
        val sealed = BackupCrypto.encrypt("hello".toByteArray(), keys.encryptionKey)
        assertEquals("hello", String(BackupCrypto.decrypt(sealed, again.encryptionKey)))
    }

    @Test fun `a wrong recovery code cannot decrypt`() {
        val sealed = BackupCrypto.encrypt("secret".toByteArray(), BackupCrypto.deriveKeys(BackupCrypto.newRecoveryCode()).encryptionKey)
        val other = BackupCrypto.deriveKeys(BackupCrypto.newRecoveryCode()).encryptionKey
        assertThrows(Exception::class.java) { BackupCrypto.decrypt(sealed, other) }
        assertNull(BackupCrypto.normalizeCode("too-short"))
    }
}
