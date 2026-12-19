package com.cybershield.domain

import com.cybershield.domain.engine.url.RuleCodes
import com.cybershield.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlAnalyzerTest {

    private fun codes(input: String) = TestEngines.url.analyze(input).assessment.findings.map { it.ruleCode }.toSet()
    private fun level(input: String) = TestEngines.url.analyze(input).assessment.level

    // ---- False positives: well-known legitimate links must stay low risk ----

    @Test fun `legitimate links are low risk`() {
        listOf(
            "https://www.google.com/search?q=weather",
            "https://accounts.google.com/signin",
            "https://www.onlinesbi.sbi/",
            "https://retail.onlinesbi.sbi/retail/login.htm",
            "https://www.hdfcbank.com/personal/pay/cards",
            "https://www.amazon.in/gp/your-account/order-history",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://github.com/android/nowinandroid",
            "https://www.irctc.co.in/nget/train-search",
            "https://paytm.com/",
        ).forEach { assertEquals("Expected LOW for $it", RiskLevel.LOW, level(it)) }
    }

    @Test fun `low risk is never presented as safe`() {
        val result = TestEngines.url.analyze("https://example.com")
        assertEquals(RiskLevel.LOW, result.assessment.level)
        assertTrue(result.assessment.recommendation.steps.any { it.contains("not guaranteed", ignoreCase = true) })
    }

    // ---- False negatives: typical phishing links must be flagged ----

    @Test fun `ip based urls are flagged`() {
        assertTrue(RuleCodes.IP_HOST in codes("http://192.168.10.5/login"))
        assertTrue(level("http://103.21.44.10/sbi/kyc-update.php") >= RiskLevel.HIGH)
    }

    @Test fun `missing https is flagged`() {
        assertTrue(RuleCodes.NO_HTTPS in codes("http://example.com"))
        assertFalse(RuleCodes.NO_HTTPS in codes("https://example.com"))
    }

    @Test fun `excessive subdomains are flagged`() {
        assertTrue(RuleCodes.EXCESSIVE_SUBDOMAINS in codes("https://secure.login.account.verify.example.com"))
    }

    @Test fun `brand impersonation is detected`() {
        val result = TestEngines.url.analyze("https://sbi-kyc-update.xyz/login")
        assertTrue(RuleCodes.BRAND_IMPERSONATION in result.assessment.findings.map { it.ruleCode })
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
        assertTrue(RuleCodes.BRAND_IMPERSONATION in codes("https://hdfcbank-netbanking.com"))
        assertTrue(RuleCodes.BRAND_IMPERSONATION in codes("https://www.paypal.com.account-verify.info"))
    }

    @Test fun `digit substitution lookalikes are detected`() {
        val findings = TestEngines.url.analyze("https://paypa1.com/signin").assessment.findings
        val impersonation = findings.first { it.ruleCode == RuleCodes.BRAND_IMPERSONATION }
        assertTrue(impersonation.description.contains("swapped"))
        assertTrue(RuleCodes.BRAND_IMPERSONATION in codes("https://g00gle-security.com"))
    }

    @Test fun `unicode homograph domains are detected`() {
        val result = TestEngines.url.analyze("https://аpple.com/id")
        val ruleCodes = result.assessment.findings.map { it.ruleCode }
        assertTrue(RuleCodes.LOOKALIKE_CHARACTERS in ruleCodes)
        assertTrue(RuleCodes.BRAND_IMPERSONATION in ruleCodes)
        assertEquals(RiskLevel.VERY_HIGH, result.assessment.level)
    }

    @Test fun `pure non latin domains are only informational`() {
        val ruleCodes = codes("https://भारत.example")
        assertTrue(RuleCodes.INTERNATIONAL_DOMAIN in ruleCodes)
        assertFalse(RuleCodes.LOOKALIKE_CHARACTERS in ruleCodes)
    }

    @Test fun `url shorteners are flagged`() {
        assertTrue(RuleCodes.SHORTENER in codes("https://bit.ly/3abcXYZ"))
        assertTrue(level("https://bit.ly/3abcXYZ") >= RiskLevel.MEDIUM)
    }

    @Test fun `suspicious parameters are flagged`() {
        assertTrue(RuleCodes.REDIRECT_PARAMETER in codes("https://example.com/out?url=https%3A%2F%2Fevil.test"))
        assertTrue(RuleCodes.SENSITIVE_PARAMETER in codes("https://example.com/verify?otp=123456&card=4111"))
        assertFalse(RuleCodes.REDIRECT_PARAMETER in codes("https://example.com/search?q=cats"))
    }

    @Test fun `user info trick is flagged`() {
        assertTrue(RuleCodes.USER_INFO in codes("https://www.sbi.co.in@203.0.113.9/"))
    }

    @Test fun `apk downloads are flagged`() {
        assertTrue(RuleCodes.RISKY_DOWNLOAD in codes("https://files.example.com/SBI_Reward_Points.apk"))
    }

    @Test fun `dangerous schemes are very high risk`() {
        assertTrue(level("javascript:alert(document.cookie)") >= RiskLevel.HIGH)
        assertTrue(RuleCodes.DANGEROUS_SCHEME in codes("data:text/html;base64,PHNjcmlwdD4="))
    }

    @Test fun `bundled blocklist matches domains and subdomains`() {
        val result = TestEngines.url.analyze("https://login.evil-phish.example/")
        assertTrue(RuleCodes.KNOWN_MALICIOUS in result.assessment.findings.map { it.ruleCode })
        assertEquals(RiskLevel.VERY_HIGH, result.assessment.level)
    }

    @Test fun `invalid input produces no url and an explanation`() {
        val result = TestEngines.url.analyze("not a link at all")
        assertNull(result.url)
        assertEquals(RuleCodes.INVALID, result.assessment.findings.single().ruleCode)
    }

    @Test fun `analysis is deterministic`() {
        val input = "http://sbi-reward.top/claim?acc=1"
        assertEquals(TestEngines.url.analyze(input), TestEngines.url.analyze(input))
    }
}
