package com.cybershield.domain

import com.cybershield.domain.engine.sms.DefaultSmsRules
import com.cybershield.domain.engine.sms.RuleBasedSmsAnalyzer
import com.cybershield.domain.engine.sms.SmsRuleCategory
import com.cybershield.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmsAnalyzerTest {

    private fun analyze(text: String) = TestEngines.sms.analyze(text)

    // ---- Scam messages (false negative checks) ----

    @Test fun `kyc update scam is high risk`() {
        val result = analyze("Dear SBI customer, your KYC is pending. Your account will be blocked today. Update now: http://sbi-kyc.top/update")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
        assertTrue(result.detectedUrls.isNotEmpty())
        assertTrue(result.suspiciousPhrases.isNotEmpty())
    }

    @Test fun `otp sharing request is detected`() {
        val result = analyze("Our bank executive will call you. Please share the OTP with our agent to stop the transaction.")
        assertTrue(result.assessment.findings.any { it.title == SmsRuleCategory.OTP_REQUEST.title })
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `lottery scam is detected`() {
        val result = analyze("Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Pay processing fee to claim your prize.")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `fake payment scam is detected`() {
        val result = analyze("You have received Rs.5000 from PhonePe. Click the link and enter your UPI PIN to receive the amount.")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `electricity disconnection threat is detected`() {
        val result = analyze("Dear consumer your electricity power will be disconnected tonight at 9.30 pm. Please immediately call 9876543210")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `courier impersonation is detected`() {
        val result = analyze("India Post: your parcel is held at our warehouse due to incomplete address. Update within 24 hours: https://indiapost-track.xyz")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `job scam is detected`() {
        val result = analyze("Part time job! Earn Rs 3000 per day by liking YouTube videos. Get paid daily. WhatsApp now.")
        assertTrue(result.assessment.level >= RiskLevel.MEDIUM)
    }

    @Test fun `remote access request is detected`() {
        val result = analyze("To process your refund please install AnyDesk and share the code with our executive.")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    // ---- Genuine messages (false positive checks) ----

    @Test fun `genuine otp message is low risk`() {
        val result = analyze("123456 is your OTP for transaction of INR 1,250.00 at AMAZON. Valid for 10 mins. Do not share it with anyone. -HDFC Bank")
        assertEquals(RiskLevel.LOW, result.assessment.level)
    }

    @Test fun `genuine debit alert is low risk`() {
        val result = analyze("Rs.450.00 debited from A/c XX1234 on 12-12-26 to VPA swiggy@icici. Not you? Call 18002586161 -SBI")
        assertEquals(RiskLevel.LOW, result.assessment.level)
    }

    @Test fun `personal message is low risk`() {
        val result = analyze("Hey, are we still meeting for lunch tomorrow at 1? Let me know.")
        assertEquals(RiskLevel.LOW, result.assessment.level)
        assertTrue(result.assessment.findings.isEmpty())
    }

    @Test fun `bank safety advice is not treated as an otp request`() {
        val result = analyze("SBI never asks for your PIN or OTP. Never share your password with anyone.")
        assertFalse(result.assessment.findings.any { it.title == SmsRuleCategory.OTP_REQUEST.title })
    }

    // ---- Rule configuration ----

    @Test fun `disabled rules do not match`() {
        val text = "Congratulations! You won a lucky draw prize."
        val rules = DefaultSmsRules.rules.map { if (it.category == SmsRuleCategory.LOTTERY_PRIZE) it.copy(enabled = false) else it }
        val result = TestEngines.sms.analyze(text, rules)
        assertFalse(result.assessment.findings.any { it.title == SmsRuleCategory.LOTTERY_PRIZE.title })
    }

    @Test fun `invalid rule patterns are ignored safely`() {
        val broken = DefaultSmsRules.rules.first().copy(ruleCode = "BROKEN", pattern = "([unclosed")
        val result = TestEngines.sms.analyze("hello", listOf(broken))
        assertTrue(result.assessment.findings.isEmpty())
    }

    @Test fun `every default rule compiles and has a unique code`() {
        DefaultSmsRules.rules.forEach { Regex(it.pattern) }
        assertEquals(DefaultSmsRules.rules.size, DefaultSmsRules.rules.map { it.ruleCode }.toSet().size)
    }

    @Test fun `very long input is bounded`() {
        val result = analyze("a".repeat(100_000))
        assertEquals(RiskLevel.LOW, result.assessment.level)
    }

    @Test fun `each scam category counts once`() {
        val analyzer = RuleBasedSmsAnalyzer(TestEngines.url, TestEngines.scoring)
        val once = analyzer.analyze("lottery").assessment.score
        val twice = analyzer.analyze("lottery jackpot lucky draw").assessment.score
        assertEquals(once, twice)
    }
}
