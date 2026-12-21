package com.cybershield.domain

import com.cybershield.domain.engine.sms.SmsCategorizer
import com.cybershield.domain.engine.sms.SmsCategory
import com.cybershield.domain.engine.sms.SmsMessage
import org.junit.Assert.assertEquals
import org.junit.Test

class SmsCategorizerTest {

    private val categorizer = SmsCategorizer(TestEngines.sms)

    private fun category(sender: String, body: String) =
        categorizer.categorize(SmsMessage(id = 1, sender = sender, body = body, timestampMillis = 0)).category

    // ---- Scams win over everything else ----

    @Test fun `kyc phishing from a bank-like sender is a scam`() {
        assertEquals(
            SmsCategory.SCAM,
            category("VM-SBIINB", "Dear SBI customer, your KYC is pending. Your account will be blocked today. Update now: http://sbi-kyc.top/update"),
        )
    }

    @Test fun `otp request from a stranger is a scam, not an otp`() {
        assertEquals(
            SmsCategory.SCAM,
            category("+919876543210", "Our bank executive will call you. Please share the OTP with our agent to stop the transaction."),
        )
    }

    @Test fun `fake credit with a link is a scam, not a transaction`() {
        assertEquals(
            SmsCategory.SCAM,
            category("+918888777766", "You have received Rs.5000 from PhonePe. Click the link and enter your UPI PIN to receive the amount."),
        )
    }

    @Test fun `job offer with daily pay is at least suspicious`() {
        val result = category("+917777666655", "Part time job! Earn Rs 3000 per day by liking YouTube videos. Get paid daily. WhatsApp now.")
        assert(result == SmsCategory.SCAM || result == SmsCategory.SUSPICIOUS) { "was $result" }
    }

    // ---- Genuine messages ----

    @Test fun `genuine otp with safety advice is an otp`() {
        assertEquals(
            SmsCategory.OTP,
            category("AX-HDFCBK-S", "123456 is your OTP for login to HDFC Bank NetBanking. Valid for 5 mins. Do not share it with anyone."),
        )
    }

    @Test fun `verification code is an otp`() {
        assertEquals(SmsCategory.OTP, category("56161", "Your WhatsApp code: 482-913. Don't share this code with others."))
    }

    @Test fun `debit alert is a transaction`() {
        assertEquals(
            SmsCategory.TRANSACTION,
            category("JD-ICICIT-T", "Rs 1,250.00 debited from A/c XX1234 on 20-Dec-26 to VPA shop@okaxis. UPI Ref 6312. Not you? Call 18002662."),
        )
    }

    @Test fun `upi payment received is a transaction`() {
        assertEquals(SmsCategory.TRANSACTION, category("VK-PAYTMB", "Received ₹500 from Rahul in your Paytm wallet. Balance ₹2,340."))
    }

    @Test fun `promotional header is a promotion`() {
        assertEquals(SmsCategory.PROMOTION, category("AX-FLPKRT-P", "Big Year End Sale! Flat 60% off on top brands. Shop now: https://fkrt.it/abc T&C"))
    }

    @Test fun `marketing text from a brand is a promotion`() {
        assertEquals(SmsCategory.PROMOTION, category("VM-ZOMATO", "Hungry? Get 50% off up to Rs 100 on your next order. Use code TREAT50. Order now!"))
    }

    @Test fun `delivery update is an update`() {
        assertEquals(SmsCategory.UPDATES, category("AD-AMAZON", "Your package with Bluetooth Speaker was delivered today. Rate your experience in the app."))
    }

    @Test fun `message from a phone number is personal`() {
        assertEquals(SmsCategory.PERSONAL, category("+91 98470 12345", "Hey, reached home. Will call you after dinner."))
    }

    @Test fun `short code without promo words is an update`() {
        assertEquals(SmsCategory.UPDATES, category("121", "Your current plan is valid till 31 Dec. Thank you for using our services."))
    }

    @Test fun `categorize all keeps every message and order`() {
        val messages = listOf(
            SmsMessage(1, "+919847012345", "See you at 6", 3),
            SmsMessage(2, "AX-HDFCBK", "654321 is your OTP. Do not share.", 2),
        )
        val sorted = categorizer.categorizeAll(messages)
        assertEquals(listOf(1L, 2L), sorted.map { it.message.id })
        assertEquals(listOf(SmsCategory.PERSONAL, SmsCategory.OTP), sorted.map { it.category })
    }
}
