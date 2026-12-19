package com.cybershield.domain

import com.cybershield.domain.engine.url.RuleCodes
import com.cybershield.domain.model.QrContent
import com.cybershield.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrAnalyzerTest {

    private val qr = TestEngines.qr

    @Test fun `web qr codes are analysed as urls`() {
        val result = qr.analyze("http://192.0.2.4/pay")
        assertTrue(result.content is QrContent.Web)
        assertNotNull(result.urlResult)
        assertTrue(result.assessment.findings.any { it.ruleCode == RuleCodes.IP_HOST })
    }

    @Test fun `upi qr codes are parsed and explained`() {
        val result = qr.analyze("upi://pay?pa=merchant@okaxis&pn=Corner%20Store&am=250.00&cu=INR")
        val content = result.content as QrContent.UpiPayment
        assertEquals("merchant@okaxis", content.payeeAddress)
        assertEquals("Corner Store", content.payeeName)
        assertEquals("250.00", content.amount)
        assertTrue(result.assessment.findings.any { it.ruleCode == "QR_UPI_PAYMENT" })
    }

    @Test fun `upi refund lure is high risk`() {
        val result = qr.analyze("upi://pay?pa=refund.desk@ybl&pn=Refund&am=4999&tn=Scan%20to%20receive%20refund")
        assertTrue(result.assessment.level >= RiskLevel.MEDIUM)
        assertTrue(result.assessment.findings.any { it.ruleCode == "QR_UPI_RECEIVE_LURE" })
    }

    @Test fun `wifi qr codes are parsed`() {
        val content = qr.classify("WIFI:T:WPA;S:Cafe\\;Guest;P:secret;H:false;;") as QrContent.Wifi
        assertEquals("Cafe;Guest", content.ssid)
        assertEquals("WPA", content.security)
        val open = qr.analyze("WIFI:T:nopass;S:FreeWiFi;;")
        assertTrue(open.assessment.findings.any { it.ruleCode == "QR_WIFI_OPEN" })
    }

    @Test fun `plain text without links is low risk`() {
        val result = qr.analyze("Table 12 - Welcome!")
        assertTrue(result.content is QrContent.Text)
        assertNull(result.urlResult)
        assertEquals(RiskLevel.LOW, result.assessment.level)
    }

    @Test fun `links inside text are found`() {
        val result = qr.analyze("Menu: bit.ly/abc123")
        assertNotNull(result.urlResult)
    }

    @Test fun `javascript payloads are flagged`() {
        val result = qr.analyze("javascript:alert(1)")
        assertTrue(result.assessment.level >= RiskLevel.HIGH)
    }

    @Test fun `phone and sms codes are classified`() {
        assertTrue(qr.classify("tel:+911234567890") is QrContent.Phone)
        assertTrue(qr.classify("SMSTO:12345:STOP") is QrContent.Sms)
        assertTrue(qr.classify("mailto:help@example.com") is QrContent.Email)
    }
}
