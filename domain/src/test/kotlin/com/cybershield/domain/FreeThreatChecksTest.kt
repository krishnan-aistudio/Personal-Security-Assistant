package com.cybershield.domain

import com.cybershield.domain.model.Severity
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.DnsReply
import com.cybershield.domain.online.DnsSecurityAnswer
import com.cybershield.domain.online.DohWire
import com.cybershield.domain.online.FreeThreatEvaluator
import com.cybershield.domain.online.FreeThreatRuleCodes
import com.cybershield.domain.online.FreeThreatVerdict
import com.cybershield.domain.online.PhishingFeedIndex
import com.cybershield.domain.online.PhishingFeedSource
import com.cybershield.domain.online.SecurityDns
import com.cybershield.domain.online.SecurityResolver
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FreeThreatChecksTest {

    private fun url(text: String) = TestEngines.url.analyze(text).url!!

    private val index = PhishingFeedIndex.build(
        mapOf(
            PhishingFeedSource.OPENPHISH to """
                # comment
                http://landmark-ledger-app-demo.pages.dev/
                https://www.secure-hdfc-kyc.com/login/verify.php?id=7
                https://bit.ly/3scam
                https://docs.google.com/forms/d/e/abc/viewform
            """.trimIndent(),
            PhishingFeedSource.PHISHUNT to "https://secure-hdfc-kyc.com/login/verify.php?id=7\nnot a url\n",
        ),
    )

    // ---- Phishing lists ----------------------------------------------------------------------

    @Test fun `exact link matches ignoring scheme, www and trailing slash`() {
        val matches = index.match(url("https://landmark-ledger-app-demo.pages.dev"))
        assertEquals(1, matches.size)
        assertTrue(matches.single().exactLink)

        val both = index.match(url("secure-hdfc-kyc.com/login/verify.php?id=7"))
        assertEquals(setOf(PhishingFeedSource.OPENPHISH, PhishingFeedSource.PHISHUNT), both.map { it.source }.toSet())
        assertTrue(both.all { it.exactLink })
    }

    @Test fun `other pages on a listed site count as a site match`() {
        val matches = index.match(url("https://secure-hdfc-kyc.com/other"))
        assertTrue(matches.isNotEmpty())
        assertTrue(matches.none { it.exactLink })
    }

    @Test fun `shared platforms and shorteners only match the exact link`() {
        assertTrue(index.match(url("https://bit.ly/legit")).isEmpty())
        assertTrue(index.match(url("https://docs.google.com/forms/d/e/other/viewform")).isEmpty())
        assertTrue(index.match(url("https://bit.ly/3scam")).single().exactLink)
        // A different subdomain on a free hosting platform is a different site.
        assertTrue(index.match(url("https://my-portfolio.pages.dev/")).isEmpty())
    }

    @Test fun `unrelated links do not match`() {
        assertTrue(index.match(url("https://www.hdfcbank.com/")).isEmpty())
        assertTrue(PhishingFeedIndex.EMPTY.match(url("https://secure-hdfc-kyc.com/")).isEmpty())
        assertNull(PhishingFeedIndex.linkKey("ftp://example.com/file"))
        assertNull(PhishingFeedIndex.linkKey("localhost"))
    }

    // ---- DNS wire format ---------------------------------------------------------------------

    @Test fun `builds an RFC 8484 query`() {
        val q = DohWire.query("Example.com")
        val expected = byteArrayOf(0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) + "example".toByteArray() +
            byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
        assertArrayEquals(expected, q)
        // RFC 8484 section 4.1.1 example: www.example.com, type A, ID 0.
        assertEquals("AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB", DohWire.queryParameter("www.example.com"))
    }

    @Test fun `parses answers with name compression`() {
        val query = DohWire.query("example.com")
        val header = query.copyOf(12).also {
            it[2] = 0x81.toByte(); it[3] = 0x80.toByte() // QR, RD, RA, NOERROR
            it[7] = 2 // ANCOUNT = 2
        }
        val question = query.copyOfRange(12, query.size)
        fun aRecord(a: Int, b: Int, c: Int, d: Int) =
            byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, a.toByte(), b.toByte(), c.toByte(), d.toByte())
        val response = header + question + aRecord(93, 184, 216, 34) + aRecord(0, 0, 0, 0)
        val reply = DohWire.parse(response)!!
        assertEquals(0, reply.rcode)
        assertEquals(listOf("93.184.216.34", "0.0.0.0"), reply.ipv4)

        val nx = header.copyOf().also { it[3] = 0x83.toByte(); it[7] = 0 } + question
        assertTrue(DohWire.parse(nx)!!.isNxDomain)
        assertNull(DohWire.parse(query)) // a query, not a response
        assertNull(DohWire.parse(header + question + aRecord(1, 2, 3, 4).copyOf(8)))
    }

    @Test fun `security DNS block needs the unfiltered twin to resolve`() {
        val resolved = DnsReply(0, listOf("203.0.113.5"))
        val nx = DnsReply(3, emptyList())
        assertEquals(DnsSecurityAnswer.BLOCKED, SecurityDns.interpret(nx, resolved))
        assertEquals(DnsSecurityAnswer.BLOCKED, SecurityDns.interpret(DnsReply(0, listOf("0.0.0.0")), null))
        assertEquals(DnsSecurityAnswer.ALLOWED, SecurityDns.interpret(nx, nx)) // the domain simply does not exist
        assertEquals(DnsSecurityAnswer.ALLOWED, SecurityDns.interpret(resolved, resolved))
        assertEquals(DnsSecurityAnswer.UNAVAILABLE, SecurityDns.interpret(nx, null))
        assertEquals(DnsSecurityAnswer.UNAVAILABLE, SecurityDns.interpret(null, resolved))
        assertEquals(DnsSecurityAnswer.UNAVAILABLE, SecurityDns.interpret(DnsReply(2, emptyList()), resolved))
    }

    // ---- Evaluation --------------------------------------------------------------------------

    @Test fun `evaluation explains each signal`() {
        val clean = FreeThreatEvaluator.evaluate(
            FreeThreatVerdict("example.com", emptyList(), mapOf(SecurityResolver.QUAD9 to DnsSecurityAnswer.ALLOWED)),
        )
        assertEquals(CheckStatus.CLEAN, clean.status)

        val exact = FreeThreatEvaluator.evaluate(
            FreeThreatVerdict("bad.example", index.match(url("https://secure-hdfc-kyc.com/login/verify.php?id=7")), emptyMap()),
        )
        assertEquals(CheckStatus.DANGER, exact.status)
        assertEquals(FreeThreatRuleCodes.PHISHING_LIST_LINK, exact.findings.single().ruleCode)
        assertEquals(Severity.CRITICAL, exact.findings.single().severity)

        val dnsBoth = FreeThreatEvaluator.evaluate(
            FreeThreatVerdict(
                "bad.example", emptyList(),
                mapOf(SecurityResolver.QUAD9 to DnsSecurityAnswer.BLOCKED, SecurityResolver.CLOUDFLARE to DnsSecurityAnswer.BLOCKED),
            ),
        )
        assertEquals(Severity.CRITICAL, dnsBoth.findings.single().severity)
        assertTrue(dnsBoth.findings.single().description.contains("Quad9 and Cloudflare"))

        val nothing = FreeThreatEvaluator.evaluate(
            FreeThreatVerdict("example.com", null, mapOf(SecurityResolver.QUAD9 to DnsSecurityAnswer.UNAVAILABLE)),
        )
        assertEquals(CheckStatus.UNAVAILABLE, nothing.status)
    }
}
