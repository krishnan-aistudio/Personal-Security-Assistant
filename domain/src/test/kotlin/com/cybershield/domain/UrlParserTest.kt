package com.cybershield.domain

import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.engine.url.UrlParser.ParseResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlParserTest {

    private fun success(input: String) = (UrlParser.parse(input) as ParseResult.Success).url

    @Test fun `parses a normal https url`() {
        val url = success("https://www.Example.com/path/page?x=1#top")
        assertEquals("https", url.scheme)
        assertEquals("www.example.com", url.host)
        assertEquals("/path/page", url.path)
        assertEquals("x=1", url.query)
        assertEquals("top", url.fragment)
        assertFalse(url.hasUserInfo)
    }

    @Test fun `removes default port and keeps custom port`() {
        assertNull(success("https://example.com:443/").port)
        assertEquals(8080, success("http://example.com:8080/").port)
    }

    @Test fun `accepts urls without scheme`() {
        val url = success("example.co.in/login")
        assertTrue(url.schemeWasMissing)
        assertEquals("example.co.in", url.host)
    }

    @Test fun `strips wrapping characters and zero width spaces`() {
        assertEquals("example.com", success("  <https://exa\u200Bmple.com>  ").host)
    }

    @Test fun `detects user info trick`() {
        val url = success("https://www.paypal.com@evil.example/login")
        assertTrue(url.hasUserInfo)
        assertEquals("evil.example", url.host)
    }

    @Test fun `converts unicode hosts to punycode`() {
        val url = success("https://раураl.com")
        assertTrue(url.host.startsWith("xn--"))
        assertEquals("раураl.com", url.unicodeHost)
    }

    @Test fun `decodes percent encoded hosts`() {
        assertEquals("example.com", success("https://%65xample.com").host)
    }

    @Test fun `treats backslashes as path separators`() {
        val url = success("https://example.com\\@evil.test")
        assertEquals("example.com", url.host)
    }

    @Test fun `reports non web schemes`() {
        assertEquals("javascript", (UrlParser.parse("javascript:alert(1)") as ParseResult.NonWebScheme).scheme)
        assertEquals("intent", (UrlParser.parse("intent://scan/#Intent;scheme=zxing;end") as ParseResult.NonWebScheme).scheme)
    }

    @Test fun `rejects invalid input`() {
        assertTrue(UrlParser.parse("") is ParseResult.Invalid)
        assertTrue(UrlParser.parse("hello world") is ParseResult.Invalid)
        assertTrue(UrlParser.parse("justtext") is ParseResult.Invalid)
        assertTrue(UrlParser.parse("https://exa mple.com") is ParseResult.Invalid)
        assertTrue(UrlParser.parse("https://example.com:99999") is ParseResult.Invalid)
        assertTrue(UrlParser.parse("https://" + "a".repeat(5000) + ".com") is ParseResult.Invalid)
    }

    @Test fun `parses query parameters with decoding`() {
        val params = UrlParser.queryParameters("a=1&redirect=https%3A%2F%2Fevil.test&name=John+Doe")
        assertEquals(listOf("a" to "1", "redirect" to "https://evil.test", "name" to "John Doe"), params)
    }

    @Test fun `computes registrable domains`() {
        assertEquals("example.com", DomainUtils.registrableDomain("a.b.example.com"))
        assertEquals("sbi.co.in", DomainUtils.registrableDomain("retail.sbi.co.in"))
        assertEquals("scam.netlify.app", DomainUtils.registrableDomain("login.scam.netlify.app"))
        assertEquals(2, DomainUtils.subdomainCount("a.b.example.com"))
    }

    @Test fun `recognises ip address forms`() {
        assertTrue(DomainUtils.isIpAddress("192.168.0.1"))
        assertTrue(DomainUtils.isIpAddress("3232235521"))
        assertTrue(DomainUtils.isIpAddress("0xc0a80001"))
        assertTrue(DomainUtils.isIpAddress("[::1]"))
        assertFalse(DomainUtils.isIpAddress("example.com"))
    }
}
