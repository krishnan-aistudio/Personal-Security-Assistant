package com.cybershield.domain

import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.util.Redaction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RedactionTest {

    private fun redact(input: String) =
        Redaction.redactUrl((UrlParser.parse(input) as UrlParser.ParseResult.Success).url)

    @Test fun `query values and fragments are removed`() {
        val redacted = redact("https://bank.example/reset?token=abc123secret&email=me%40mail.com#frag")
        assertEquals("https://bank.example/reset?token=•••&email=•••", redacted)
    }

    @Test fun `token like path segments are masked`() {
        val redacted = redact("https://example.com/verify/9f8a7b6c5d4e3f2a1b0c/me@mail.com/1234567")
        assertFalse(redacted.contains("9f8a7b6c5d4e3f2a1b0c"))
        assertFalse(redacted.contains("me@mail.com"))
        assertFalse(redacted.contains("1234567"))
        assertTrue(redacted.startsWith("https://example.com/verify/"))
    }

    @Test fun `numbers are masked in previews`() {
        assertEquals("OTP ••• for a/c •••", Redaction.maskNumbers("OTP 482913 for a/c 99887766"))
    }
}
