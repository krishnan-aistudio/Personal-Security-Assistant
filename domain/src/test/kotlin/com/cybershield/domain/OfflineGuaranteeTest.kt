package com.cybershield.domain

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * "Offline operation" test: the security engines must not contain any networking code,
 * so they behave identically with or without connectivity.
 */
class OfflineGuaranteeTest {

    private val forbidden = listOf(
        "java.net.URL(", "URL(", "openConnection", "HttpURLConnection", "java.net.Socket", "okhttp", "retrofit",
        "InetAddress", "ktor",
    )

    @Test fun `engine sources contain no network calls`() {
        val root = File("src/main/kotlin")
        assertTrue("Source folder not found: ${root.absolutePath}", root.isDirectory)
        val offenders = root.walkTopDown().filter { it.extension == "kt" }.flatMap { file ->
            file.readLines().mapIndexedNotNull { index, line ->
                val code = line.substringBefore("//")
                forbidden.firstOrNull { code.contains(it) }?.let { "${file.name}:${index + 1} uses $it" }
            }
        }.toList()
        assertTrue("Networking code found in security engines: $offenders", offenders.isEmpty())
    }

    @Test fun `analysis works without any network access`() {
        // All analyzers are pure functions over their input; this runs them with no network setup at all.
        TestEngines.url.analyze("https://example.com")
        TestEngines.sms.analyze("Your KYC is pending, click http://bit.ly/x")
        TestEngines.qr.analyze("upi://pay?pa=a@b&am=1")
    }
}
