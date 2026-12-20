package com.cybershield.app

import com.google.common.truth.Truth.assertWithMessage
import org.junit.Test
import java.io.File

/**
 * The INTERNET permission exists only so the web shield can forward allowed DNS lookups to the
 * phone's normal resolver. This test keeps every networking API confined to the shield package, so
 * no other feature can quietly start sending data off the phone.
 */
class NetworkCodeConfinementTest {

    private val forbidden = listOf(
        "java.net.", "HttpURLConnection", "openConnection", "okhttp", "retrofit", "ktor", "javax.net.", "WebView",
    )
    private val allowedPackage = "src/main/java/com/cybershield/app/shield/"

    @Test fun networkingCodeOnlyLivesInTheWebShield() {
        val root = File("src/main/java")
        val offenders = root.walkTopDown()
            .filter { it.extension == "kt" && !it.invariantSeparatorsPath.contains(allowedPackage) }
            .flatMap { file ->
                file.readLines().mapIndexedNotNull { index, line ->
                    val code = line.substringBefore("//")
                    forbidden.firstOrNull { code.contains(it) }?.let { "${file.name}:${index + 1} uses $it" }
                }
            }.toList()
        assertWithMessage("Networking code outside the web shield").that(offenders).isEmpty()
    }

    @Test fun webShieldOnlyTalksToDnsPort() {
        val shield = File(allowedPackage).walkTopDown().filter { it.extension == "kt" }.joinToString("\n") { it.readText() }
        assertWithMessage("The shield must not open TCP sockets").that(Regex("java\\.net\\.(Server)?Socket\\b").containsMatchIn(shield)).isFalse()
        assertWithMessage("The shield forwards only to port 53").that(shield.contains("DNS_PORT = 53")).isTrue()
    }
}
