package com.cybershield.app

import com.google.common.truth.Truth.assertWithMessage
import org.junit.Test
import java.io.File

/**
 * The INTERNET permission is used by two opt-in features only: the web shield, which forwards allowed
 * DNS lookups to the phone's normal resolver, and online protection (data/online/). This test keeps
 * every networking API confined to those two packages, so no other feature can quietly start sending
 * data off the phone.
 */
class NetworkCodeConfinementTest {

    private val forbidden = listOf(
        "java.net.", "HttpURLConnection", "openConnection", "okhttp", "retrofit", "ktor", "javax.net.", "WebView",
    )
    private val shieldPackage = "src/main/java/com/cybershield/app/shield/"
    private val allowedPackages = listOf(shieldPackage, "src/main/java/com/cybershield/app/data/online/")

    @Test fun networkingCodeOnlyLivesInTheShieldAndOnlineFeatures() {
        val root = File("src/main/java")
        val offenders = root.walkTopDown()
            .filter { it.extension == "kt" && allowedPackages.none { pkg -> it.invariantSeparatorsPath.contains(pkg) } }
            .flatMap { file ->
                file.readLines().mapIndexedNotNull { index, line ->
                    val code = line.substringBefore("//")
                    forbidden.firstOrNull { code.contains(it) }?.let { "${file.name}:${index + 1} uses $it" }
                }
            }.toList()
        assertWithMessage("Networking code outside the web shield and online features").that(offenders).isEmpty()
    }

    @Test fun webShieldOnlyTalksToDnsPort() {
        val shield = File(shieldPackage).walkTopDown().filter { it.extension == "kt" }.joinToString("\n") { it.readText() }
        assertWithMessage("The shield must not open TCP sockets").that(Regex("java\\.net\\.(Server)?Socket\\b").containsMatchIn(shield)).isFalse()
        assertWithMessage("The shield forwards only to port 53").that(shield.contains("DNS_PORT = 53")).isTrue()
    }
}
