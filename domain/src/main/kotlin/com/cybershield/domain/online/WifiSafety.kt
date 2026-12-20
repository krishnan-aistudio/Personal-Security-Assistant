package com.cybershield.domain.online

import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.Severity

enum class WifiSecurity(val label: String) {
    OPEN("Open (no password)"),
    OWE("Enhanced Open (encrypted, no password)"),
    WEP("WEP (broken)"),
    WPA("WPA (outdated)"),
    WPA2("WPA2"),
    WPA3("WPA3"),
    ENTERPRISE("WPA2/WPA3 Enterprise"),
    UNKNOWN("Unknown"),
}

/** What the phone can observe about the current network. Null DNS fields mean the test could not run. */
data class WifiSnapshot(
    val onWifi: Boolean,
    val security: WifiSecurity,
    val captivePortal: Boolean,
    val validated: Boolean,
    val privateDnsActive: Boolean,
    val vpnActive: Boolean,
    /** A public test domain with fixed, well-known addresses resolved to something else. */
    val dnsAnswerMismatch: Boolean?,
    /** A random domain that cannot exist still got an answer, so the network rewrites DNS. */
    val nxDomainRewritten: Boolean?,
)

data class WifiSafetyReport(
    val score: Int,
    val level: RiskLevel,
    val findings: List<Finding>,
    val advice: List<String>,
)

object WifiSafetyEvaluator {

    fun evaluate(snapshot: WifiSnapshot): WifiSafetyReport {
        val findings = buildList {
            if (!snapshot.onWifi) {
                add(Finding("WIFI_NOT_CONNECTED", "Not on Wi-Fi", "You are using mobile data, which is encrypted by your carrier.", Severity.INFO))
            } else {
                when (snapshot.security) {
                    WifiSecurity.OPEN -> add(Finding("WIFI_OPEN", "Open network", "Anyone nearby can see unencrypted traffic and can set up a fake network with the same name.", Severity.HIGH))
                    WifiSecurity.WEP -> add(Finding("WIFI_WEP", "Broken encryption (WEP)", "WEP can be cracked in minutes. Treat this network as open.", Severity.HIGH))
                    WifiSecurity.WPA -> add(Finding("WIFI_WPA", "Outdated encryption (WPA)", "WPA is outdated and weak. Ask the owner to switch to WPA2 or WPA3.", Severity.MEDIUM))
                    WifiSecurity.OWE -> add(Finding("WIFI_OWE", "Encrypted open network", "Traffic is encrypted, but anyone can join, so be careful what you share.", Severity.LOW))
                    WifiSecurity.UNKNOWN -> add(Finding("WIFI_SECURITY_UNKNOWN", "Security type unknown", "Android did not report how this network is protected.", Severity.INFO))
                    else -> Unit
                }
                if (snapshot.captivePortal) {
                    add(Finding("WIFI_CAPTIVE_PORTAL", "Login page required", "This network shows a sign-in page. Never enter bank, e-mail or social media passwords there.", Severity.MEDIUM))
                }
            }
            if (snapshot.dnsAnswerMismatch == true) {
                add(Finding("WIFI_DNS_HIJACK", "Possible DNS hijacking", "A well-known test address was answered incorrectly, so this network may redirect you to fake websites.", Severity.CRITICAL))
            }
            if (snapshot.nxDomainRewritten == true) {
                add(Finding("WIFI_NXDOMAIN_REWRITE", "Network rewrites web addresses", "Addresses that do not exist are answered anyway. Some providers do this for ads, but it also lets the network redirect you.", Severity.MEDIUM))
            }
            if (snapshot.privateDnsActive) {
                add(Finding("WIFI_PRIVATE_DNS", "Private DNS is on", "Your DNS lookups are encrypted, which protects against DNS tampering.", Severity.INFO))
            }
            if (snapshot.vpnActive) {
                add(Finding("WIFI_VPN", "VPN is on", "Your traffic is tunnelled through a VPN.", Severity.INFO))
            }
        }
        val protected = snapshot.vpnActive
        val counted = findings.map { if (protected && it.ruleCode in VPN_MITIGATED) it.copy(pointsOverride = it.points / 2) else it }
        val score = counted.sumOf { it.points }.coerceIn(0, 100)
        val level = RiskLevel.fromScore(score)
        return WifiSafetyReport(score, level, counted.sortedByDescending { it.points }, adviceFor(snapshot, level))
    }

    private val VPN_MITIGATED = setOf("WIFI_OPEN", "WIFI_WEP", "WIFI_WPA", "WIFI_OWE", "WIFI_NXDOMAIN_REWRITE")

    private fun adviceFor(snapshot: WifiSnapshot, level: RiskLevel): List<String> = buildList {
        if (level >= RiskLevel.HIGH) add("Avoid banking, payments and logging in to accounts on this network.")
        if (snapshot.dnsAnswerMismatch == true) add("Disconnect from this network now, and turn on Private DNS in Settings > Network.")
        if (snapshot.onWifi && snapshot.security in setOf(WifiSecurity.OPEN, WifiSecurity.WEP, WifiSecurity.OWE)) {
            add("Use mobile data or a trusted VPN for anything private.")
            add("Turn off auto-connect for this network so your phone does not join look-alike networks.")
        }
        if (!snapshot.privateDnsActive) add("Turning on Private DNS (for example one.one.one.one or dns.google) protects your lookups on any network.")
        if (isEmpty()) add("No problems found. Keep your phone and apps updated.")
    }
}
