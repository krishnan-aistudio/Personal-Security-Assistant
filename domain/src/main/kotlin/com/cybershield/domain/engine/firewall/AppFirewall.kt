package com.cybershield.domain.engine.firewall

import com.cybershield.domain.engine.dns.DnsMessage
import com.cybershield.domain.engine.dns.Ipv4Udp

/** Which job CyberShield's local VPN is doing. Android lets an app run only one VPN at a time. */
sealed interface TunnelPlan {
    /** Nothing is wanted: the VPN should stop. */
    data object Off : TunnelPlan

    /** Web shield: DNS lookups from every app are filtered; all other traffic uses the normal network. */
    data object WebShield : TunnelPlan

    /**
     * App firewall: every packet from [blockedPackages] is routed into the VPN and dropped, so those apps
     * have no internet at all. Other apps don't touch the VPN. [webShieldPaused] is true when the user also
     * wants the web shield, which can't run at the same time.
     */
    data class Firewall(val blockedPackages: Set<String>, val webShieldPaused: Boolean) : TunnelPlan
}

object AppFirewall {

    /**
     * Decides what the VPN should do. The firewall wins over the web shield while it is on and has at least
     * one app to block, because the user asked for those apps to be cut off completely.
     * [ownPackage] is never blocked, so CyberShield can't lock itself out.
     */
    fun plan(webShieldWanted: Boolean, firewallEnabled: Boolean, blockedPackages: Set<String>, ownPackage: String): TunnelPlan {
        val blocked = blockedPackages.filterTo(sortedSetOf()) { it.isNotBlank() && it != ownPackage }
        return when {
            firewallEnabled && blocked.isNotEmpty() -> TunnelPlan.Firewall(blocked, webShieldPaused = webShieldWanted)
            webShieldWanted -> TunnelPlan.WebShield
            else -> TunnelPlan.Off
        }
    }

    /**
     * Handles one packet from a blocked app. Everything is dropped (returns null), except DNS lookups sent
     * to the shield's DNS address, which get an instant "no such site" reply so the app gives up quickly
     * instead of waiting for a timeout.
     */
    fun respond(packet: ByteArray, length: Int, dnsAddress: ByteArray): ByteArray? {
        val datagram = Ipv4Udp.parse(packet, length) ?: return null
        if (datagram.destinationPort != DNS_PORT || !datagram.destinationAddress.contentEquals(dnsAddress)) return null
        DnsMessage.parseQuery(datagram.payload) ?: return null
        val answer = DnsMessage.blockedResponse(datagram.payload) ?: return null
        return Ipv4Udp.buildReply(datagram, answer)
    }

    private const val DNS_PORT = 53
}
