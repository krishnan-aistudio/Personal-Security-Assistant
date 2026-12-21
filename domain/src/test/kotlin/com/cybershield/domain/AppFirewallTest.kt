package com.cybershield.domain

import com.cybershield.domain.engine.dns.Ipv4Udp
import com.cybershield.domain.engine.firewall.AppFirewall
import com.cybershield.domain.engine.firewall.TunnelPlan
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class AppFirewallTest {

    private val own = "com.cybershield.app"

    @Test fun `nothing wanted means the vpn is off`() {
        assertEquals(TunnelPlan.Off, AppFirewall.plan(false, false, emptySet(), own))
        assertEquals(TunnelPlan.Off, AppFirewall.plan(false, true, emptySet(), own))
        assertEquals(TunnelPlan.Off, AppFirewall.plan(false, false, setOf("com.game"), own))
    }

    @Test fun `web shield runs when the firewall has nothing to block`() {
        assertEquals(TunnelPlan.WebShield, AppFirewall.plan(true, true, emptySet(), own))
        assertEquals(TunnelPlan.WebShield, AppFirewall.plan(true, false, setOf("com.game"), own))
    }

    @Test fun `firewall wins and reports the paused web shield`() {
        assertEquals(TunnelPlan.Firewall(setOf("com.game"), webShieldPaused = true), AppFirewall.plan(true, true, setOf("com.game"), own))
        assertEquals(TunnelPlan.Firewall(setOf("com.game"), webShieldPaused = false), AppFirewall.plan(false, true, setOf("com.game"), own))
    }

    @Test fun `cybershield can never block itself`() {
        assertEquals(TunnelPlan.Off, AppFirewall.plan(false, true, setOf(own, " "), own))
        assertEquals(TunnelPlan.Firewall(setOf("a.b"), false), AppFirewall.plan(false, true, setOf(own, "a.b"), own))
    }

    private val app = byteArrayOf(10, 111, 222.toByte(), 1)
    private val dns = byteArrayOf(10, 111, 222.toByte(), 2)

    private fun query(name: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        name.split('.').forEach { out.write(it.length); out.write(it.toByteArray()) }
        out.write(0)
        out.write(byteArrayOf(0, 1, 0, 1))
        return out.toByteArray()
    }

    /** A UDP packet from the app to [to]:[port]. buildReply swaps addresses, so the request is written backwards. */
    private fun packet(to: ByteArray, port: Int, payload: ByteArray) =
        Ipv4Udp.buildReply(Ipv4Udp.Datagram(to, app, port, 40000, ByteArray(0)), payload)

    @Test fun `dns lookups from blocked apps get an instant no such site`() {
        val request = packet(dns, 53, query("example.com"))
        val reply = AppFirewall.respond(request, request.size, dns)
        assertNotNull(reply)
        val parsed = Ipv4Udp.parse(reply!!)!!
        assertArrayEquals(dns, parsed.sourceAddress)
        assertArrayEquals(app, parsed.destinationAddress)
        assertEquals(40000, parsed.destinationPort)
        assertEquals(3, parsed.payload[3].toInt() and 0x0F) // NXDOMAIN
        assertEquals(0x1234, ((parsed.payload[0].toInt() and 0xFF) shl 8) or (parsed.payload[1].toInt() and 0xFF))
    }

    @Test fun `everything else is dropped`() {
        val web = packet(byteArrayOf(93, 184.toByte(), 216.toByte(), 34), 443, ByteArray(40))
        assertNull(AppFirewall.respond(web, web.size, dns))
        val otherDns = packet(byteArrayOf(8, 8, 8, 8), 53, query("example.com"))
        assertNull(AppFirewall.respond(otherDns, otherDns.size, dns))
        val tcp = packet(dns, 53, query("example.com")).also { it[9] = 6 }
        assertNull(AppFirewall.respond(tcp, tcp.size, dns))
        val ipv6 = ByteArray(60).also { it[0] = 0x60 }
        assertNull(AppFirewall.respond(ipv6, ipv6.size, dns))
        val junk = packet(dns, 53, ByteArray(3))
        assertNull(AppFirewall.respond(junk, junk.size, dns))
    }
}
