package com.cybershield.domain

import com.cybershield.domain.engine.dns.BlockCategory
import com.cybershield.domain.engine.dns.DnsFilter
import com.cybershield.domain.engine.dns.DnsFilterSettings
import com.cybershield.domain.engine.dns.DnsMessage
import com.cybershield.domain.engine.dns.DnsVerdict
import com.cybershield.domain.engine.dns.Ipv4Udp
import com.cybershield.domain.engine.url.InMemoryDomainBlocklist
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class DnsFirewallTest {

    /** Builds a DNS query for [name] like Android's resolver does (with an EDNS OPT record). */
    private fun dnsQuery(name: String, type: Int = DnsMessage.TYPE_A, id: Int = 0x1234): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf((id shr 8).toByte(), id.toByte(), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1))
        name.split('.').forEach { out.write(it.length); out.write(it.toByteArray()) }
        out.write(0)
        out.write(byteArrayOf(0, type.toByte(), 0, 1))
        out.write(byteArrayOf(0, 0, 41, 0x04, 0xD0.toByte(), 0, 0, 0, 0, 0, 0)) // OPT
        return out.toByteArray()
    }

    private val client = byteArrayOf(10, 111, 222.toByte(), 1)
    private val server = byteArrayOf(10, 111, 222.toByte(), 2)

    private fun udpPacket(payload: ByteArray): ByteArray {
        val request = Ipv4Udp.Datagram(server, client, 53, 40000, ByteArray(0))
        // buildReply swaps addresses, so this produces client -> server.
        return Ipv4Udp.buildReply(request, payload)
    }

    @Test fun `parses query name and type`() {
        val q = DnsMessage.parseQuery(dnsQuery("Ads.Example.COM", DnsMessage.TYPE_AAAA))!!
        assertEquals("ads.example.com", q.name)
        assertEquals(DnsMessage.TYPE_AAAA, q.type)
        assertEquals(0x1234, q.id)
    }

    @Test fun `rejects responses and junk`() {
        val response = dnsQuery("a.com").also { it[2] = 0x81.toByte() }
        assertNull(DnsMessage.parseQuery(response))
        assertNull(DnsMessage.parseQuery(ByteArray(5)))
        assertNull(DnsMessage.parseQuery(dnsQuery("a.com").copyOf(14)))
    }

    @Test fun `blocked response is NXDOMAIN with the same id and question`() {
        val query = dnsQuery("tracker.example")
        val response = DnsMessage.blockedResponse(query)!!
        assertEquals(0x12, response[0].toInt())
        assertEquals(0x34, response[1].toInt())
        assertEquals(3, response[3].toInt() and 0x0F) // NXDOMAIN
        assertEquals(0x80, response[2].toInt() and 0x80) // QR bit
        assertEquals(0, response[11].toInt()) // no additional records
        assertArrayEquals(query.copyOfRange(12, response.size), response.copyOfRange(12, response.size))
    }

    @Test fun `server failure sets rcode 2`() {
        val response = DnsMessage.serverFailure(dnsQuery("a.example"))!!
        assertEquals(2, response[3].toInt() and 0x0F)
    }

    @Test fun `ipv4 udp round trip with valid checksum`() {
        val payload = dnsQuery("example.org")
        val packet = udpPacket(payload)
        val parsed = Ipv4Udp.parse(packet)!!
        assertArrayEquals(client, parsed.sourceAddress)
        assertArrayEquals(server, parsed.destinationAddress)
        assertEquals(53, parsed.destinationPort)
        assertEquals(40000, parsed.sourcePort)
        assertArrayEquals(payload, parsed.payload)
        assertEquals(0, Ipv4Udp.checksum(packet, 0, 20)) // a correct header sums to zero

        val reply = Ipv4Udp.parse(Ipv4Udp.buildReply(parsed, byteArrayOf(1, 2, 3)))!!
        assertArrayEquals(server, reply.sourceAddress)
        assertEquals(53, reply.sourcePort)
        assertEquals(40000, reply.destinationPort)
    }

    @Test fun `ignores tcp, ipv6 and fragments`() {
        val packet = udpPacket(dnsQuery("example.org"))
        assertNull(Ipv4Udp.parse(packet.copyOf().also { it[9] = 6 }))
        assertNull(Ipv4Udp.parse(packet.copyOf().also { it[0] = 0x60 }))
        assertNull(Ipv4Udp.parse(packet.copyOf().also { it[6] = 0x20 }))
        assertNull(Ipv4Udp.parse(packet, 10))
    }

    private val filter = DnsFilter(
        scamList = InMemoryDomainBlocklist(listOf("evil-phish.example")),
        trackerList = InMemoryDomainBlocklist(listOf("doubleclick.net", "tracker.example")),
    )

    @Test fun `blocks scams at once and asks about trackers by default`() {
        assertEquals(DnsVerdict.Block(BlockCategory.SCAM, "evil-phish.example"), filter.check("login.evil-phish.example"))
        assertEquals(DnsVerdict.Ask(BlockCategory.TRACKER, "doubleclick.net"), filter.check("ad.doubleclick.net."))
        assertEquals(DnsVerdict.Allow, filter.check("example.com"))
        assertEquals(DnsVerdict.Allow, filter.check("connectivitycheck.gstatic.com"))
    }

    @Test fun `trackers are blocked at once when asking is off`() {
        filter.update(DnsFilterSettings(askBeforeBlockingTrackers = false))
        assertEquals(DnsVerdict.Block(BlockCategory.TRACKER, "doubleclick.net"), filter.check("ad.doubleclick.net"))
    }

    @Test fun `a tracker the user chose to block is blocked, and can be allowed again`() {
        filter.update(DnsFilterSettings(blockedDomains = setOf("doubleclick.net")))
        assertEquals(DnsVerdict.Block(BlockCategory.CUSTOM, "doubleclick.net"), filter.check("ad.doubleclick.net"))
        filter.update(DnsFilterSettings(allowedDomains = setOf("doubleclick.net")))
        assertEquals(DnsVerdict.Allow, filter.check("ad.doubleclick.net"))
    }

    @Test fun `user settings switch categories and allowlist wins`() {
        filter.update(DnsFilterSettings(blockTrackers = false, blockedDomains = setOf("annoying.example")))
        assertEquals(DnsVerdict.Allow, filter.check("ad.doubleclick.net"))
        assertEquals(DnsVerdict.Block(BlockCategory.CUSTOM, "annoying.example"), filter.check("x.annoying.example"))

        filter.update(DnsFilterSettings(allowedDomains = setOf("doubleclick.net")))
        assertEquals(DnsVerdict.Allow, filter.check("ad.doubleclick.net"))
        assertNotNull((filter.check("tracker.example") as? DnsVerdict.Ask))
    }

    @Test fun `normalizes typed domains`() {
        assertEquals("ads.example.com", DnsFilter.normalizeUserDomain(" https://Ads.Example.com/path?q=1 "))
        assertEquals("example.com", DnsFilter.normalizeUserDomain("*.example.com"))
        assertNull(DnsFilter.normalizeUserDomain("not a domain"))
        assertNull(DnsFilter.normalizeUserDomain("localhost"))
    }
}

class DnsTruncationTest {
    @Test fun `truncated keeps header and question and sets TC`() {
        val q = java.io.ByteArrayOutputStream().apply {
            write(byteArrayOf(0x55, 0x66, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 3, 0, 0, 0, 0))
            write(7); write("example".toByteArray()); write(3); write("com".toByteArray()); write(0)
            write(byteArrayOf(0, 16, 0, 1))
            write(ByteArray(2000))
        }.toByteArray()
        val t = DnsMessage.truncated(q)!!
        assertEquals(12 + 13 + 4, t.size)
        assertEquals(0x02, t[2].toInt() and 0x02)
        assertEquals(0, t[7].toInt())
        assertNull(DnsMessage.truncated(ByteArray(20)))
    }
}
