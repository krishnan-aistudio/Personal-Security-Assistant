package com.cybershield.domain.engine.dns

/**
 * Minimal, allocation-light parsing and building of the packets the on-device DNS firewall sees.
 *
 * The local VPN only routes one private IPv4 address (the fake DNS server) into the app, so the only
 * packets that arrive are IPv4 UDP datagrams to port 53. Everything here works on raw bytes and has
 * no networking code, so it can be unit tested on the JVM.
 */
object Ipv4Udp {
    const val PROTOCOL_UDP = 17
    private const val UDP_HEADER = 8

    /** A UDP datagram inside an IPv4 packet. Addresses are 4-byte arrays. */
    class Datagram(
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val payload: ByteArray,
    )

    /** Parses an IPv4 UDP packet, or returns null for anything else (IPv6, TCP, fragments, junk). */
    fun parse(packet: ByteArray, length: Int = packet.size): Datagram? {
        if (length < 20 + UDP_HEADER) return null
        val version = (packet[0].toInt() ushr 4) and 0xF
        if (version != 4) return null
        val headerLength = (packet[0].toInt() and 0xF) * 4
        if (headerLength < 20 || length < headerLength + UDP_HEADER) return null
        val totalLength = u16(packet, 2)
        if (totalLength > length || totalLength < headerLength + UDP_HEADER) return null
        if ((packet[9].toInt() and 0xFF) != PROTOCOL_UDP) return null
        val flagsAndOffset = u16(packet, 6)
        val moreFragments = flagsAndOffset and 0x2000 != 0
        val fragmentOffset = flagsAndOffset and 0x1FFF
        if (moreFragments || fragmentOffset != 0) return null

        val udp = headerLength
        val udpLength = u16(packet, udp + 4)
        if (udpLength < UDP_HEADER || udp + udpLength > totalLength) return null
        return Datagram(
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
            sourcePort = u16(packet, udp),
            destinationPort = u16(packet, udp + 2),
            payload = packet.copyOfRange(udp + UDP_HEADER, udp + udpLength),
        )
    }

    /** Builds the reply to [request]: addresses and ports swapped, carrying [payload]. */
    fun buildReply(request: Datagram, payload: ByteArray): ByteArray {
        val total = 20 + UDP_HEADER + payload.size
        val out = ByteArray(total)
        out[0] = 0x45 // IPv4, 20-byte header
        put16(out, 2, total)
        put16(out, 6, 0x4000) // don't fragment
        out[8] = 64 // TTL
        out[9] = PROTOCOL_UDP.toByte()
        request.destinationAddress.copyInto(out, 12)
        request.sourceAddress.copyInto(out, 16)
        put16(out, 10, checksum(out, 0, 20))

        put16(out, 20, request.destinationPort)
        put16(out, 22, request.sourcePort)
        put16(out, 24, UDP_HEADER + payload.size)
        // UDP checksum 0 means "not computed", which IPv4 allows.
        payload.copyInto(out, 28)
        return out
    }

    /** Internet checksum (RFC 1071) over [length] bytes from [offset]. */
    fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            sum += u16(data, i)
            i += 2
        }
        if (i < offset + length) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    internal fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    internal fun put16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }
}

/** The parts of a DNS query the firewall needs. */
data class DnsQuestion(
    val id: Int,
    /** Lower-case name without the trailing dot, e.g. "ads.example.com". */
    val name: String,
    val type: Int,
)

object DnsMessage {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    private const val HEADER = 12
    private const val RCODE_NXDOMAIN = 3

    /** Parses the first question of a standard DNS query. Returns null for responses or malformed data. */
    fun parseQuery(message: ByteArray): DnsQuestion? {
        if (message.size < HEADER + 5) return null
        val flags = Ipv4Udp.u16(message, 2)
        val isResponse = flags and 0x8000 != 0
        val opcode = (flags ushr 11) and 0xF
        if (isResponse || opcode != 0) return null
        if (Ipv4Udp.u16(message, 4) < 1) return null

        val labels = ArrayList<String>(6)
        var pos = HEADER
        var nameLength = 0
        while (true) {
            if (pos >= message.size) return null
            val len = message[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if (len and 0xC0 != 0) return null // compression pointers never appear in a query's first name
            if (pos + 1 + len > message.size) return null
            nameLength += len + 1
            if (nameLength > 255) return null
            labels += String(CharArray(len) { (message[pos + 1 + it].toInt() and 0xFF).toChar() }).lowercase()
            pos += 1 + len
        }
        if (pos + 4 > message.size) return null
        return DnsQuestion(
            id = Ipv4Udp.u16(message, 0),
            name = labels.joinToString("."),
            type = Ipv4Udp.u16(message, pos),
        )
    }

    /**
     * Builds the answer for a blocked name: "no such domain" (NXDOMAIN), echoing the question so the
     * app's resolver accepts it. Apps then fail fast instead of waiting for a timeout.
     */
    fun blockedResponse(query: ByteArray): ByteArray? {
        if (parseQuery(query) == null) return null
        // Header + first question only (drop EDNS and other additional records).
        var pos = HEADER
        while ((query[pos].toInt() and 0xFF) != 0) pos += 1 + (query[pos].toInt() and 0xFF)
        val questionEnd = pos + 1 + 4
        val out = query.copyOf(questionEnd)
        val requestFlags = Ipv4Udp.u16(query, 2)
        val recursionDesired = requestFlags and 0x0100
        // QR=1, opcode 0, RD copied, RA=1, RCODE=NXDOMAIN
        Ipv4Udp.put16(out, 2, 0x8000 or recursionDesired or 0x0080 or RCODE_NXDOMAIN)
        Ipv4Udp.put16(out, 4, 1) // QDCOUNT
        Ipv4Udp.put16(out, 6, 0) // ANCOUNT
        Ipv4Udp.put16(out, 8, 0) // NSCOUNT
        Ipv4Udp.put16(out, 10, 0) // ARCOUNT
        return out
    }

    /**
     * Shrinks a resolver's [answer] that is too big for one packet to its header and question with the
     * TC (truncated) flag set, as DNS over UDP requires. Returns null if [answer] isn't a valid response.
     */
    fun truncated(answer: ByteArray): ByteArray? {
        if (answer.size < HEADER + 5) return null
        val flags = Ipv4Udp.u16(answer, 2)
        if (flags and 0x8000 == 0 || Ipv4Udp.u16(answer, 4) < 1) return null
        var pos = HEADER
        while (true) {
            if (pos >= answer.size) return null
            val len = answer[pos].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 != 0) return null
            pos += 1 + len
        }
        val questionEnd = pos + 1 + 4
        if (questionEnd > answer.size) return null
        val out = answer.copyOf(questionEnd)
        Ipv4Udp.put16(out, 2, flags or 0x0200) // TC
        Ipv4Udp.put16(out, 4, 1)
        for (offset in 6..10 step 2) Ipv4Udp.put16(out, offset, 0)
        return out
    }

    /** A "server failure" answer, used when no upstream resolver replied. */
    fun serverFailure(query: ByteArray): ByteArray? =
        blockedResponse(query)?.also { out ->
            val flags = Ipv4Udp.u16(out, 2)
            Ipv4Udp.put16(out, 2, (flags and 0xFFF0) or 2)
        }
}
