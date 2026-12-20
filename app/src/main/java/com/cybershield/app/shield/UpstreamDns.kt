package com.cybershield.app.shield

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

/**
 * Forwards allowed DNS questions to the resolver of the phone's real network (Wi-Fi or mobile data),
 * so lookups go exactly where they would without CyberShield. Only if the network reports no resolver
 * does it fall back to Quad9, a non-profit resolver that also blocks known malware domains.
 *
 * Each socket is passed to [protect] so the answer travels over the real network instead of looping
 * back into the shield's own VPN.
 */
class UpstreamDns(
    context: Context,
    private val protect: (DatagramSocket) -> Boolean,
    private val onPrivateDnsBypass: (Boolean) -> Unit,
) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val networks = ConcurrentHashMap<Network, NetworkInfo>()

    private data class NetworkInfo(val dns: List<InetAddress>, val isWifi: Boolean, val strictPrivateDns: Boolean)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            networks[network]?.let { networks[network] = it.copy(isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) }
        }

        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            val caps = connectivity?.getNetworkCapabilities(network)
            networks[network] = NetworkInfo(
                dns = lp.dnsServers,
                isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
                strictPrivateDns = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp.isPrivateDnsActive && lp.privateDnsServerName != null,
            )
            reportPrivateDns()
        }

        override fun onLost(network: Network) {
            networks.remove(network)
            reportPrivateDns()
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { connectivity?.registerNetworkCallback(request, callback) }
    }

    fun stop() {
        runCatching { connectivity?.unregisterNetworkCallback(callback) }
        networks.clear()
    }

    private fun reportPrivateDns() = onPrivateDnsBypass(current()?.strictPrivateDns == true)

    private fun current(): NetworkInfo? = networks.values.let { all -> all.firstOrNull { it.isWifi } ?: all.firstOrNull() }

    /** Sends [query] upstream and returns the raw DNS answer, or null when no resolver replied in time. */
    fun resolve(query: ByteArray): ByteArray? {
        val servers = (current()?.dns.orEmpty().take(2) + FALLBACK).distinct()
        for (server in servers) {
            val answer = runCatching { ask(server, query) }.getOrNull()
            if (answer != null) return answer
        }
        return null
    }

    private fun ask(server: InetAddress, query: ByteArray): ByteArray? = DatagramSocket().use { socket ->
        if (!protect(socket)) return null
        socket.soTimeout = TIMEOUT_MS
        socket.send(DatagramPacket(query, query.size, server, DNS_PORT))
        val buffer = ByteArray(MAX_ANSWER)
        val packet = DatagramPacket(buffer, buffer.size)
        try {
            socket.receive(packet)
        } catch (_: SocketTimeoutException) {
            return null
        }
        // The answer must carry the same transaction id as the question.
        if (packet.length < 12 || buffer[0] != query[0] || buffer[1] != query[1]) return null
        buffer.copyOf(packet.length)
    }

    private companion object {
        const val DNS_PORT = 53
        const val TIMEOUT_MS = 4_000
        const val MAX_ANSWER = 4_096
        val FALLBACK: List<InetAddress> = listOf(
            InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9)),
            InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112)),
        )
    }
}
