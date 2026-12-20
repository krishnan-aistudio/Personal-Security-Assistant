package com.cybershield.app.data.online

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.domain.online.WifiSecurity
import com.cybershield.domain.online.WifiSnapshot
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/** Reads the current network's properties and runs two DNS integrity tests. No location access needed. */
@Singleton
class WifiProbe @Inject constructor(
    @ApplicationContext private val context: Context,
    @IoDispatcher private val io: CoroutineDispatcher,
) {
    private val connectivity get() = context.getSystemService(ConnectivityManager::class.java)

    suspend fun snapshot(): WifiSnapshot = withContext(io) {
        val cm = connectivity
        @Suppress("DEPRECATION")
        val networks = cm.allNetworks.mapNotNull { network -> cm.getNetworkCapabilities(network)?.let { network to it } }
        val wifi = networks.firstOrNull { it.second.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) }
        val vpnActive = networks.any { it.second.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }
        val caps = wifi?.second
        val linkProperties = cm.getLinkProperties(wifi?.first ?: cm.activeNetwork)
        val privateDns = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProperties?.isPrivateDnsActive == true

        WifiSnapshot(
            onWifi = wifi != null,
            security = caps?.let(::securityOf) ?: WifiSecurity.UNKNOWN,
            captivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true,
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            privateDnsActive = privateDns,
            vpnActive = vpnActive,
            dnsAnswerMismatch = canaryMismatch(),
            nxDomainRewritten = nxDomainRewritten(),
        )
    }

    private fun securityOf(caps: NetworkCapabilities): WifiSecurity {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return WifiSecurity.UNKNOWN
        val info = caps.transportInfo as? WifiInfo ?: return WifiSecurity.UNKNOWN
        return when (info.currentSecurityType) {
            WifiInfo.SECURITY_TYPE_OPEN -> WifiSecurity.OPEN
            WifiInfo.SECURITY_TYPE_OWE -> WifiSecurity.OWE
            WifiInfo.SECURITY_TYPE_WEP -> WifiSecurity.WEP
            WifiInfo.SECURITY_TYPE_PSK, WifiInfo.SECURITY_TYPE_WAPI_PSK -> WifiSecurity.WPA2
            WifiInfo.SECURITY_TYPE_SAE, WifiInfo.SECURITY_TYPE_DPP -> WifiSecurity.WPA3
            WifiInfo.SECURITY_TYPE_EAP, WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT, WifiInfo.SECURITY_TYPE_PASSPOINT_R1_R2,
            WifiInfo.SECURITY_TYPE_PASSPOINT_R3, WifiInfo.SECURITY_TYPE_WAPI_CERT, WifiInfo.SECURITY_TYPE_OSEN -> WifiSecurity.ENTERPRISE
            else -> WifiSecurity.UNKNOWN
        }
    }

    /** Public resolvers with fixed, published addresses. Any other answer means DNS is being tampered with. */
    private fun canaryMismatch(): Boolean? {
        var tested = false
        for ((name, expected) in CANARIES) {
            val answers = try {
                InetAddress.getAllByName(name).toList()
            } catch (error: UnknownHostException) {
                continue
            } catch (error: SecurityException) {
                return null
            }
            if (answers.isEmpty()) continue
            tested = true
            // IP literals are parsed locally, without a DNS lookup.
            val allowed = expected.map { InetAddress.getByName(it) }.toSet()
            if (answers.any { it !in allowed }) return true
        }
        return if (tested) false else null
    }

    /** A random name that cannot exist must not resolve. */
    private fun nxDomainRewritten(): Boolean? = try {
        InetAddress.getAllByName("cs-${UUID.randomUUID().toString().take(12)}.example.com").isNotEmpty()
    } catch (error: UnknownHostException) {
        false
    } catch (error: SecurityException) {
        null
    }

    private companion object {
        val CANARIES = mapOf(
            "one.one.one.one" to setOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            "dns.google" to setOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
        )
    }
}
