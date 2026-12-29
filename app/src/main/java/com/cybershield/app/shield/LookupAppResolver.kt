package com.cybershield.app.shield

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import com.cybershield.domain.engine.dns.Ipv4Udp
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Finds which app made a DNS lookup that reached the web shield.
 *
 * Android's resolver sends each lookup from a socket owned by the app that asked, and on Android 10+ the
 * active VPN app may ask who owns a connection through its tunnel ([ConnectivityManager.getConnectionOwnerUid]).
 * The app's name is looked up once per app and kept in memory only.
 */
class LookupAppResolver(context: Context) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val packages: PackageManager = context.packageManager
    private val names = ConcurrentHashMap<Int, String>()

    /** The app's display name, "Android system" for system services, or null when Android can't tell. */
    fun appFor(datagram: Ipv4Udp.Datagram): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || connectivity == null) return null
        val uid = runCatching {
            connectivity.getConnectionOwnerUid(
                OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(datagram.sourceAddress), datagram.sourcePort),
                InetSocketAddress(InetAddress.getByAddress(datagram.destinationAddress), datagram.destinationPort),
            )
        }.getOrNull() ?: return null
        if (uid == Process.INVALID_UID || uid < 0) return null
        return names.getOrPut(uid) { nameFor(uid) }
    }

    private fun nameFor(uid: Int): String {
        if (uid < Process.FIRST_APPLICATION_UID) return SYSTEM
        val pkgs = runCatching { packages.getPackagesForUid(uid) }.getOrNull().orEmpty()
        val labels = pkgs.mapNotNull { pkg ->
            runCatching { packages.getApplicationLabel(packages.getApplicationInfo(pkg, 0)).toString() }.getOrNull()
        }.distinct()
        return when {
            labels.size == 1 -> labels.first()
            labels.size > 1 -> labels.take(2).joinToString(" / ")
            pkgs.isNotEmpty() -> pkgs.first()
            else -> UNKNOWN
        }
    }

    companion object {
        const val SYSTEM = "Android system"
        const val UNKNOWN = "Unknown app"
    }
}
