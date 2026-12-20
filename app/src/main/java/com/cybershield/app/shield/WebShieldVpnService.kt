package com.cybershield.app.shield

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.cybershield.app.MainActivity
import com.cybershield.app.R
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.domain.engine.dns.DnsFilter
import com.cybershield.domain.engine.dns.DnsFilterSettings
import com.cybershield.domain.engine.dns.DnsMessage
import com.cybershield.domain.engine.dns.DnsVerdict
import com.cybershield.domain.engine.dns.Ipv4Udp
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.inject.Inject

/**
 * The web shield: an on-device DNS firewall built on Android's VpnService.
 *
 * It creates a local VPN interface that routes exactly one private address, the shield's own DNS
 * server, into the app. Apps send their DNS lookups there; CyberShield answers "no such domain" for
 * scam, tracker and user-blocked names and forwards the rest to the phone's normal resolver. All other
 * traffic keeps flowing over Wi-Fi or mobile data untouched, and nothing is sent to a CyberShield server.
 */
@AndroidEntryPoint
class WebShieldVpnService : VpnService() {

    @Inject lateinit var filter: DnsFilter
    @Inject lateinit var monitor: WebShieldMonitor
    @Inject lateinit var preferences: UserPreferencesRepository

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @OptIn(ExperimentalCoroutinesApi::class)
    private val lookups = Dispatchers.IO.limitedParallelism(MAX_PARALLEL_LOOKUPS)
    private var tunnel: ParcelFileDescriptor? = null
    private var loop: Job? = null
    private var upstream: UpstreamDns? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutDown(userRequested = true)
            return START_NOT_STICKY
        }
        if (tunnel == null) startShield()
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over, or the user turned the shield off in system settings.
        shutDown(userRequested = true)
    }

    override fun onDestroy() {
        shutDown(userRequested = false)
        scope.cancel()
        super.onDestroy()
    }

    private fun startShield() {
        scope.launch {
            preferences.preferences
                .map { DnsFilterSettings(it.webShieldBlockScams, it.webShieldBlockTrackers, it.webShieldAllowed, it.webShieldBlocked) }
                .distinctUntilChanged()
                .collect { filter.update(it) }
        }

        val dns = UpstreamDns(this, protect = { protect(it) }, onPrivateDnsBypass = monitor::privateDnsBypass).also { it.start() }
        upstream = dns

        val configureIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val pfd = runCatching {
            Builder()
                .setSession(getString(R.string.web_shield_session))
                .addAddress(TUN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                // Only the DNS address is routed here; IPv6 and every other destination use the normal network.
                .allowFamily(OsConstants.AF_INET6)
                .setMtu(MTU)
                .setBlocking(false)
                .setConfigureIntent(configureIntent)
                .also { builder -> runCatching { builder.addDisallowedApplication(packageName) } }
                .establish()
        }.getOrNull()

        if (pfd == null) {
            // Permission was withdrawn, or another always-on VPN is locked in.
            dns.stop()
            monitor.stopped(error = "Android didn't allow the web shield to start. Check that no other VPN is set to always-on.")
            stopSelf()
            return
        }
        tunnel = pfd
        monitor.started(System.currentTimeMillis())
        scope.launch { preferences.setWebShieldWanted(true) }
        loop = scope.launch { runLoop(pfd, dns) }
    }

    private suspend fun runLoop(pfd: ParcelFileDescriptor, dns: UpstreamDns) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(MTU)
        val poll = StructPollfd().apply {
            fd = pfd.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        try {
            while (scope.isActive) {
                poll.revents = 0
                val ready = try {
                    Os.poll(arrayOf(poll), POLL_TIMEOUT_MS)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) 0 else throw e
                }
                if (ready <= 0) continue
                val length = input.read(buffer)
                if (length <= 0) continue
                val datagram = Ipv4Udp.parse(buffer, length) ?: continue
                if (datagram.destinationPort != DNS_PORT) continue
                val question = DnsMessage.parseQuery(datagram.payload) ?: continue

                when (val verdict = filter.check(question.name)) {
                    is DnsVerdict.Block -> {
                        monitor.blocked(BlockedQuery(question.name, verdict.category, verdict.matchedRule, System.currentTimeMillis()))
                        DnsMessage.blockedResponse(datagram.payload)?.let { write(output, Ipv4Udp.buildReply(datagram, it)) }
                    }
                    DnsVerdict.Allow -> {
                        monitor.queried()
                        scope.launch(lookups) {
                            val answer = dns.resolve(datagram.payload)?.let(::fitToMtu)
                                ?: DnsMessage.serverFailure(datagram.payload)
                                ?: return@launch
                            write(output, Ipv4Udp.buildReply(datagram, answer))
                        }
                    }
                }
            }
        } catch (e: Exception) {
            if (scope.isActive && tunnel != null) monitor.stopped(error = "The web shield stopped unexpectedly: ${e.javaClass.simpleName}")
        }
    }

    private fun write(output: FileOutputStream, packet: ByteArray) {
        synchronized(output) { runCatching { output.write(packet) } }
    }

    /** Answers that don't fit in one packet are marked truncated, as DNS over UDP requires. */
    private fun fitToMtu(answer: ByteArray): ByteArray =
        if (answer.size + IP_UDP_HEADERS <= MTU) answer else DnsMessage.truncated(answer) ?: answer

    private fun shutDown(userRequested: Boolean) {
        loop?.cancel()
        loop = null
        upstream?.stop()
        upstream = null
        val closing = tunnel
        tunnel = null
        runCatching { closing?.close() }
        val wasRunning = closing != null
        if (wasRunning || userRequested) monitor.stopped()
        if (userRequested) {
            scope.launch {
                preferences.setWebShieldWanted(false)
                stopSelf()
            }
        }
    }

    companion object {
        const val ACTION_STOP = "com.cybershield.app.shield.STOP"
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val DNS_ADDRESS = "10.111.222.2"
        private const val DNS_PORT = 53
        private const val MTU = 1500
        private const val IP_UDP_HEADERS = 28
        private const val POLL_TIMEOUT_MS = 1_000
        private const val MAX_PARALLEL_LOOKUPS = 32

        fun start(context: Context) {
            context.startService(Intent(context, WebShieldVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, WebShieldVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
